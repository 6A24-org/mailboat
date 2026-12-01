#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""host_connector.py -- one HOST's connector: it puts a host's agent sessions behind HAProxy.

HAProxy sees each connector as ONE SERVER (a host). Behind it sit that host's agent
sessions, each in one or more ROLES. The connector does four jobs:

  1. DELIVERY  (HTTP, POST /v1/msg, called by HAProxy through mailboat)
       to = <session>        that session, if it lives here; else 503 so HAProxy
                             redispatches to another host
       to = role-<role>      an IDLE session in that role here, longest-idle first;
                             none idle here -> 503, and HAProxy retries another host
     Every reply names the session that took the mail (x-mailboat-session, which
     HAProxy learns into its stick table) and carries that instance's status as a
     c: cell in its own header, 6a24-instance-status.
  2. AGENT CHECK  (TCP; HAProxy sends the pool's role with agent-send)
       idle sessions in role here  -> "up ready weight:N maxconn:N"  (N = idle count)
       sessions here, all busy     -> "up drain"
       no session in role here     -> "down#no session in role <r>"
       stop file present           -> "down#stopped"
  3. MAILBOX  (the reference-mailbox API, so connection_point.py works unchanged)
       GET  /v1/inbox/<session>?wait=&limit=     collect
       POST /v1/inbox/<session>/ack {"upto":N}    remove
  4. DELIVERY MODE, per session -- the last step only; HAProxy is the same for all three:
       ring  --ring-command is run with the session's name (it carries no content, ever)
       pull  nothing is run; the agent runs check_mail.py or the MCP check_inbox tool
       poll  nothing is run; the agent's harness loops and checks

When a session comes free it CLAIMS one waiting role message from the fallback
mailbox (the pool's backup server, used when every host is drained), so mail that
waited is delivered to the first session in that role to free up.

Session state, which decides routing, comes from a STATE SOURCE:
  manual    POST /v1/session/<name>/state {"state":"idle"|"busy"|"gone"}
            (scripted sessions, or an agent harness that reports for itself)
  command   --state-command is run every --state-interval seconds and prints
            {"<session>": "idle"|"busy"|"gone"} as JSON
A session starts BUSY until its state is reported: role work is never routed on a guess.
An embedding may register further sources through main(sources=...).

The connector is harness-neutral: it knows nothing about any particular agent runtime.
The operator supplies the two harness-specific pieces, the doorbell (--ring-command)
and the state (--state-command). A per-session minimum gap limits rings, and every
delivery and ring attempt is logged.

Standard library only.
"""

import argparse
import json
import os
import re
import socketserver
import shlex
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reference_mailbox as rm  # noqa: E402
import transport  # noqa: E402
from connection_point import unix_request  # noqa: E402

ROLE_PREFIX = "role-"
MODES = ("ring", "pull", "poll")
RING_MESSAGE = "===="
RING_MIN_GAP = 30.0          # seconds between rings to one session

# c: cells, written from the CONNECTOR's side: the landing instance is the "other" party.
CELL_LANDED_IDLE = "c:p=other-pending-read"     # it has the mail and is free to read it
CELL_LANDED_BUSY = "c:p=other-working-flight"   # it has the mail, queued behind its current work
CELL_NONE_FREE = "c:p=other-working-flight"     # every session in the role here is busy (503)


class Session:
    def __init__(self, name, roles, mode, sid=None, src=None):
        self.name, self.roles, self.mode, self.sid = name, list(roles), mode, sid
        self.src = src                # the state source's name; None = the --state-source default
        self.state = "busy"           # unknown until reported: never route role work on a guess
        self.idle_since = None
        self.last_ring = 0.0


def parse_session_spec(spec):
    """name=role1+role2[,mode=ring|pull|poll][,sid=<id>][,src=<state source>]

    src names the state source for this session (default: --state-source)."""
    head, *opts = spec.split(",")
    name, _, roles = head.partition("=")
    name = name.strip()
    if not rm.NAME_RE.match(name) or name.startswith(ROLE_PREFIX):
        raise ValueError("bad session name %r (and %r is reserved for roles)" % (name, ROLE_PREFIX))
    roles = [r for r in roles.split("+") if r]
    if not roles or not all(re.fullmatch(r"[a-z][a-z0-9-]{0,30}", r) for r in roles):
        raise ValueError("session %r needs at least one role (lowercase)" % name)
    mode, sid, src = "ring", None, None   # sid: an id the state source may use; the core never reads it
    for o in opts:
        k, _, v = o.partition("=")
        if k == "mode" and v in MODES:
            mode = v
        elif k == "sid" and v:
            sid = v
        elif k == "src" and re.fullmatch(r"[a-z][a-z0-9-]{0,30}", v):
            src = v
        else:
            raise ValueError("bad session option %r" % o)
    return Session(name, roles, mode, sid, src)


# --- ringing ---------------------------------------------------------------------------

class CommandRinger:
    """Rings a session by running an operator-supplied command: CMD... <session name>.

    The ring carries NO message content, ever: it only tells the session there is mail.
    The session reads the mail itself, through the mailbox API (check_mail.py or the
    MCP check_inbox tool). Exit status 0 = rung; anything else is reported as an error.
    The mail is already stored before the ring, so a failed ring never loses it."""

    def __init__(self, argv, timeout=10.0):
        self.argv, self.timeout = list(argv), timeout

    def __call__(self, session):
        try:
            r = subprocess.run(self.argv + [session.name], capture_output=True, text=True,
                               timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return {"outcome": "error", "why": "ring command timed out after %gs" % self.timeout}
        if r.returncode != 0:
            return {"outcome": "error", "why": "ring command exit %d: %s" % (r.returncode, r.stderr.strip()[-200:])}
        return {"outcome": "delivered"}


class CommandStateSource:
    """Session states from an operator-supplied command, run with no arguments.

    It prints ONE JSON object mapping session name to "idle", "busy" or "gone":
        {"rev-a1": "idle", "rev-a2": "busy"}
    A session missing from the output is "gone" (not available). Any other value is
    treated as "busy": role work is never routed to a session on a guess. If the command
    fails or prints something unreadable, nothing changes and the failure is logged."""

    def __init__(self, argv, timeout=10.0):
        self.argv, self.timeout = list(argv), timeout

    def states(self, sessions):
        r = subprocess.run(self.argv, capture_output=True, text=True, timeout=self.timeout)
        if r.returncode != 0:
            raise RuntimeError("state command exit %d: %s" % (r.returncode, r.stderr.strip()[-200:]))
        got = json.loads(r.stdout)
        if not isinstance(got, dict):
            raise ValueError("state command must print a JSON object")
        out = {}
        for s in sessions:
            v = got.get(s.name, "gone")
            out[s.name] = v if v in ("idle", "busy", "gone") else "busy"
        return out


# --- the connector ---------------------------------------------------------------------

class Connector:
    def __init__(self, host, sessions, *, ringer=None, fallback_sock=None, stop_file=None,
                 log_path=None, clock=time.monotonic, on_claim=None, tls=None):
        self.host = host
        self.sessions = {s.name: s for s in sessions}
        self.lock = threading.RLock()
        self.store = rm.Store(list(self.sessions))
        self.ringer = ringer
        self.fallback_sock = fallback_sock
        self.stop_file = stop_file
        self.log_path = log_path
        self.clock = clock
        self.rings = []               # every ring attempt, in order (also logged)
        self.affinity = {}            # (sender, role) -> session: CLIENT PERSISTENCE (see pick)
        self.on_claim = on_claim      # called with the sender after a fallback claim (see main)
        self.tls = tls                # client TLS, for a fallback mailbox at a tls:// address

    def log(self, **rec):
        rec["t"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec["host"] = self.host
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")

    def stopped(self):
        return bool(self.stop_file) and os.path.exists(self.stop_file)

    # state
    def set_state(self, name, state):
        with self.lock:
            s = self.sessions[name]
            was = s.state
            s.state = state
            if state == "idle" and was != "idle":
                s.idle_since = self.clock()
            elif state != "idle":
                s.idle_since = None
        if state == "idle" and was != "idle":
            self.drain_fallback(name)

    # agent check
    def agent_reply(self, role):
        role = role.strip()
        if self.stopped():
            return "down#stopped"
        with self.lock:
            members = [s for s in self.sessions.values() if role in s.roles and s.state != "gone"]
            idle = [s for s in members if s.state == "idle"]
        if not members:
            return "down#no session in role %s" % (role or "?")
        if not idle:
            return "up drain"
        n = min(len(idle), 256)
        return "up ready weight:%d maxconn:%d" % (n, n)

    # delivery
    def pick(self, to, sender=None):
        """(session, None) or (None, (status, reason)).

        Role mail is PERSISTENT per client: once a session in a role has taken mail from
        a sender, that sender's later mail for the role goes to the SAME session, even
        while it is busy (the mail waits in its mailbox, in order). Only when that session
        has gone, or has left the role, is another chosen. HAProxy keeps the sender on
        this host (stick on the sender); this keeps it on one session within the host."""
        with self.lock:
            if to.startswith(ROLE_PREFIX):
                role = to[len(ROLE_PREFIX):]
                if sender is not None:
                    stuck = self.sessions.get(self.affinity.get((sender, role)))
                    if stuck is not None and role in stuck.roles and stuck.state != "gone":
                        return stuck, None
                idle = [s for s in self.sessions.values() if role in s.roles and s.state == "idle"]
                if not idle:
                    return None, (503, "no idle session in role %s on host %s" % (role, self.host))
                s = min(idle, key=lambda s: (s.idle_since, s.name))
                if sender is not None:
                    self.affinity[(sender, role)] = s.name
                return s, None
            s = self.sessions.get(to)
            if s is None:
                return None, (503, "no session %s on host %s" % (to, self.host))
            return s, None

    def land(self, s, sender, kind, body, via):
        """Store the mail for session s and take the mode's last step. Returns the reply dict."""
        with self.lock:
            was_idle = s.state == "idle"
            entry = self.store.deliver(s.name, sender, kind, body)
            if was_idle and via == "role":
                # It has work now; it reports idle again when it is free.
                s.state, s.idle_since = "busy", None
        rang = None
        if s.mode == "ring" and was_idle:
            rang = self.ring(s)
        cell = CELL_LANDED_IDLE if was_idle else CELL_LANDED_BUSY
        self.log(op="deliver", session=s.name, via=via, entry=entry, mode=s.mode,
                 rang=(rang or {}).get("outcome"))
        return {"outcome": "delivered", "host": self.host, "session": s.name, "entry": entry,
                "mode": s.mode, "rang": (rang or {}).get("outcome"), "c": cell}

    def ring(self, s):
        now = self.clock()
        if self.ringer is None:
            res = {"outcome": "refused", "why": "no ringer configured"}
        elif now - s.last_ring < RING_MIN_GAP:
            res = {"outcome": "refused", "why": "minimum gap %ds" % RING_MIN_GAP}
        else:
            s.last_ring = now
            try:
                res = self.ringer(s)
            except Exception as e:  # a failed ring never loses the mail: it is already stored
                res = {"outcome": "error", "why": str(e)}
        self.rings.append((s.name, res.get("outcome")))
        self.log(op="ring", session=s.name, **res)
        return res

    def drain_fallback(self, name):
        """A session came free: claim ONE waiting message for one of its roles, if any."""
        if not self.fallback_sock:
            return None
        s = self.sessions[name]
        for role in s.roles:
            try:
                st, _, payload = unix_request(self.fallback_sock, "POST",
                                              "/v1/inbox/%s%s/claim" % (ROLE_PREFIX, role), b"{}", tls=self.tls)
            except OSError:
                return None
            if st != 200:
                continue
            m = json.loads(payload).get("message")
            if m:
                with self.lock:
                    # Mail that waited in the fallback makes this session the sender's.
                    self.affinity[(m["from"], role)] = s.name
                    took_other = s.state != "idle"     # it took other work in the meantime
                    if took_other:
                        self.store.deliver(s.name, m["from"], m["kind"], m["body"])
                if self.on_claim:
                    try:
                        self.on_claim(m["from"])
                    except Exception as e:    # the mail is already stored; persistence is best effort
                        self.log(op="claim-register-failed", sender=m["from"], why=str(e))
                return m if took_other else self.land(s, m["from"], m["kind"], m["body"], via="role")
        return None


def make_handler(conn):
    Base = rm.make_handler(conn.store, conn.stop_file)

    class Handler(Base):
        def _send_h(self, code, obj, headers=()):
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if urllib.parse.urlsplit(self.path).path == "/v1/sessions":
                with conn.lock:
                    rows = [{"name": s.name, "roles": s.roles, "mode": s.mode, "state": s.state}
                            for s in conn.sessions.values()]
                return self._send_h(200, {"host": conn.host, "sessions": rows})
            return super().do_GET()

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            m = re.fullmatch(r"/v1/session/([^/]+)/state", path)
            if m:
                name = urllib.parse.unquote(m.group(1))
                try:
                    raw = self._body()
                    state = json.loads(raw)["state"]
                    if state not in ("idle", "busy", "gone"):
                        raise ValueError
                except (ValueError, KeyError, TypeError):
                    return self._send_h(400, {"error": 'body must be {"state": "idle"|"busy"|"gone"}'})
                if name not in conn.sessions:
                    return self._send_h(404, {"error": "no such session"})
                conn.set_state(name, state)
                return self._send_h(200, {"session": name, "state": state})
            return super().do_POST()

        def _accept(self, raw):
            if conn.stopped():
                return self._send_h(503, {"outcome": "refused", "reasons": ["stopped"]})
            sender = self.headers.get("x-mailboat-from")
            to = self.headers.get("x-mailboat-to")
            kind = self.headers.get("x-mailboat-kind")
            if not sender or not to or not kind:
                return self._send_h(400, {"outcome": "refused",
                                          "reasons": ["not routed by mailboat (no x-mailboat-* headers)"]})
            if "," in to:
                return self._send_h(400, {"outcome": "refused", "reasons": ["one recipient per message in the proof"]})
            try:
                if kind == "json":
                    off = int(self.headers["x-mailboat-body-offset"])
                    length = int(self.headers["x-mailboat-body-length"])
                    body = raw[off:off + length].decode("utf-8")
                else:
                    body = json.loads(raw)["body"]
            except (KeyError, ValueError, TypeError):
                return self._send_h(400, {"outcome": "refused", "reasons": ["body could not be read"]})
            s, err = conn.pick(to, sender)
            if s is None:
                conn.log(op="decline", to=to, why=err[1])
                return self._send_h(err[0], {"outcome": "declined", "host": conn.host, "reasons": [err[1]],
                                             "c": CELL_NONE_FREE},
                                    [("6a24-instance-status", CELL_NONE_FREE)])
            reply = conn.land(s, sender, kind, body, via="role" if to.startswith(ROLE_PREFIX) else "session")
            self._send_h(200, reply, [("x-mailboat-session", s.name),
                                      ("6a24-instance-status", reply["c"])])

    return Handler


# --- servers ---------------------------------------------------------------------------

class AgentServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_agent_handler(conn):
    class AgentHandler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(1.0)
            data = b""
            try:
                while b"\n" not in data and len(data) < 256:
                    c = self.request.recv(256)
                    if not c:
                        break
                    data += c
            except OSError:
                pass
            role = data.split(b"\n")[0].decode("ascii", "replace")
            self.request.sendall((conn.agent_reply(role) + "\n").encode("ascii"))
    return AgentHandler


def serve(conn, listen_at, agent_port, agent_addr="127.0.0.1", tls=None):
    """The HTTP servers (one per address in `listen_at`: unix socket paths and/or
    tls://host:port) and the agent-check server. The caller runs serve_forever().

    The agent-check is PLAIN TCP (HAProxy connects to it and reads one line, the
    host's state for a role). It carries no mail. Keep it on loopback, or on a
    private network between this host and HAProxy."""
    if isinstance(listen_at, str):
        listen_at = [listen_at]
    https = [transport.listen(addr, make_handler(conn), tls) for addr in listen_at]
    agent = AgentServer((agent_addr, agent_port), make_agent_handler(conn))
    return https, agent


SAFE_KEY = re.compile(r"[A-Za-z0-9._-]{1,64}")


def register(admin_sock, table, server_id, names, tls=None):
    """Point HAProxy's stick table at THIS host for each name (runtime API, `set table`).
    Used for this host's sessions at start-up, and for a sender whose mail this host
    claimed from the fallback. A name is written into an admin command, so anything
    but a plain name is refused, never escaped. `admin_sock` is a unix socket path or
    tls://host:port (HAProxy's `stats socket` takes the same TLS options as `bind`)."""
    out = []
    for n in names:
        if not SAFE_KEY.fullmatch(n):
            out.append((n, "refused: not a plain name"))
            continue
        s = transport.connect(admin_sock, 5, tls)
        s.sendall(("set table %s key %s data.server_id %d\n" % (table, n, server_id)).encode())
        resp = b""
        while True:
            c = s.recv(4096)
            if not c:
                break
            resp += c
        s.close()
        out.append((n, resp.decode().strip()))
    return out


def poll_states(conn, name, source, interval):
    """Apply one state source's view to the sessions that use it, every `interval` seconds."""
    while True:
        mine = [s for s in list(conn.sessions.values()) if s.src == name]
        try:
            states = source.states(mine)
        except Exception as e:
            conn.log(op="state-source-failed", source=name, why=str(e))
            states = None
        if states:
            for s in mine:
                st = states.get(s.name, "gone")
                conn.set_state(s.name, st if st in ("idle", "busy", "gone") else "busy")
        time.sleep(interval)


def command_source(args):
    """The built-in "command" state source (needs --state-command)."""
    if not args.state_command:
        raise SystemExit("--state-source command needs --state-command")
    return CommandStateSource(shlex.split(args.state_command))


def main(argv=None, sources=None, add_arguments=None):
    """Run one host's connector.

    sources: extra state sources, {name: factory(args) -> object with .states(sessions)
    and, optionally, .ringer (used for ring mode when no --ring-command is given)}.
    add_arguments: called with the parser, so an embedding adds its own options."""
    known = {"manual": None, "command": command_source}
    known.update(sources or {})
    p = argparse.ArgumentParser(description="One host's connector: delivery, agent-check and mailbox for HAProxy.")
    p.add_argument("--host", required=True, help="this host's name, as HAProxy's server line knows it")
    p.add_argument("--socket", action="append", default=[],
                   help="where to serve HTTP (HAProxy's deliveries + the mailbox API): a unix socket path, or "
                        "tls://host:port for an HAProxy on another machine. Repeat for both: the agents on this "
                        "host collect over the unix socket, HAProxy delivers over TLS")
    p.add_argument("--agent-port", type=int, required=True, help="TCP port for HAProxy's agent-check (plain TCP)")
    p.add_argument("--agent-addr", default="127.0.0.1",
                   help="address for the agent-check (default 127.0.0.1). Off loopback, use a private network: "
                        "it carries no mail, only this host's state per role")
    p.add_argument("--tls-cert", help="this host's certificate: served on tls:// addresses, and presented as a "
                                      "client certificate to a tls:// fallback or HAProxy admin socket")
    p.add_argument("--tls-key", help="the key for --tls-cert")
    p.add_argument("--tls-client-ca", help="require client certificates signed by this CA on tls:// addresses "
                                           "(required off loopback)")
    p.add_argument("--tls-ca", help="CA that signed the certificates of the servers this host connects to "
                                    "(fallback, HAProxy admin); default: the system's")
    p.add_argument("--session", action="append", default=[],
                   help="name=role1+role2[,mode=ring|pull|poll][,sid=ID][,src=SOURCE]")
    p.add_argument("--state-source", choices=sorted(known), default="manual",
                   help="manual: POST /v1/session/<name>/state; command: run --state-command")
    p.add_argument("--state-command", help="command printing {\"<session>\": \"idle\"|\"busy\"|\"gone\"} as JSON")
    p.add_argument("--state-interval", type=float, default=2.0, help="seconds between state polls")
    p.add_argument("--ring-command", help="command run as CMD <session> to tell an idle ring-mode session "
                                          "it has mail (it carries no content)")
    p.add_argument("--fallback", help="the fallback mailbox's address (the pools' backup server): unix socket "
                                      "path or tls://host:port")
    p.add_argument("--stop-file", help="while this file exists: agent says down, delivery refused")
    p.add_argument("--log", help="append-only JSONL log of every delivery and ring attempt")
    p.add_argument("--haproxy-admin", help="HAProxy's admin (runtime API) address: unix socket path, or "
                                           "tls://host:port for a `stats socket` with TLS and client certificates")
    p.add_argument("--table", default="st_sessions",
                   help="stick table to register this host's SESSIONS in ('' for none)")
    p.add_argument("--client-table", help="stick table of SENDERS (client persistence): a sender whose mail "
                                          "this host claims from the fallback is pointed at this host")
    p.add_argument("--server-id", type=int, help="this host's server id in HAProxy (needed with --haproxy-admin)")
    if add_arguments:
        add_arguments(p)
    a = p.parse_args(argv)
    if not a.socket:
        p.error("give at least one --socket")
    if a.haproxy_admin and a.server_id is None:
        p.error("--haproxy-admin needs --server-id")
    for addr in a.socket + [x for x in (a.fallback, a.haproxy_admin) if x]:
        try:
            transport.parse_target(addr)
        except ValueError as e:
            p.error(str(e))
    server_tls = transport.server_context(a.tls_cert, a.tls_key, a.tls_client_ca) if a.tls_cert else None
    client_tls = transport.client_context(a.tls_ca, a.tls_cert, a.tls_key)
    sessions = [parse_session_spec(x) for x in a.session]
    for s in sessions:
        s.src = s.src or a.state_source
        if s.src not in known:
            p.error("session %s: unknown state source %r (known: %s)" % (s.name, s.src, ", ".join(sorted(known))))
    built = {n: known[n](a) for n in sorted({s.src for s in sessions}) if known[n]}
    ringer = CommandRinger(shlex.split(a.ring_command)) if a.ring_command else None
    for src in built.values():
        ringer = ringer or getattr(src, "ringer", None)
    on_claim = None
    if a.haproxy_admin and a.client_table:
        def on_claim(sender):
            for n, resp in register(a.haproxy_admin, a.client_table, a.server_id, [sender], client_tls):
                conn.log(op="register-client", sender=n, haproxy=resp)
    conn = Connector(a.host, sessions, ringer=ringer, fallback_sock=a.fallback,
                     stop_file=a.stop_file, log_path=a.log, on_claim=on_claim, tls=client_tls)
    try:
        https, agent = serve(conn, a.socket, a.agent_port, a.agent_addr, server_tls)
    except ValueError as e:
        p.error(str(e))
    threading.Thread(target=agent.serve_forever, daemon=True).start()
    for h in https[1:]:
        threading.Thread(target=h.serve_forever, daemon=True).start()
    if a.haproxy_admin and a.table:
        for n, resp in register(a.haproxy_admin, a.table, a.server_id, [s.name for s in sessions], client_tls):
            conn.log(op="register", session=n, haproxy=resp)
    for name, src in built.items():
        threading.Thread(target=poll_states, args=(conn, name, src, a.state_interval), daemon=True).start()
    print("host %s: http %s agent %s:%d sessions %s" % (
        a.host, " ".join(str(transport.where(h)) for h in https), a.agent_addr, a.agent_port,
        ", ".join("%s(%s,%s)" % (s.name, "+".join(s.roles), s.mode) for s in sessions)), flush=True)
    try:
        https[0].serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for h in https:
            h.server_close()
        agent.server_close()
        for addr in a.socket:
            t = transport.parse_target(addr)
            if t.kind == "unix" and os.path.exists(t.path):
                os.unlink(t.path)


if __name__ == "__main__":
    main()
