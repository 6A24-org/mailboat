#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""demo.py -- agent sessions behind HAProxy: role routing, client persistence, sender auth.

One command starts the whole example on this machine and runs a short scenario,
printing what happens at each step:

    python3 demo.py              # run the scenario, then stop everything
    python3 demo.py --keep       # leave it running afterwards, to try by hand
    python3 demo.py --network    # the same, with HAProxy reached over the network (TLS)

What runs (all as your user, unix sockets mode 0600 in a private directory):
  HAProxy with mailboat     the one address every message goes to (vip.sock)
  two host connectors       hostA (sessions rev-a1, rev-a2) and hostB (rev-b1), all in
                            the role "reviewers"; HAProxy sees each host as one server
  a fallback mailbox        HAProxy's backup server, used when every host is busy

The "sessions" are scripted stand-ins: the demo reports their state (idle or busy)
itself, where a real deployment would use --state-command. Senders sign every message
through the connection point's signing code, with keys the demo makes for the run.

With --network, HAProxy is reached as if on its own node: the senders, the host
connectors, the fallback mailbox and the runtime API all talk over TLS, and every
hop into a connector or the fallback needs a client certificate (mutual TLS). The
demo makes a private certificate authority for the run with `openssl`. All
addresses are on 127.0.0.1; across real machines, only the addresses change.

Needs Python 3 and HAProxy (with Lua and OpenSSL) on PATH, or MAILBOAT_HAPROXY=/path;
--network also needs the openssl command.
"""

import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CONNECTOR = os.path.join(HERE, "..")
CONNECTION_POINT = os.path.join(HERE, "..")
MAILBOAT = os.path.join(HERE, "..", "..", "mailboat")
sys.path.insert(0, CONNECTION_POINT)
from connection_point import Post, unix_request  # noqa: E402
import transport  # noqa: E402

HAPROXY = os.environ.get("MAILBOAT_HAPROXY") or shutil.which("haproxy") or "haproxy"
SESSIONS = {"hostA": ["rev-a1", "rev-a2"], "hostB": ["rev-b1"]}
SERVER_ID = {"hostA": 1, "hostB": 2}     # must match the server ids in haproxy-example.cfg
CLIENTS = ("alice", "bob", "carol", "dave")     # mallory has no key in the map


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_for(pred, timeout=10.0, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if pred():
                return True
        except (OSError, ValueError):
            pass
        time.sleep(step)
    return False


def make_pki(d, names, ca_name="ca"):
    """A private CA in `d` and, for each name, a certificate for localhost and
    127.0.0.1 usable as server AND client (name.crt, name.key, name.pem = both)."""
    os.makedirs(d, mode=0o700, exist_ok=True)

    def run(*args):
        subprocess.run(["openssl"] + list(args), check=True, capture_output=True, cwd=d)
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
        "-subj", "/CN=example %s" % ca_name, "-keyout", ca_name + ".key", "-out", ca_name + ".pem",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    with open(os.path.join(d, "ext.cnf"), "w") as f:
        # strict verification (Python's default) wants every one of these
        f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n"
                "keyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    for n in names:
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=" + n,
            "-keyout", n + ".key", "-out", n + ".csr")
        run("x509", "-req", "-in", n + ".csr", "-CA", ca_name + ".pem", "-CAkey", ca_name + ".key",
            "-CAcreateserial", "-days", "2", "-extfile", "ext.cnf", "-out", n + ".crt")
        with open(os.path.join(d, n + ".pem"), "w") as out:
            out.write(open(os.path.join(d, n + ".crt")).read() + open(os.path.join(d, n + ".key")).read())
    for f in os.listdir(d):
        os.chmod(os.path.join(d, f), 0o600)


class Example:
    def __init__(self, run, network=False):
        self.run = run
        self.network = network
        self.agent = {"hostA": free_port(), "hostB": free_port()}
        self.procs = {}
        self.keys = {}
        self.tls = None           # the senders' and the operator's TLS (network layout)
        if network:
            self.port = {k: free_port() for k in ("vip", "hostA", "hostB", "fallback", "admin")}
            self.vip = "tls://127.0.0.1:%d" % self.port["vip"]
            self.fallback = "tls://127.0.0.1:%d" % self.port["fallback"]
            self.admin_at = "tls://127.0.0.1:%d" % self.port["admin"]
        else:
            self.vip = self.path("vip.sock")
            self.fallback = self.path("fallback.sock")
            self.admin_at = self.path("admin.sock")

    def path(self, name):
        return os.path.join(self.run, name)

    def start(self):
        os.makedirs(self.run, mode=0o700, exist_ok=True)
        for c in CLIENTS + ("mallory",):
            self.keys[c] = os.urandom(32)
        with open(self.path("keys.map"), "w") as f:
            os.chmod(self.path("keys.map"), 0o600)
            for c in CLIENTS:
                f.write("%s %s\n" % (c, base64.b64encode(self.keys[c]).decode()))
        env = dict(os.environ, MAILBOAT_DIR=MAILBOAT, MAILBOAT_LOCAL_SCOPE="demo:example:example.org",
                   MAILBOAT_KEYS=self.path("keys.map"), EXAMPLE_RUN=self.run,
                   EXAMPLE_AGENT_A=str(self.agent["hostA"]), EXAMPLE_AGENT_B=str(self.agent["hostB"]))
        pki = self.path("pki")
        tls_args = {}
        if self.network:
            make_pki(pki, ["haproxy", "hostA", "hostB", "fallback", "operator"])
            env.update(EXAMPLE_NETWORK="1", EXAMPLE_PKI=pki,
                       **{"EXAMPLE_" + k.upper().replace("HOSTA", "HOST_A").replace("HOSTB", "HOST_B"):
                          "127.0.0.1:%d" % v for k, v in self.port.items()})
            ca = os.path.join(pki, "ca.pem")
            self.tls = transport.client_context(ca, os.path.join(pki, "operator.crt"), os.path.join(pki, "operator.key"))
            for n in ("hostA", "hostB", "fallback"):
                tls_args[n] = ["--tls-cert", os.path.join(pki, n + ".crt"), "--tls-key", os.path.join(pki, n + ".key"),
                               "--tls-client-ca", ca]
            for n in ("hostA", "hostB"):
                tls_args[n] += ["--tls-ca", ca, "--socket", "tls://127.0.0.1:%d" % self.port[n]]
        py = sys.executable
        self.procs["fallback"] = subprocess.Popen(
            [py, os.path.join(CONNECTION_POINT, "reference_mailbox.py"), "--socket", self.fallback,
             "--mailboxes", "role-reviewers"] + tls_args.get("fallback", []), stdout=subprocess.DEVNULL)
        for h, names in SESSIONS.items():
            # The unix socket is for this host's own agents (collecting mail, reporting state);
            # in the network layout HAProxy delivers over the tls:// address instead.
            cmd = [py, os.path.join(CONNECTOR, "host_connector.py"), "--host", h, "--socket", self.path(h + ".sock"),
                   "--agent-port", str(self.agent[h]), "--fallback", self.fallback,
                   "--log", self.path(h + ".log"),
                   # a sender whose mail this host claims from the fallback is pointed here
                   "--haproxy-admin", self.admin_at, "--server-id", str(SERVER_ID[h]),
                   "--table", "", "--client-table", "sticky_clients"] + tls_args.get(h, [])
            for n in names:
                cmd += ["--session", n + "=reviewers,mode=pull"]
            self.procs[h] = subprocess.Popen(cmd, stdout=subprocess.DEVNULL)

        def fallback_up():
            if not self.network:
                return os.path.exists(self.fallback)
            transport.connect(self.fallback, 1, self.tls).close()
            return True
        if not wait_for(lambda: fallback_up() and all(os.path.exists(self.path(n)) for n in ("hostA.sock", "hostB.sock"))):
            self.stop()
            raise RuntimeError("a connector or the fallback mailbox did not start")
        for h, names in SESSIONS.items():
            for n in names:
                self.set_state(n, "idle")
        self.procs["haproxy"] = subprocess.Popen(
            [HAPROXY, "-db", "-f", os.path.join(HERE, "haproxy-example.cfg")], env=env,
            stdout=open(self.path("haproxy.log"), "w"), stderr=subprocess.STDOUT)
        if not wait_for(lambda: self.weights().get("hostA") == 2 and self.weights().get("hostB") == 1, 15):
            self.stop()
            raise RuntimeError("HAProxy did not see both hosts ready; see %s" % self.path("haproxy.log"))
        return self

    def stop(self):
        for p in self.procs.values():
            if p.poll() is None:
                p.terminate()
        for p in self.procs.values():
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs = {}

    # --- helpers -------------------------------------------------------------------
    def host_of(self, session):
        return next(h for h, names in SESSIONS.items() if session in names)

    def set_state(self, session, state):
        st, _, _ = unix_request(self.path(self.host_of(session) + ".sock"), "POST",
                                "/v1/session/%s/state" % session, json.dumps({"state": state}).encode())
        return st

    def inbox(self, session):
        st, _, payload = unix_request(self.path(self.host_of(session) + ".sock"), "GET",
                                      "/v1/inbox/%s?wait=0&limit=50" % session)
        return [(m["from"], m["body"]) for m in json.loads(payload)["messages"]]

    def admin(self, cmd):
        s = transport.connect(self.admin_at, 5, self.tls)
        s.sendall((cmd + "\n").encode())
        out = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            out += c
        s.close()
        return out.decode()

    def weights(self):
        """{server: weight} in the pool, 0 when drained or down (what HAProxy will balance on)."""
        out = {}
        for line in self.admin("show servers state pool_reviewers").splitlines():
            f = line.split()
            if len(f) > 10 and f[1] == "pool_reviewers":
                drained = int(f[6]) & 8
                out[f[3]] = 0 if (drained or f[5] != "2") else int(f[7])
        return out

    def send(self, client, body, key=None):
        """Send as `client` through the connection point's own signing code."""
        k = self.keys.get(client) if key is None else (key or None)    # key=b"": unsigned
        post = Post(client, self.vip, "/unused", key=k, tls=self.tls)
        st, hd, ans = post.send(["role-reviewers"], body, "chat")
        return st, ans.get("session") or ("fallback" if st == 200 else None)

    def settle(self, want):
        """Wait until HAProxy's agent-checks report the given pool weights."""
        return wait_for(lambda: all(self.weights().get(k) == v for k, v in want.items()), 5)


def scenario(ex, say=print):
    """Run the demo. Returns the facts it showed, so the tests can check them."""
    facts = {}
    say("1. alice sends a message to role-reviewers.")
    st, a_sess = ex.send("alice", "a1")
    facts["alice_first"] = (st, a_sess)
    say("   -> %d, taken by session %s (on %s). That session is now busy." % (st, a_sess, ex.host_of(a_sess)))
    ex.settle({ex.host_of(a_sess): len(SESSIONS[ex.host_of(a_sess)]) - 1})

    say("2. bob sends one. alice's session is busy, so bob gets another.")
    st, b_sess = ex.send("bob", "b1")
    facts["bob_first"] = (st, b_sess)
    say("   -> %d, taken by %s" % (st, b_sess))

    say("3. alice sends two more while her session is still busy. PERSISTENCE:")
    r2, r3 = ex.send("alice", "a2"), ex.send("alice", "a3")
    facts["alice_more"] = [r2, r3]
    facts["alice_inbox"] = ex.inbox(a_sess)
    say("   -> %s and %s; %s's mailbox now holds %s, in order, for when it is free."
        % (r2[1], r3[1], a_sess, [b for _, b in facts["alice_inbox"]]))

    third = next(n for names in SESSIONS.values() for n in names if n not in (a_sess, b_sess))
    say("4. carol, a new client, gets the one idle session left.")
    st, c_sess = ex.send("carol", "c1")
    facts["carol"] = (st, c_sess, third)
    say("   -> %d, taken by %s" % (st, c_sess))
    ex.settle({"hostA": 0, "hostB": 0})

    say("5. Every session is now busy. dave, another new client, sends one.")
    st, d_where = ex.send("dave", "d1")
    facts["dave"] = (st, d_where)
    say("   -> %d, held by the %s: HAProxy's backup server takes it when every host is drained." % (st, d_where))
    say("   %s finishes its work and comes free; it claims dave's message from the fallback." % b_sess)
    ex.set_state(b_sess, "idle")
    got = wait_for(lambda: ("dave", "d1") in ex.inbox(b_sess), 5)
    facts["dave_claimed_by"] = b_sess if got else None
    say("   -> %s's mailbox: %s" % (b_sess, [b for _, b in ex.inbox(b_sess)]))
    say("   dave writes again. He now belongs to %s, so it goes there, though it is busy." % b_sess)
    facts["dave_again"] = ex.send("dave", "d2")
    say("   -> %d to %s" % facts["dave_again"])

    say("6. Sender authentication. mallory (no key in the map), an unsigned message, alice's")
    say("   name with mallory's key, and a replayed message are all refused.")
    st_m, _ = ex.send("mallory", "m1")
    st_u, _ = ex.send("alice", "u1", key=b"")
    st_f, _ = ex.send("alice", "f1", key=ex.keys["mallory"])
    post = Post("alice", ex.vip, "/unused", key=ex.keys["alice"], tls=ex.tls)
    raw = json.dumps({"v": 1, "from": "alice", "to": ["role-reviewers"], "kind": "chat", "body": "r1"}).encode()
    hd = post.sign(raw)
    first = unix_request(ex.vip, "POST", "/v1/msg", raw, headers=hd, tls=ex.tls)[0]
    again = unix_request(ex.vip, "POST", "/v1/msg", raw, headers=hd, tls=ex.tls)[0]
    facts["auth"] = {"unknown": st_m, "unsigned": st_u, "forged": st_f, "first": first, "replay": again}
    say("   -> unknown sender %d, unsigned %d, forged %d; the same signed message %d, then again %d"
        % (st_m, st_u, st_f, first, again))

    say("7. alice's session goes away, and another comes free. Her next message moves to it, and stays there.")
    ex.set_state(a_sess, "gone")
    free = next(n for names in SESSIONS.values() for n in names if n not in (a_sess, b_sess))
    ex.set_state(free, "idle")
    ex.settle({ex.host_of(free): 1})
    st, moved = ex.send("alice", "a4")
    st2, stays = ex.send("alice", "a5")
    facts["alice_moved"] = (st, moved, st2, stays, a_sess)
    say("   -> %d to %s, then %d to %s" % (st, moved, st2, stays))
    return facts


def main(argv=None):
    p = argparse.ArgumentParser(description="Agent sessions behind HAProxy: a runnable example.")
    p.add_argument("--keep", action="store_true", help="leave everything running after the scenario")
    p.add_argument("--network", action="store_true", help="reach HAProxy over the network, with TLS everywhere")
    p.add_argument("--run", help="run directory (default: a new private temporary directory)")
    a = p.parse_args(argv)
    run = a.run or tempfile.mkdtemp(prefix="mailboat-example-", dir=os.environ.get("XDG_RUNTIME_DIR"))
    ex = Example(run, network=a.network).start()
    try:
        print("Running in %s (HAProxy: %s)\n" % (run, ex.vip))
        scenario(ex)
        if a.keep:
            print("\nStill running. Keys for alice, bob, carol and dave are in %s.\nCtrl-C stops everything."
                  % ex.path("keys.map"))
            while all(pr.poll() is None for pr in ex.procs.values()):
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        ex.stop()
        if not a.run:
            shutil.rmtree(run, ignore_errors=True)


if __name__ == "__main__":
    main()
