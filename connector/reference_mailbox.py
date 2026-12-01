#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""reference_mailbox.py -- a small reference mailbox that sits behind mailboat.

It holds mail per recipient until that recipient's connection point
collects it. Standard library only.

Endpoints, all on one unix socket (mode 0600, so only this user can reach it):

  GET  /health                     200, or 503 while the stop file exists.
                                   mailboat health-checks this, so creating
                                   the stop file closes mailboat's front door.
  POST /v1/msg                     mailboat's backend endpoint: store one copy
                                   per recipient. The routing fields are read
                                   from the x-mailboat-* headers, which only
                                   mailboat can set (it strips them from
                                   senders), so a request without them is
                                   refused as not having come through mailboat.
  GET  /v1/inbox/<name>?wait=S&limit=N
                                   the waiting mail for <name>, oldest first.
                                   With wait=S (at most 300), the call blocks
                                   until mail arrives or S seconds pass.
                                   Collecting does NOT remove mail.
  POST /v1/inbox/<name>/ack        body {"upto": <id>}: remove every message
                                   up to and including that id. The connection
                                   point acks only after the agent has been
                                   handed the mail, so a dropped reply loses
                                   nothing: the mail is collected again.

Each mailbox has its own id sequence, starting at 1. With --store, every
delivery and ack is appended to <store>/<name>.jsonl and replayed at start,
so mail survives a restart.

Limits, stated plainly: "from" is self-asserted at mailboat (acceptable only
while every listener is local), and anyone who can open this socket can read
any mailbox. Both need sender and reader authentication before this is used
anywhere but one user's own machine.
"""

import argparse
import http.server
import json
import os
import re
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import transport  # noqa: E402

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_WAIT = 300.0
MAX_BODY = 1 << 20
DEFAULT_LIMIT = 50


class Store:
    """Per-recipient queues, with an optional append-only journal."""

    def __init__(self, names, store_dir=None):
        self.cond = threading.Condition()
        self.boxes = {n: [] for n in names}
        self.next_id = {n: 1 for n in names}
        self.store_dir = store_dir
        if store_dir:
            os.makedirs(store_dir, mode=0o700, exist_ok=True)
            for n in names:
                self._replay(n)

    def _path(self, name):
        return os.path.join(self.store_dir, name + ".jsonl")

    def _replay(self, name):
        path = self._path(name)
        if not os.path.exists(path):
            return
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec["op"] == "msg":
                    m = rec["msg"]
                    self.boxes[name].append(m)
                    self.next_id[name] = max(self.next_id[name], m["id"] + 1)
                elif rec["op"] == "ack":
                    self.boxes[name] = [m for m in self.boxes[name] if m["id"] > rec["upto"]]
                    self.next_id[name] = max(self.next_id[name], rec["upto"] + 1)

    def _journal(self, name, rec):
        if not self.store_dir:
            return
        fd = os.open(self._path(name), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def known(self, name):
        return name in self.boxes

    def deliver(self, name, sender, kind, body):
        with self.cond:
            m = {"id": self.next_id[name], "from": sender, "kind": kind, "body": body,
                 "received": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            self._journal(name, {"op": "msg", "msg": m})
            self.next_id[name] += 1
            self.boxes[name].append(m)
            self.cond.notify_all()
            return m["id"]

    def collect(self, name, wait, limit):
        end = time.monotonic() + wait
        with self.cond:
            while not self.boxes[name]:
                left = end - time.monotonic()
                if left <= 0:
                    break
                self.cond.wait(left)
            box = self.boxes[name]
            return box[:limit], len(box)

    def claim(self, name):
        """Take the OLDEST message off the queue atomically, for exactly one claimant.

        Two host connectors draining the same
        role queue must never both take one message. The claim is journalled as an ack,
        so a claimed message is the claimant's from here on (stated limit: lost if the
        claimant dies before storing it)."""
        with self.cond:
            box = self.boxes[name]
            if not box:
                return None, 0
            m = box.pop(0)
            self._journal(name, {"op": "ack", "upto": m["id"]})
            return m, len(box)

    def ack(self, name, upto):
        with self.cond:
            before = len(self.boxes[name])
            self.boxes[name] = [m for m in self.boxes[name] if m["id"] > upto]
            removed = before - len(self.boxes[name])
            if removed:
                self._journal(name, {"op": "ack", "upto": upto})
            return removed, len(self.boxes[name])


def make_handler(store, stop_file):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code, obj):
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            return self.rfile.read(n)

        def _stopped(self):
            return stop_file is not None and os.path.exists(stop_file)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/health":
                if self._stopped():
                    return self._send(503, {"status": "stopped"})
                return self._send(200, {"status": "ok"})
            m = re.fullmatch(r"/v1/inbox/([^/]+)", url.path)
            if not m:
                return self._send(404, {"error": "no such endpoint"})
            name = urllib.parse.unquote(m.group(1))
            if not store.known(name):
                return self._send(404, {"error": "no such mailbox"})
            q = urllib.parse.parse_qs(url.query)
            try:
                wait = min(max(float(q.get("wait", ["0"])[0]), 0.0), MAX_WAIT)
                limit = int(q.get("limit", [str(DEFAULT_LIMIT)])[0])
                if limit < 1:
                    raise ValueError
            except ValueError:
                return self._send(400, {"error": "wait must be a number and limit a positive integer"})
            msgs, remaining = store.collect(name, wait, limit)
            self._send(200, {"messages": msgs, "remaining": remaining})

        def do_POST(self):
            url = urllib.parse.urlsplit(self.path)
            try:
                raw = self._body()
            except ValueError as e:
                return self._send(413, {"error": str(e)})
            if url.path == "/v1/msg":
                return self._accept(raw)
            m = re.fullmatch(r"/v1/inbox/([^/]+)/claim", url.path)
            if m:
                name = urllib.parse.unquote(m.group(1))
                if not store.known(name):
                    return self._send(404, {"error": "no such mailbox"})
                msg, remaining = store.claim(name)
                return self._send(200, {"message": msg, "remaining": remaining})
            m = re.fullmatch(r"/v1/inbox/([^/]+)/ack", url.path)
            if not m:
                return self._send(404, {"error": "no such endpoint"})
            name = urllib.parse.unquote(m.group(1))
            if not store.known(name):
                return self._send(404, {"error": "no such mailbox"})
            try:
                upto = json.loads(raw)["upto"]
                if not isinstance(upto, int) or isinstance(upto, bool):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self._send(400, {"error": "ack body must be {\"upto\": <integer id>}"})
            removed, remaining = store.ack(name, upto)
            self._send(200, {"removed": removed, "remaining": remaining})

        def _accept(self, raw):
            if self._stopped():
                return self._send(503, {"outcome": "refused", "reasons": ["stopped"]})
            sender = self.headers.get("x-mailboat-from")
            to = self.headers.get("x-mailboat-to")
            kind = self.headers.get("x-mailboat-kind")
            if not sender or not to or not kind:
                return self._send(400, {"outcome": "refused",
                                        "reasons": ["not routed by mailboat (no x-mailboat-* headers)"]})
            try:
                if kind == "json":
                    off = int(self.headers["x-mailboat-body-offset"])
                    length = int(self.headers["x-mailboat-body-length"])
                    body = raw[off:off + length].decode("utf-8")
                else:
                    body = json.loads(raw)["body"]
            except (KeyError, ValueError, TypeError):
                return self._send(400, {"outcome": "refused", "reasons": ["body could not be read"]})
            legs = []
            for name in to.split(","):
                if store.known(name):
                    legs.append({"to": name, "outcome": "delivered",
                                 "entry": store.deliver(name, sender, kind, body)})
                else:
                    legs.append({"to": name, "outcome": "refused", "reasons": ["no such mailbox"]})
            ok = [leg for leg in legs if leg["outcome"] == "delivered"]
            outcome = "delivered" if len(ok) == len(legs) else ("partial" if ok else "refused")
            self._send(200 if ok else 404, {"outcome": outcome, "legs": legs})

    return Handler


UnixServer = transport.UnixHTTPServer     # kept for callers


def serve(listen_at, names, store_dir=None, stop_file=None, tls=None):
    """Build the server; the caller runs serve_forever(). `listen_at` is a unix socket
    path (mode 0600) or tls://host:port (see transport.py)."""
    bad = [n for n in names if not NAME_RE.match(n)]
    if bad:
        raise ValueError("bad mailbox name(s): %s" % ", ".join(bad))
    store = Store(names, store_dir)
    return transport.listen(listen_at, make_handler(store, stop_file), tls)


def main(argv=None):
    p = argparse.ArgumentParser(description="Reference mailbox behind mailboat.")
    p.add_argument("--socket", required=True, help="where to listen: a unix socket path, or tls://host:port "
                                                   "(then --tls-cert, --tls-key and, off loopback, --tls-client-ca)")
    p.add_argument("--tls-cert", help="server certificate for a tls:// address")
    p.add_argument("--tls-key", help="the key for --tls-cert")
    p.add_argument("--tls-client-ca", help="require client certificates signed by this CA")
    p.add_argument("--mailboxes", required=True, help="comma-separated recipient names")
    p.add_argument("--store", help="directory for the journal (omit to keep mail in memory only)")
    p.add_argument("--stop-file", help="while this file exists, /health answers 503 and mail is refused")
    a = p.parse_args(argv)
    tls = transport.server_context(a.tls_cert, a.tls_key, a.tls_client_ca) if a.tls_cert else None
    server = serve(a.socket, [n.strip() for n in a.mailboxes.split(",") if n.strip()], a.store, a.stop_file, tls)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if transport.parse_target(a.socket).kind == "unix" and os.path.exists(a.socket):
            os.unlink(a.socket)


if __name__ == "__main__":
    main()
