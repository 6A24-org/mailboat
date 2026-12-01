#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""Tests for the runnable example (connector example): HAProxy, two hosts, a fallback.

Runs the demo's own scenario against real HAProxy and checks every fact it shows:
role routing, client persistence (through a busy session, and moving only when the
session goes), the fallback when every host is busy, and sender authentication.
It runs twice: everything on unix sockets, and the NETWORK layout (HAProxy reached
over TLS, connectors and the fallback behind mutual TLS; needs the openssl command).
In the network layout it also checks the refusals: no client certificate, a
certificate from another CA, and plain HTTP to a TLS port. And it checks that the
example's sender-authentication rules are IDENTICAL to mailboat's own configuration.

Run: python3 tests/test_connector_example.py
Needs HAProxy (Lua + OpenSSL): on PATH, or MAILBOAT_HAPROXY=/path/to/haproxy.
"""

import os
import shutil
import socket
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLE = os.path.join(HERE, "..", "connector", "example")
MAILBOAT_CFG = os.path.join(HERE, "..", "mailboat", "haproxy-mailboat.cfg")
sys.path.insert(0, EXAMPLE)
import demo  # noqa: E402

PASSED, FAILED = 0, []


def check(name, cond, detail=""):
    global PASSED
    if cond:
        PASSED += 1
    else:
        FAILED.append(name)
        print("FAIL:", name, detail)


def auth_rules(text, start, end):
    i = text.index(start)
    j = text.index(end, i)
    lines = [ln.strip() for ln in text[i + len(start):j].splitlines()]
    return [ln for ln in lines if ln and not ln.startswith("#")]


def test_rules_identical():
    mb = auth_rules(open(MAILBOAT_CFG).read(), ".if defined(MAILBOAT_KEYS)", ".endif")
    ex = auth_rules(open(os.path.join(EXAMPLE, "haproxy-example.cfg")).read(),
                    "# --- sender authentication", "# --- end of sender authentication")
    ex = ex[1:] if ex and not ex[0].startswith(("http-request", "acl")) else ex
    check("auth rules: example == mailboat", ex == mb, "\n%s\n---\n%s" % ("\n".join(mb), "\n".join(ex)))
    check("auth rules: not empty", len(mb) >= 10, repr(len(mb)))


def network_refusals(ex):
    """With the network layout running: who may and may not reach a host connector's TLS port."""
    pki = ex.path("pki")
    host_a = "tls://127.0.0.1:%d" % ex.port["hostA"]
    st, _, _ = demo.transport.http_request(host_a, "GET", "/v1/sessions", tls=ex.tls)
    check("net: a client certificate from the CA is let in (control)", st == 200, st)

    def refused(label, ctx):
        try:
            st, _, _ = demo.transport.http_request(host_a, "GET", "/v1/sessions", timeout=5, tls=ctx)
            check(label, False, "answered %r" % st)
        except OSError:
            check(label, True)
    refused("net: NO client certificate is refused", demo.transport.client_context(os.path.join(pki, "ca.pem")))
    demo.make_pki(os.path.join(pki, "rogue"), ["rogue"], ca_name="rogueca")
    rogue = os.path.join(pki, "rogue")
    refused("net: a certificate from ANOTHER CA is refused",
            demo.transport.client_context(os.path.join(pki, "ca.pem"), os.path.join(rogue, "rogue.crt"),
                                          os.path.join(rogue, "rogue.key")))
    try:
        s = demo.transport.connect(ex.admin_at, 5, demo.transport.client_context(os.path.join(pki, "ca.pem")))
        s.sendall(b"show info\n")
        out = s.recv(4096)
        s.close()
        check("net: the runtime API refuses a client with no certificate", not out, repr(out[:40]))
    except OSError:
        check("net: the runtime API refuses a client with no certificate", True)
    s = socket.create_connection(("127.0.0.1", ex.port["hostA"]), timeout=5)
    try:
        s.sendall(b"GET /v1/sessions HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        got = b""
        try:
            while True:
                c = s.recv(4096)
                if not c:
                    break
                got += c
        except OSError:
            pass
    finally:
        s.close()
    check("net: plain HTTP to the TLS port gets no answer", not got.startswith(b"HTTP/"), repr(got[:40]))
    # An IMPOSTOR host connector: a certificate from another CA, answering health checks with 200.
    # Point hostA at it through the runtime API; HAProxy must refuse to trust it (verify required).
    import http.server
    import threading

    class Health(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
    imp = demo.transport.listen("tls://127.0.0.1:0", Health,
                                demo.transport.server_context(os.path.join(rogue, "rogue.crt"),
                                                              os.path.join(rogue, "rogue.key")))
    threading.Thread(target=imp.serve_forever, daemon=True).start()
    try:
        out = ex.admin("set server pool_reviewers/hostA addr 127.0.0.1 port %d" % imp.server_address[1])
        check("net: hostA re-pointed at the impostor (setup)", "changed" in out.lower() or "no need" in out.lower()
              or out.strip() == "", repr(out))

        def op_state():
            for line in ex.admin("show servers state pool_reviewers").splitlines():
                f = line.split()
                if len(f) > 10 and f[1] == "pool_reviewers" and f[3] == "hostA":
                    return f[5]
        check("net: HAProxy marks an impostor connector DOWN (it checks the certificate)",
              demo.wait_for(lambda: op_state() == "0", 8), repr(op_state()))
    finally:
        imp.shutdown()
        imp.server_close()
    try:
        demo.transport.http_request("tls://127.0.0.1:%d" % ex.port["vip"], "POST", "/v1/msg", b"{}", timeout=5,
                                    tls=demo.transport.client_context())
        check("net: a sender that does not trust the CA does not connect", False)
    except OSError:
        check("net: a sender that does not trust the CA does not connect", True)


def test_scenario(network=False):
    run = tempfile.mkdtemp(prefix="mailboat-example-test-", dir=os.environ.get("XDG_RUNTIME_DIR"))
    ex = demo.Example(run, network=network).start()
    try:
        f = demo.scenario(ex, say=lambda *a: None)
        if network:
            network_refusals(ex)
    finally:
        ex.stop()
        shutil.rmtree(run, ignore_errors=True)
    st, a = f["alice_first"]
    check("alice's first message is delivered to a session", st == 200 and a in sum(demo.SESSIONS.values(), []),
          repr(f["alice_first"]))
    st, b = f["bob_first"]
    check("bob gets a DIFFERENT session", st == 200 and b not in (a, None, "fallback"), repr(f["bob_first"]))
    check("PERSISTENCE: alice's next two go to her busy session",
          f["alice_more"] == [(200, a), (200, a)], repr(f["alice_more"]))
    check("and queue there in order", f["alice_inbox"] == [("alice", "a1"), ("alice", "a2"), ("alice", "a3")],
          repr(f["alice_inbox"]))
    st, c, third = f["carol"]
    check("a new client gets the idle session left", (st, c) == (200, third), repr(f["carol"]))
    check("all busy: a new client's message is held by the fallback", f["dave"] == (200, "fallback"), repr(f["dave"]))
    check("the first session to come free claims it", f["dave_claimed_by"] == b, repr(f["dave_claimed_by"]))
    check("PERSISTENCE through the fallback: dave's next message follows him",
          f["dave_again"] == (200, b), repr(f["dave_again"]))
    auth = f["auth"]
    check("auth: unknown sender 401", auth["unknown"] == 401, repr(auth))
    check("auth: unsigned 401", auth["unsigned"] == 401, repr(auth))
    check("auth: another's key 401", auth["forged"] == 401, repr(auth))
    check("auth: signed 200, replay 401", (auth["first"], auth["replay"]) == (200, 401), repr(auth))
    st, moved, st2, stays, gone = f["alice_moved"]
    check("session gone: the client moves to a live one",
          st == 200 and moved not in (gone, None, "fallback"), repr(f["alice_moved"]))
    check("and stays on it", (st2, stays) == (200, moved), repr(f["alice_moved"]))


def main():
    test_rules_identical()
    if not shutil.which(demo.HAPROXY) and not os.access(demo.HAPROXY, os.X_OK):
        print("SKIP scenario: no HAProxy (set MAILBOAT_HAPROXY)")
    else:
        test_scenario()
        if shutil.which("openssl"):
            test_scenario(network=True)
        else:
            print("SKIP network layout: no openssl command")
    if FAILED:
        print("FAILED %d of %d" % (len(FAILED), PASSED + len(FAILED)))
        sys.exit(1)
    print("ok: %d checks" % PASSED)


if __name__ == "__main__":
    main()
