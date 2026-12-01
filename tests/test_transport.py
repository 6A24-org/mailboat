#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""Tests for transport.py: the address rules that keep a network address from opening by accident.

In-process, standard library only (no certificates, no HAProxy). The TLS paths
themselves are tested end to end in test_connector_example.py.

Run: python3 tests/test_transport.py
"""

import os
import shutil
import socket
import ssl
import sys
import tempfile
import http.server

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "connector"))
import transport  # noqa: E402

PASSED, FAILED = 0, []


def check(name, cond, detail=""):
    global PASSED
    if cond:
        PASSED += 1
    else:
        FAILED.append(name)
        print("FAIL:", name, detail)


def refuses(name, fn, *args):
    try:
        fn(*args)
        check(name, False, "accepted")
    except ValueError:
        check(name, True)


def test_parse():
    t = transport.parse_target("/run/x.sock")
    check("bare path is a unix socket", (t.kind, t.path) == ("unix", "/run/x.sock"))
    check("unix: prefix", transport.parse_target("unix:/a").path == "/a")
    t = transport.parse_target("tls://10.0.0.5:8443")
    check("tls host:port", (t.kind, t.host, t.port) == ("tls", "10.0.0.5", 8443))
    t = transport.parse_target("tls://[::1]:9")
    check("tls [v6]:port", (t.host, t.port) == ("::1", 9))
    check("tcp to loopback is allowed", transport.parse_target("tcp://127.0.0.1:80").kind == "tcp")
    check("tcp to localhost is allowed", transport.parse_target("tcp://localhost:80").kind == "tcp")
    refuses("plain TCP to a network address is refused", transport.parse_target, "tcp://10.0.0.5:80")
    refuses("plain TCP to 0.0.0.0 is refused", transport.parse_target, "tcp://0.0.0.0:80")
    refuses("an unknown scheme is refused", transport.parse_target, "http://10.0.0.5:80")
    for bad in ("tls://host", "tls://host:x", "tls://host:70000", "tls://:80", ""):
        refuses("bad address %r refused" % bad, transport.parse_target, bad)


def test_listen_rules():
    h = http.server.BaseHTTPRequestHandler
    try:
        transport.listen("tls://127.0.0.1:0", h, None)
        check("a tls:// listener needs a certificate", False)
    except ValueError as e:
        check("a tls:// listener needs a certificate", "certificate" in str(e), str(e))
    plain_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)          # no client verification
    try:
        transport.listen("tls://0.0.0.0:0", h, plain_tls)
        check("a NETWORK tls:// listener must require client certificates", False)
    except ValueError as e:
        check("a NETWORK tls:// listener must require client certificates", "client certificates" in str(e), str(e))
    s = transport.listen("tls://127.0.0.1:0", h, plain_tls)
    check("a LOOPBACK tls:// listener may skip client certificates", s.tls is plain_tls)
    s.server_close()
    s = transport.listen("tcp://127.0.0.1:0", h)
    check("plain TCP on loopback is allowed", s.tls is None and transport.where(s).startswith("tcp://127.0.0.1:"))
    s.server_close()
    d = tempfile.mkdtemp()
    try:
        p = os.path.join(d, "x.sock")
        s = transport.listen(p, h)
        check("unix socket is mode 0600", (os.stat(p).st_mode & 0o777) == 0o600, oct(os.stat(p).st_mode))
        s.server_close()
        f = os.path.join(d, "file")
        open(f, "w").close()
        refuses("an existing NON-socket file is never replaced", transport.listen, f, h)
        check("and is left alone", os.path.isfile(f))
    finally:
        shutil.rmtree(d)


def test_client_side():
    ctx = transport.client_context()
    check("client verifies servers by default", ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname)
    check("client refuses TLS below 1.2", ctx.minimum_version >= ssl.TLSVersion.TLSv1_2)
    try:
        transport.connect("tcp://10.0.0.5:80")
        check("connect refuses plain TCP off loopback", False)
    except ValueError:
        check("connect refuses plain TCP off loopback", True)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        try:
            transport.connect("tls://127.0.0.1:%d" % port, timeout=1)
            check("a server that never answers TLS is not trusted", False)
        except (OSError, ssl.SSLError):
            check("a server that never answers TLS is not trusted", True)
    finally:
        srv.close()


def main():
    test_parse()
    test_listen_rules()
    test_client_side()
    if FAILED:
        print("FAILED %d of %d" % (len(FAILED), PASSED + len(FAILED)))
        sys.exit(1)
    print("ok: %d checks" % PASSED)


if __name__ == "__main__":
    main()
