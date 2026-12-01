#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""transport.py -- where each piece listens, and how it connects: unix sockets or TLS.

Every address in the connector takes one of these forms:

  /path/to/socket  or  unix:/path      a unix socket on this machine (mode 0600)
  tls://host:port                      TCP with TLS, for pieces on different machines
  tcp://127.0.0.1:port                 plain TCP, LOOPBACK ONLY (tests, a local relay)

The rules, so that a network address can never be opened by accident:
  - plain TCP is refused for anything but a loopback address, as client or server;
  - a TLS LISTENER on a non-loopback address must require client certificates
    (mutual TLS): the mailbox API behind it would otherwise be open to the network;
  - a TLS client verifies the server's certificate against a CA (default: the
    system's), and may present its own certificate for mutual TLS.

Standard library only.
"""

import ipaddress
import os
import socket
import socketserver
import ssl
import stat
import sys


class Target:
    def __init__(self, kind, path=None, host=None, port=None):
        self.kind, self.path, self.host, self.port = kind, path, host, port

    def __repr__(self):
        return self.path if self.kind == "unix" else "%s://%s:%d" % (self.kind, self.host, self.port)


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def split_hostport(s):
    if s.startswith("["):                       # [v6]:port
        host, _, port = s[1:].partition("]:")
    else:
        host, _, port = s.rpartition(":")
    if not host or not port.isdigit() or not 0 <= int(port) < 65536:     # 0: any free port (listeners)
        raise ValueError("expected host:port, got %r" % s)
    return host, int(port)


def parse_target(s):
    """A Target from an address string (see the module docstring)."""
    if s.startswith("tls://"):
        host, port = split_hostport(s[6:])
        return Target("tls", host=host, port=port)
    if s.startswith("tcp://"):
        host, port = split_hostport(s[6:])
        if not is_loopback(host):
            raise ValueError("plain TCP is for loopback only (%s); use tls://" % host)
        return Target("tcp", host=host, port=port)
    if s.startswith("unix:"):
        s = s[5:]
    if not s or "://" in s:
        raise ValueError("not an address: %r" % s)
    return Target("unix", path=s)


def client_context(ca=None, cert=None, key=None):
    """TLS for a client: verify the server (against `ca`, else the system's CAs);
    present `cert`/`key` for mutual TLS when given."""
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert:
        ctx.load_cert_chain(cert, key)
    return ctx


def server_context(cert, key, client_ca=None):
    """TLS for a listener. With `client_ca`, every client must present a certificate it signed."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    if client_ca:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(client_ca)
    return ctx


def connect(target, timeout=30.0, tls=None):
    """A connected socket to `target` (a Target or an address string)."""
    t = parse_target(target) if isinstance(target, str) else target
    if t.kind == "unix":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(t.path)
        except OSError:
            s.close()
            raise
        return s
    s = socket.create_connection((t.host, t.port), timeout=timeout)
    if t.kind == "tls":
        try:
            s = (tls or client_context()).wrap_socket(s, server_hostname=t.host)
        except OSError:
            s.close()
            raise
    return s


def http_request(target, method, path, body=b"", timeout=30.0, headers=(), tls=None):
    """Minimal HTTP/1.1 to any target. Returns (status, headers, body)."""
    extra = "".join("%s: %s\r\n" % kv for kv in headers)
    head = ("%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
            "%sContent-Length: %d\r\nConnection: close\r\n\r\n" % (method, path, extra, len(body)))
    s = connect(target, timeout, tls)
    try:
        s.sendall(head.encode("ascii") + body)
        chunks = []
        while True:
            c = s.recv(65536)
            if not c:
                break
            chunks.append(c)
    finally:
        s.close()
    raw_head, _, payload = b"".join(chunks).partition(b"\r\n\r\n")
    lines = raw_head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    got = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        got[k.strip().lower()] = v.strip()
    if got.get("transfer-encoding", "").lower() == "chunked":
        payload = dechunk(payload)
    return status, got, payload


def dechunk(data):
    out, i = [], 0
    while True:
        j = data.index(b"\r\n", i)
        size = int(data[i:j].split(b";")[0], 16)
        if size == 0:
            return b"".join(out)
        out.append(data[j + 2:j + 2 + size])
        i = j + 2 + size + 2


class _Quiet:
    daemon_threads = True

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError, ssl.SSLError)):
            return
        super().handle_error(request, client_address)


class UnixHTTPServer(_Quiet, socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    pass


class TCPHTTPServer(_Quiet, socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    tls = None

    def finish_request(self, request, client_address):
        # The TLS handshake runs here, in the request's own thread, so a slow or
        # silent client cannot hold up the accept loop.
        if self.tls is not None:
            request.settimeout(10)
            try:
                request = self.tls.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                return
            request.settimeout(None)
        super().finish_request(request, client_address)


def listen(target, handler, tls=None):
    """A server on `target` (Target or string); the caller runs serve_forever()."""
    t = parse_target(target) if isinstance(target, str) else target
    if t.kind == "unix":
        if os.path.exists(t.path):
            if not stat.S_ISSOCK(os.lstat(t.path).st_mode):
                raise ValueError("%s exists and is not a socket; refusing to remove it" % t.path)
            os.unlink(t.path)
        old = os.umask(0o177)
        try:
            server = UnixHTTPServer(t.path, handler)
        finally:
            os.umask(old)
        os.chmod(t.path, 0o600)
        return server
    if t.kind == "tls":
        if tls is None:
            raise ValueError("%r needs a certificate and key (--tls-cert, --tls-key)" % t)
        if not is_loopback(t.host) and tls.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("%r is a network address: it must require client certificates "
                             "(--tls-client-ca), or anyone on the network could reach it" % t)
    server = TCPHTTPServer((t.host, t.port), handler)
    server.tls = tls if t.kind == "tls" else None
    return server


def where(server):
    """A printable address for a server built by listen()."""
    if isinstance(server, UnixHTTPServer):
        return server.server_address
    host, port = server.server_address[:2]
    return "%s://%s:%d" % ("tls" if server.tls else "tcp", host, port)
