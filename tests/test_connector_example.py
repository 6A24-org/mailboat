#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""Tests for the runnable example (connector example): HAProxy, two hosts, a fallback.

Runs the demo's own scenario against real HAProxy and checks every fact it shows:
role routing, client persistence (through a busy session, and moving only when the
session goes), the fallback when every host is busy, and sender authentication.
Also checks that the example's sender-authentication rules are IDENTICAL to
mailboat's own configuration, so the two cannot drift.

Run: python3 tests/test_connector_example.py
Needs HAProxy (Lua + OpenSSL): on PATH, or MAILBOAT_HAPROXY=/path/to/haproxy.
"""

import os
import shutil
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


def test_scenario():
    run = tempfile.mkdtemp(prefix="mailboat-example-test-", dir=os.environ.get("XDG_RUNTIME_DIR"))
    ex = demo.Example(run).start()
    try:
        f = demo.scenario(ex, say=lambda *a: None)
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
    if FAILED:
        print("FAILED %d of %d" % (len(FAILED), PASSED + len(FAILED)))
        sys.exit(1)
    print("ok: %d checks" % PASSED)


if __name__ == "__main__":
    main()
