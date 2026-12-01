#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 6A24 Technologies
"""Tests for host_connector.py: the harness-neutral host connector.

In-process, standard library only; no HAProxy needed. Covers session specs, the
agent-check reply, session choice, delivery modes, and the two operator hooks
(--ring-command and --state-command), each run as a real subprocess.

Run: python3 tests/test_host_connector.py
"""

import io
import os
import shutil
import sys
import tempfile
import threading
import time
from contextlib import redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "connector"))
import host_connector as hc  # noqa: E402

PASSED = 0
FAILED = []


def check(name, cond, detail=""):
    global PASSED
    if cond:
        PASSED += 1
    else:
        FAILED.append("%s %s" % (name, detail))
        print("FAIL:", name, detail)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class FakeRinger:
    def __init__(self, outcome="delivered", boom=False):
        self.calls, self.outcome, self.boom = [], outcome, boom

    def __call__(self, s):
        self.calls.append(s.name)
        if self.boom:
            raise RuntimeError("tmux exploded")
        return {"outcome": self.outcome}


def conn_with(specs, **kw):
    return hc.Connector("hostT", [hc.parse_session_spec(x) for x in specs], **kw)


# --- unit ------------------------------------------------------------------------------

def test_specs():
    s = hc.parse_session_spec("rev-1=reviewers+builders,mode=pull,sid=abc123")
    check("spec parses roles", s.roles == ["reviewers", "builders"])
    check("spec parses mode", s.mode == "pull")
    check("spec parses sid", s.sid == "abc123")
    check("spec default mode is ring", hc.parse_session_spec("x=reviewers").mode == "ring")
    check("spec parses src", hc.parse_session_spec("x=reviewers,src=command").src == "command")
    for bad in ("role-x=reviewers", "x=", "x=Reviewers", "x=reviewers,mode=shout", "bad name=reviewers", "x=reviewers,src=Bad!"):
        try:
            hc.parse_session_spec(bad)
            check("spec rejects %r" % bad, False)
        except ValueError:
            check("spec rejects %r" % bad, True)


def test_agent_reply():
    c = conn_with(["a=reviewers", "b=reviewers+builders", "c=builders"])
    check("unknown state starts busy (drain, never a guess)", c.agent_reply("reviewers") == "up drain")
    c.set_state("a", "idle")
    check("one idle -> ready weight 1", c.agent_reply("reviewers") == "up ready weight:1 maxconn:1",
          c.agent_reply("reviewers"))
    c.set_state("b", "idle")
    check("two idle -> weight 2", c.agent_reply("reviewers") == "up ready weight:2 maxconn:2")
    check("per role: builders has one idle", c.agent_reply("builders") == "up ready weight:1 maxconn:1")
    check("no session in role -> down", c.agent_reply("testers").startswith("down#no session in role testers"))
    c.set_state("a", "gone")
    c.set_state("b", "gone")
    check("all gone -> down", c.agent_reply("reviewers").startswith("down#"))
    d = tempfile.mkdtemp()
    stop = os.path.join(d, "stop")
    c2 = conn_with(["a=reviewers"], stop_file=stop)
    c2.set_state("a", "idle")
    open(stop, "w").close()
    check("stop file -> down#stopped", c2.agent_reply("reviewers") == "down#stopped")
    shutil.rmtree(d)


def test_pick():
    clk = Clock()
    c = conn_with(["a=reviewers", "b=reviewers", "c=reviewers"], clock=clk)
    c.set_state("b", "idle")
    clk.t += 5
    c.set_state("a", "idle")
    s, err = c.pick("role-reviewers")
    check("longest-idle chosen", s is not None and s.name == "b", repr(s and s.name))
    s, err = c.pick("role-builders")
    check("no idle in role -> 503", s is None and err[0] == 503)
    s, err = c.pick("zed")
    check("unknown session -> 503 (redispatch)", s is None and err[0] == 503)
    s, err = c.pick("c")
    check("named busy session still taken", s is not None and s.name == "c")


def test_land_and_modes():
    r = FakeRinger()
    c = conn_with(["ring1=reviewers", "pull1=reviewers,mode=pull", "poll1=reviewers,mode=poll"], ringer=r)
    for n in ("ring1", "pull1", "poll1"):
        c.set_state(n, "idle")
        out = c.land(c.sessions[n], "x", "chat", "hi " + n, via="role")
        check("%s delivered" % n, out["outcome"] == "delivered" and out["session"] == n)
        check("%s marked busy after role delivery" % n, c.sessions[n].state == "busy")
    check("RING mode rings once", r.calls == ["ring1"], repr(r.calls))
    check("PULL and POLL never ring", "pull1" not in r.calls and "poll1" not in r.calls)
    check("idle landing cell", out["c"] == hc.CELL_LANDED_IDLE)
    out = c.land(c.sessions["ring1"], "x", "chat", "again", via="session")
    check("busy session: no ring, busy cell", r.calls == ["ring1"] and out["c"] == hc.CELL_LANDED_BUSY)
    c.set_state("ring1", "idle")
    c.land(c.sessions["ring1"], "x", "chat", "third", via="role")
    check("minimum gap holds a second ring", r.calls == ["ring1"], repr(r.calls))
    msgs, _ = c.store.collect("ring1", 0, 50)
    check("mail stored regardless of ring", [m["body"] for m in msgs] == ["hi ring1", "again", "third"])
    boom = FakeRinger(boom=True)
    c2 = conn_with(["r=reviewers"], ringer=boom)
    c2.set_state("r", "idle")
    out = c2.land(c2.sessions["r"], "x", "chat", "kept", via="role")
    check("a failed ring never loses mail", c2.store.collect("r", 0, 5)[0][0]["body"] == "kept")
    check("a failed ring is reported", out["rang"] == "error")


def test_client_persistence():
    clk = Clock()
    c = conn_with(["a=reviewers", "b=reviewers", "x=builders"], clock=clk)
    c.set_state("a", "idle")
    clk.t += 1
    c.set_state("b", "idle")
    s, _ = c.pick("role-reviewers", "client1")
    check("first role mail: the longest-idle session", s.name == "a")
    c.land(s, "client1", "chat", "1", via="role")
    s2, _ = c.pick("role-reviewers", "client2")
    check("another client gets another session", s2.name == "b")
    c.land(s2, "client2", "chat", "1", via="role")
    s, err = c.pick("role-reviewers", "client1")
    check("PERSISTENT: same client, same session, though it is BUSY", s is not None and s.name == "a",
          repr((s and s.name, err)))
    c.land(s, "client1", "chat", "2", via="role")
    check("the persistent client's mail queues in order",
          [m["body"] for m in c.store.collect("a", 0, 9)[0]] == ["1", "2"])
    s, err = c.pick("role-reviewers", "client3")
    check("a NEW client still gets 503 when none is idle", s is None and err[0] == 503)
    c.set_state("a", "gone")
    c.set_state("b", "idle")
    s, _ = c.pick("role-reviewers", "client1")
    check("its session GONE: the client moves to a live one", s.name == "b")
    s, _ = c.pick("role-reviewers", "client1")
    check("and stays there", s.name == "b")
    c.set_state("x", "idle")
    s, _ = c.pick("role-builders", "client1")
    check("persistence is per role", s.name == "x")
    s, err = c.pick("role-reviewers")
    check("no sender: plain choice, nothing remembered", s.name == "b" and None not in [k[0] for k in c.affinity])
    c.sessions["b"].roles = ["builders"]
    c.set_state("a", "idle")
    s, _ = c.pick("role-reviewers", "client1")
    check("its session LEFT the role: the client moves", s.name == "a")


def test_register_refuses_unsafe_names():
    # the socket path does not exist: if register tried to connect, it would raise
    for evil in ("a b", "x\nclear table st", "", "a" * 65, "a;b"):
        out = hc.register("/nonexistent/admin.sock", "t", 1, [evil])
        check("register refuses %r without connecting" % evil, out == [(evil, "refused: not a plain name")], repr(out))
    try:
        hc.register("/nonexistent/admin.sock", "t", 1, ["alice"])
        check("a plain name IS sent (control)", False)
    except OSError:
        check("a plain name IS sent (control)", True)

# --- the operator hooks ----------------------------------------------------------------

def script(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(p, 0o700)
    return p


def test_ring_command():
    d = tempfile.mkdtemp()
    try:
        out = os.path.join(d, "rung")
        ok = hc.CommandRinger([script(d, "ring", 'printf "%s|" "$@" >> ' + out)])
        s = hc.Session("rev-a1", ["reviewers"], "ring")
        check("ring command: exit 0 -> delivered", ok(s) == {"outcome": "delivered"})
        check("ring command gets ONLY the session name", open(out).read() == "rev-a1|", open(out).read())
        bad = hc.CommandRinger([script(d, "bad", "echo nope >&2; exit 3")])
        r = bad(s)
        check("ring command: non-zero -> error, with stderr", r["outcome"] == "error" and "exit 3" in r["why"]
              and "nope" in r["why"], repr(r))
        slow = hc.CommandRinger([script(d, "slow", "sleep 5")], timeout=0.3)
        check("ring command: timeout -> error", slow(s)["outcome"] == "error")
        c = conn_with(["r=reviewers"], ringer=bad)
        c.set_state("r", "idle")
        res = c.land(c.sessions["r"], "x", "chat", "kept", via="role")
        check("failed ring command never loses mail",
              res["rang"] == "error" and c.store.collect("r", 0, 5)[0][0]["body"] == "kept")
    finally:
        shutil.rmtree(d)


def test_state_command():
    d = tempfile.mkdtemp()
    try:
        ss = [hc.Session(n, ["reviewers"], "pull") for n in ("a", "b", "c", "e")]
        src = hc.CommandStateSource([script(d, "st", """echo '{"a": "idle", "b": "busy", "e": "thinking"}'""")])
        got = src.states(ss)
        check("state command: idle/busy read", got["a"] == "idle" and got["b"] == "busy", repr(got))
        check("state command: missing -> gone", got["c"] == "gone")
        check("state command: unknown value -> busy (never a guess)", got["e"] == "busy")
        for body in ("exit 2", "echo not json", "echo '[1,2]'"):
            try:
                hc.CommandStateSource([script(d, "x", body)]).states(ss)
                check("state command refuses %r" % body, False)
            except Exception as e:
                check("state command refuses %r" % body, True)
                if body.startswith("echo '["):
                    check("a non-object is named as such", "JSON object" in str(e), str(e))
        # the poll loop applies it, and a failure changes nothing
        c = conn_with(["a=reviewers,src=command", "b=reviewers,src=command", "m=reviewers"])
        c.set_state("m", "idle")
        t = threading.Thread(target=hc.poll_states, args=(c, "command", src, 0.05), daemon=True)
        t.start()
        deadline = time.time() + 3
        while time.time() < deadline and c.sessions["a"].state != "idle":
            time.sleep(0.02)
        check("poll applies the command's states", c.sessions["a"].state == "idle" and c.sessions["b"].state == "busy")
        check("poll leaves other sources' sessions alone", c.sessions["m"].state == "idle")

        class Boom:
            def states(self, sessions):
                raise RuntimeError("down")
        c2 = conn_with(["a=reviewers,src=command"])
        c2.set_state("a", "idle")
        threading.Thread(target=hc.poll_states, args=(c2, "command", Boom(), 0.05), daemon=True).start()
        time.sleep(0.2)
        check("failing state source changes nothing", c2.sessions["a"].state == "idle")
    finally:
        shutil.rmtree(d)


def test_main_sources():
    try:
        with redirect_stderr(io.StringIO()):
            hc.main(["--host", "h", "--socket", "/nonexistent/x.sock", "--agent-port", "1",
                     "--session", "a=reviewers,src=nosuch"])
        check("main refuses an unknown state source", False)
    except SystemExit as e:
        check("main refuses an unknown state source", e.code == 2)
    try:
        hc.main(["--host", "h", "--socket", "/nonexistent/x.sock", "--agent-port", "1",
                 "--session", "a=reviewers", "--state-source", "command"])
        check("command source needs --state-command", False)
    except SystemExit as e:
        check("command source needs --state-command", "--state-command" in str(e.code))


def main():
    test_specs()
    test_agent_reply()
    test_pick()
    test_land_and_modes()
    test_client_persistence()
    test_register_refuses_unsafe_names()
    test_ring_command()
    test_state_command()
    test_main_sources()
    if FAILED:
        print("FAILED %d of %d" % (len(FAILED), PASSED + len(FAILED)))
        sys.exit(1)
    print("ok: %d checks" % PASSED)


if __name__ == "__main__":
    main()
