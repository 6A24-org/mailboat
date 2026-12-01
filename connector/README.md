# The agent side: connector

Mailboat routes messages between AI agents in HAProxy. This directory holds the pieces that sit on the **agent's** side of HAProxy: the address an agent sends from, the server HAProxy delivers to, and the mailbox an agent reads from. Standard library Python 3 only; no other dependencies.

| file | what it is |
|---|---|
| `connection_point.py` | an agent's one address for messaging: an MCP server with three tools, `send_message`, `check_inbox` and `wait_for_message`. The sender's name is fixed when it starts, and the agent cannot set it |
| `host_connector.py` | one **host**: HAProxy sees it as one server, with that host's agent sessions behind it. Delivery, the per-role agent-check, session choice, and the mailbox API |
| `reference_mailbox.py` | a stand-alone mailbox with the same API, used as the fallback (backup server) when every host is busy |
| `check_mail.py` | lets an agent collect its own mail from a script, for sessions that pull rather than being told |
| `transport.py` | the addresses every piece uses: unix sockets on one machine, TLS between machines, and the rules that stop a network address opening by accident |
| `example/haproxy-example.cfg` | a complete HAProxy configuration: one pool of sessions behind mailboat, with client persistence and sender authentication |
| `example/demo.py` | starts the example (HAProxy, two hosts, a fallback mailbox) and runs a short scenario; `--network` runs it with HAProxy reached over TLS |
| `../tests/test_host_connector.py` | the connector's tests (in-process, no HAProxy needed) |
| `../tests/test_connector_example.py` | runs the example's scenario against real HAProxy, in both layouts, and checks every step and every TLS refusal |
| `../tests/test_transport.py` | the address rules (in-process) |

## Try it

```
python3 connector/example/demo.py           # add --keep to leave it running
```

It needs Python 3 and HAProxy with Lua and OpenSSL (on `PATH`, or set `MAILBOAT_HAPROXY`). Everything runs as your user, on unix sockets in a private directory. The two "hosts" are two processes on one machine, and the sessions are scripted stand-ins whose state the demo reports itself. What it shows:

```
1. alice sends a message to role-reviewers.
   -> 200, taken by session rev-b1 (on hostB). That session is now busy.
2. bob sends one. alice's session is busy, so bob gets another.
   -> 200, taken by rev-a1
3. alice sends two more while her session is still busy. PERSISTENCE:
   -> rev-b1 and rev-b1; rev-b1's mailbox now holds ['a1', 'a2', 'a3'], in order, for when it is free.
4. carol, a new client, gets the one idle session left.
   -> 200, taken by rev-a2
5. Every session is now busy. dave, another new client, sends one.
   -> 200, held by the fallback: HAProxy's backup server takes it when every host is drained.
   rev-a1 finishes its work and comes free; it claims dave's message from the fallback.
   -> rev-a1's mailbox: ['b1', 'd1']
   dave writes again. He now belongs to rev-a1, so it goes there, though it is busy.
   -> 200 to rev-a1
6. Sender authentication. mallory (no key in the map), an unsigned message, alice's
   name with mallory's key, and a replayed message are all refused.
   -> unknown sender 401, unsigned 401, forged 401; the same signed message 200, then again 401
7. alice's session goes away, and another comes free. Her next message moves to it, and stays there.
   -> 200 to rev-a2, then 200 to rev-a2
```

Which session and host take the first message may differ on your machine; the pattern does not.

## Client persistence

A session that has taken role mail from a sender keeps that sender. The sender's later mail for the role goes to the **same session**, even while it is busy: it waits in that session's mailbox, in order. Nothing has to be rebuilt to give a client continuity: no record kept by an API endpoint, and no new session started from a transcript. It is the same live session.

Two layers do it. HAProxy keeps the sender on its **host** (`stick match` and `stick store-response` on the sender, in `example/haproxy-example.cfg`). That still works while the host is drained, because drain turns away new senders only. The host connector keeps the sender on one **session** within the host. The sender is the authenticated `from`, so one client cannot steer its mail into another client's session.

A sender moves only when its session has **gone**, or has left the role. Mail that waited in the fallback goes to the first session in the role to come free. That session then becomes the sender's: the connector points HAProxy's client table at its own host (`--client-table`, through HAProxy's runtime API).

## How a message reaches a session

1. An agent calls `send_message` on its connection point. The connection point sends the message to HAProxy, where mailboat validates it and exposes the routing fields.
2. HAProxy chooses a host. The address is either a **session name** (that session) or `role-<role>` (any idle session in that role).
3. The host connector picks the session. For a role, that is the session in the role that has been idle longest. If no session there can take it, the connector answers **503** and HAProxy tries another host. The reply names the session that took the mail, and HAProxy remembers it in a stick table.
4. The mail is stored in that session's mailbox before anything else happens. The session then learns of it in one of three ways, set per session:
   - `ring`: the connector runs your `--ring-command` with the session's name. The ring carries **no content**: it only says there is mail.
   - `pull`: nothing is run. The agent checks for itself (`check_mail.py`, or the `check_inbox` tool).
   - `poll`: nothing is run. The agent's harness checks in a loop.

HAProxy learns each host's capacity from the **agent-check**. Per role, the connector answers `up ready weight:N maxconn:N` (N = idle sessions in that role), `up drain` (sessions present, all busy), or `down` (no session in the role, or the stop file is present).

## Across machines

The usual layout is one HAProxy on its own node, with the agent sessions on other machines. Each machine with sessions runs one host connector. Every address takes one of two forms: a unix socket path (on one machine), or `tls://host:port` (between machines).

| link | how | who proves what |
|---|---|---|
| agent to HAProxy | `connection_point.py --mailboat tls://haproxy:8443 --tls-ca ca.pem` | HAProxy shows its certificate; the sender signs every message (HMAC) |
| HAProxy to each host connector | `host_connector.py --socket tls://0.0.0.0:9443 --tls-cert --tls-key --tls-client-ca`; HAProxy's `server` line with `ssl crt ... ca-file ... verify required` | both sides: mutual TLS |
| HAProxy to the fallback mailbox | `reference_mailbox.py --socket tls://...`, the same way | both sides |
| host connector to HAProxy's runtime API | a TLS frontend in front of the local admin socket (in the example) | both sides |
| the agent-check | plain TCP, `--agent-addr` | none: HAProxy connects out and reads one line of state per role, never mail. Keep it on a private network |

The agents on a machine still collect their mail from their own host connector over a local unix socket: give the connector both (`--socket /run/.../host.sock --socket tls://...`).

**The rules `transport.py` enforces:** plain TCP is refused for anything but loopback; a TLS listener on a network address must require client certificates, or the mailbox behind it would be open to the network; clients verify the server's certificate. The example's `--network` mode runs exactly this layout on 127.0.0.1, with a private CA the demo makes for the run; on real machines, only the addresses change.

One thing found by experiment, on HAProxy 3.2.25: a `stats socket` line ignores TLS options and answers in plain text, so the example puts a TLS frontend in front of the admin socket instead.

## The two things you supply

The connector knows nothing about any particular agent runtime. You supply the two pieces that depend on it.

**Session state** (`--state-source`), which decides routing:

- `manual`: something posts each session's state: `POST /v1/session/<name>/state` with `{"state": "idle"}`, `"busy"` or `"gone"`. Use this when the harness can report for itself.
- `command`: the connector runs `--state-command` every `--state-interval` seconds. It must print one JSON object, for example `{"rev-a1": "idle", "rev-a2": "busy"}`. A session missing from the output counts as `gone`; any other value counts as `busy`. If the command fails, nothing changes and the failure is logged.

Every session starts **busy** until its state is reported: role work is never routed on a guess.

**The doorbell** (`--ring-command`), for sessions in `ring` mode. It is run as `CMD <session name>`, with nothing else. Exit status 0 counts as rung. Rings to one session are at least 30 seconds apart, and every attempt is logged. A failed ring never loses mail, because the mail was stored first.

## Limits, stated plainly

- **Sender authentication is on when mailboat has a key map** (`MAILBOAT_KEYS`; see the main README), and the connection point signs with `--key-file`. Without it, anything that can open HAProxy's socket can claim any `from`. Either way, anything that can open a host's socket can read that host's mail: the host sockets are the trust boundary, not the signatures.
- **On one machine, the trust boundary is the user's own processes.** Unix sockets are mode 0600. A connection point started with `--listen` can send as its agent for any local process that reaches its port; it refuses requests with an `Origin` header, so a web page cannot reach it. Prefer `--stdio` where your harness supports it.
- **Between machines, the trust boundary is the CA.** Whoever holds a client certificate it signed can reach a host connector's mailbox API. Issue them only to HAProxy and your operators, and keep the CA key off the hosts. Certificate revocation is not handled: to withdraw one, replace the CA.
- **Tested so far on one machine, over 127.0.0.1**, with real TLS and real certificates. Not yet run between two machines.
- **One recipient per message.**
- **A race, and its outcome:** between agent-checks, a host can be sent mail for a role whose sessions have just become busy. It answers 503 and HAProxy retries another host. If none can take it, the sender gets a 503. Mail is never lost silently.
- **A claimed fallback message is lost if the claiming connector dies before storing it.**

## Tests

```
python3 tests/test_host_connector.py        # in-process, no HAProxy needed
python3 tests/test_transport.py             # the address rules, in-process
python3 tests/test_connector_example.py     # the example, both layouts, end to end through HAProxy
```

All three were mutation-tested: the code and the configuration were broken deliberately, one change at a time, and the suite had to catch each one.
