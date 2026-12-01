# mailboat

An HAProxy Lua module that routes JSON messages on **named fields**, never on free text.

Mailboat is for load balancing and routing the traffic of **AI agents**. When agents send each other work, or call the services they depend on, mailboat lets HAProxy route each message by who sent it, who it is for, how urgent it is, and which system it belongs to. It does that with the balancing, queueing and health checking HAProxy already does well, while refusing anything ambiguous or malformed before it reaches a backend. Made the agents' only route to their backends, it also gives them a narrow, controlled path to just the services you choose.

Mailboat reads a JSON request body with a strict decoder, validates it against a message schema, and exposes the routing fields as HAProxy transaction variables. Your ACLs route on those variables. The body is forwarded to the backend unchanged, byte for byte.

This version ships two schemas: **MCP** (the Model Context Protocol; see below) and **6A24 messages** (the `c:` tags of the [6A24 Protocol 1.0](https://6a24.org/protocol)). The engine is schema-independent, and other schemas can be added beside it.

**Status:** working version. Tested on HAProxy 3.2.25; older versions are not yet tested (see Tests).

## Quick start

Needs Python 3 and HAProxy (3.2 tested) with Lua and OpenSSL, on `PATH` or named by `MAILBOAT_HAPROXY`.

```sh
python3 connector/example/demo.py      # agent sessions behind HAProxy: routing, persistence, auth
python3 connector/example/demo.py --network   # the same, with HAProxy reached over TLS
python3 tests/test_mailboat.py         # the decoder, the schemas, end to end
```

The demo puts three agent sessions on two hosts behind one address and shows role routing, client persistence, the fallback when every session is busy, and sender authentication. See `connector/README.md`.

## Why a strict decoder

A proxy that reads a body differently from the backend can be steered. Example: a body that names the same key twice. HAProxy's `json_query` converter returns the **first** value. Python's `json` module and many servers keep the **last**. So a request can be routed as one thing and executed as another. Mailboat's decoder **refuses** anything two parsers could read differently, rather than choosing a reading:

- duplicate keys, compared after unescaping (`"a"` and `"a"` are the same key)
- invalid UTF-8, overlong encodings, encoded surrogates, and lone or mis-paired `\u` surrogates
- control characters in strings
- anything RFC 8259 does not allow: comments, trailing commas, NaN and Infinity, leading zeros, a byte-order mark, trailing data

It also caps nesting depth and body size. A body larger than HAProxy's buffer arrives truncated, so mailboat refuses it rather than routing on part of a message.

## Files

| file | what it is |
|---|---|
| `mailboat/mailboat_json.lua` | the strict JSON decoder (no dependencies) |
| `mailboat/mailboat_c.lua` | the 6A24 message schema: validation and routing fields (pure Lua) |
| `mailboat/mailboat_mcp.lua` | the MCP schema: validation and routing fields (pure Lua) |
| `mailboat/mailboat.lua` | the HAProxy actions, `lua.mailboat` and `lua.mailboat_mcp` |
| `mailboat/haproxy-mailboat.cfg` | a complete, runnable configuration |
| `mailboat/test/parse_probe.lua` | test-only services used by the test suite |
| `tests/test_mailboat.py` | the test suite |
| `connector/` | the agent side: an MCP connection point, a host connector for HAProxy, and a mailbox. See `connector/README.md` |

## The message

```json
{
  "v": 1,
  "from": "sender-name",
  "to": ["recipient-a", "recipient-b"],
  "kind": "chat",
  "body": "the message, carried verbatim and never parsed for routing",
  "why": "optional",
  "c": { "x": "system:name:example.org", "p": ["self-pending-flight=iu"], "action-asked": true }
}
```

- **The envelope** (`v`, `from`, `to`, `kind`, `body`, `why`, `c`) is checked strictly, and an unknown top-level key is refused.
- **`kind`** says what the body is: `chat` or `send` for a text message (`body` is a string), or `json` for a nested JSON message in any protocol (`body` is an object or an array; see below).
- **The `c` object** follows the 6A24 Protocol's own reading rules:
  - Unknown tag keys are kept, not refused.
  - Keys are matched whole and case-insensitively.
  - A status value that is one edit from exactly one valid value is **read as that value**, and the reading is reported back (`status 'pnding' read as 'pending'`).
  - A value close to two values, or to none, is kept and reported, and never refused.
- **Scope** (`c.x`): a message scoped exactly to this system routes locally. Any other scope routes to federation, which this version refuses with 403 until it is configured deliberately.
- **Priority** comes from the status cells (`=iu`, `=i`, `=u`, `=x`, or box numbers 1 to 4) and becomes HAProxy's request priority class. Priority orders the queue; it never bypasses a check.

## Carrying other JSON protocols: `kind: "json"`

The envelope can carry any JSON agent protocol (an agent-to-agent message, an MCP request, a model API call). Set `kind` to `json` and put the foreign message in `body`, as a nested object or array. Mailboat routes on the envelope and never parses the body for routing.

**The nested message reaches the backend byte for byte.** Mailboat forwards the request untouched and adds two headers saying exactly where the body value sits in it:

| header | value |
|---|---|
| `x-mailboat-body-offset` | where the body value starts, as a 0-based byte offset |
| `x-mailboat-body-length` | how many bytes it spans |

The backend takes that slice, and it has exactly the message the sender wrote. Values the sender supplied for these headers are always removed first.

**Never strip the envelope by deleting keys and re-serialising.** Re-encoding changes bytes: key order, whitespace, number formatting, escape choices. The backend would then receive a message the sender never sent, and two parsers would read it differently again, which is the very problem the strict decoder exists to close.

Stripping the envelope inside the proxy, so the backend receives only the nested message, needs an HAProxy Lua *filter* rather than an action. That is planned, not yet built.

## MCP: route model-context traffic on what it says

Set `MAILBOAT_MCP_BACKEND` and mailboat serves an MCP endpoint at `/mcp` (Streamable HTTP). Leave it unset and `/mcp` answers 404. Checked against the MCP specification revisions **2025-06-18** and **2026-07-28**.

Every POST must be **one JSON-RPC 2.0 message**, and is refused otherwise:

- no batches (a top-level array);
- a request has `method` and an `id` that is a string or an integer, never null; a notification has `method` and no `id`; a response has an `id` and exactly one of `result` or `error`;
- `tools/call` and `prompts/get` must name their target in `params.name`, and `resources/read` in `params.uri`.

**Mirror headers must agree with the body.** Revision 2026-07-28 has clients repeat the method and target name in `Mcp-Method` and `Mcp-Name`. A header that disagrees with the body is refused, and so is a mirror header sent twice. Mailboat never picks one reading: routing always uses the validated body.

Routing fields, as variables for your ACLs and as headers for the backend:

| variable | header | value |
|---|---|---|
| `txn.mb_mcp_kind` | `x-mailboat-mcp-kind` | `request`, `notification` or `response` |
| `txn.mb_mcp_method` | `x-mailboat-mcp-method` | e.g. `tools/call` |
| `txn.mb_mcp_name` | `x-mailboat-mcp-name` | the tool or prompt name, or the resource URI |

To send particular tools to their own servers:

```
use_backend be_mcp_search if is_mcp { var(txn.mb_mcp_name) -m beg search_ }
```

**Sessions** (revision 2025-06-18): a server assigns `Mcp-Session-Id` in its reply to `initialize`. Mailboat **learns** the session from that response and sends every later request carrying it to the same server. `GET` and `DELETE` on `/mcp` carry no body and pass straight through, following the session. Without a session, requests are balanced normally.

**Refusals are JSON-RPC errors**, so an MCP client understands them: `-32700` for a body that cannot be parsed (including duplicate keys), `-32600` for an invalid message. The request's `id` is echoed when it could be read, and is `null` otherwise. A request with an `Origin` header is refused with 403, as the specification requires for DNS-rebinding protection.

## Replies carry the proxy's own status

Every reply to a message carries a `6a24-status` header, written from the proxy's side:

| outcome | HTTP | `6a24-status` |
|---|---|---|
| passed to the backend | the backend's | `c:p=self-done-flight` |
| unreadable or invalid | 400 | `c:unfamiliar c:p=other-pending-out` (fix it and send again) |
| too large | 413 | `c:unfamiliar c:p=other-pending-out` |
| scope not routed here | 403 | `c:p=self-cancel-flight c:cause=operator` |

Refusals come with a small JSON body: `{"outcome":"refused","reason":"...","c":"..."}`. When a value was read generously, a `6a24-readback` header says what was understood.

## The `c:` tags, in brief

The status values above, and the `c` object in a message, are tags from the [6A24 Protocol](https://6a24.org/protocol), a small text-native protocol for messages between agents of any kind (people, AI agents, scripts). Mailboat reads the tags from the JSON `c` object rather than from text. Each tag is a key, with or without a value. The ones mailboat uses or emits:

| tag | form | what it says |
|---|---|---|
| `p` | `<party>-<status>-<action>[=<priority>]` | where a piece of work stands. **party** is who owes the next move, counted from the writer's side: `self`, `other` or `shared`. **status** is `pending`, `working`, `hold`, `done` or `cancel`. **action** is `read` (triage), `ack`, `flight` (the work itself) or `out` (sending the result). So `self-done-flight` means "my part is done": the proxy has passed the message on. `other-pending-out` means "your move: send it again". |
| priority | `=iu`, `=i`, `=u`, `=x` (or `=1` to `=4`) | important and urgent, important, urgent, or neither, from the sender's point of view. Mailboat turns it into HAProxy's request priority class |
| `x` | `<system>:<name>:<organisation>` | the message's scope. The organisation is a domain name, the only part that may contain a dot |
| `unfamiliar` | flag | "this form is unfamiliar to me": the reader could not parse the message. It describes the reader, not the message, and the conversation carries on |
| `cause` | `self`, `peer`, `operator`, ... | who caused this state |
| `awaits` | a name | who the work is waiting on |
| `action-asked` | flag | the receiver is asked to act |

The connector (`connector/`) uses the same tags to say where mail landed: `6a24-instance-status: c:p=other-pending-read` means the session has the mail and is free to read it, and `c:p=other-working-flight` means it has the mail queued behind work in progress.

## Running it

HAProxy with Lua. Tested on **3.2.25 with Lua 5.4.8** only; earlier versions are untested. It runs as an ordinary user process:

```sh
MAILBOAT_DIR=/path/to/mailboat \
MAILBOAT_SOCK=/run/user/$UID/mailboat.sock \
MAILBOAT_BACKEND=unix@/run/user/$UID/backend.sock \
MAILBOAT_LOCAL_SCOPE=system:name:example.org \
MAILBOAT_MCP_BACKEND=127.0.0.1:8080 \
haproxy -f /path/to/mailboat/haproxy-mailboat.cfg
```

**Exposure is narrow by default.** The configuration binds a unix socket with mode 0600, and refuses any request carrying an `Origin` header, so a web page cannot reach it. Without sender authentication, `from` is self-asserted, so **a non-local listener needs sender authentication turned on first**.

**Sender authentication.** Set `MAILBOAT_KEYS` to a key map, a file of `<sender> <base64 key>` lines (mode 0600, keys of at least 32 bytes). Each sender then signs `"<unix seconds>.<body>"` with HMAC-SHA256 under its own key, and sends the seconds in `x-mailboat-ts` and the MAC, base64, in `x-mailboat-sig`. The check is done by HAProxy itself (`hmac` and `secure_memcmp`, which need a build with OpenSSL). The key is looked up from the body's own `from`, so a valid signature authenticates the sender and every byte of the body. Mailboat refuses, with 401 and one stated reason for all cases: an unknown sender, a bad signature, a timestamp more than 60 seconds from HAProxy's clock, or a signature it has already accepted (a replay). The connection point (`connector/connection_point.py --key-file`) signs for its agent, and the agent never sees the key. **Not covered:** MCP traffic on `/mcp`; key rotation (edit the map and reload); clocks more than 60 seconds apart.

**The backend owns health and stop.** Mailboat health-checks `GET /health` on the backend. While the backend answers anything but 200, mailboat refuses every message with 503 and forwards nothing. This is how a backend closes the front door.

## Tests

```sh
python3 tests/test_mailboat.py        # needs only Python 3 and HAProxy on PATH
MAILBOAT_HAPROXY=/path/to/haproxy python3 tests/test_mailboat.py
```

There are 270 checks, run **inside HAProxy**:
- the decoder against Python's `json`, including the inputs Python accepts and mailboat must refuse;
- the schema;
- end to end against a recording backend. These check that the body arrives byte for byte, that sender-supplied routing headers are stripped, that a CR LF in a value cannot inject a header, that refusals never reach the backend, that an unhealthy backend closes the door, and that sender authentication refuses unsigned, forged, altered, stale and replayed messages.

Every check family was mutation-tested: the code was broken deliberately and the suite had to catch it.

**Known gap:** the "close to two values" path in the generous reading has no test vector, because no value in the current lists sits one edit from two others; the code path is kept for future schemas. The configuration's last-resort rule (`deny 500` for a message the action did not accept) has no input that reaches it, so no test exercises it. The request priority class is set but its effect on queueing is not measured.

**Observed:** HAProxy 3.2 itself percent-encodes control characters when a sample is written into a header. Mailboat encodes them as well, for front ends that use its variables some other way.

## Licence

GNU General Public License, version 2 or (at your option) any later version. See `LICENSE`.

Copyright (C) 2026 6A24 Technologies. Written by Andromeda Turnbull and Cairn.
