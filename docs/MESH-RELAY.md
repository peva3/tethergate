# Mesh Relay — Scoping and Design

> **Status:** proposed, not implemented. This document scopes a resilience feature
> and records the security tradeoffs. Nothing here changes the current server, agent,
> MCP tools, policy, or data model.

## Short recommendation

Build a **relay transport**, not a command-routing mesh.

A node that cannot reach the Tethergate server opens a connection to a reachable
peer's private relay port. That peer blindly pipes TCP bytes to the server's existing
mTLS control port. The unreachable node then performs its normal end-to-end TLS
handshake with the server through that pipe.

```text
B ── TCP to A:8790 ──> A relay proxy ── TCP to server:8788 ──> server
│                                                               │
└──────────── inner TLS: B <-> server, end to end ──────────────┘
```

A sees only ciphertext. B still presents its own client certificate to the server.
The server still sees B as an ordinary online node. Commands and results flow
normally in both directions.

This gives the resilience of a peer-assisted path without changing authentication,
session grants, audit, or node policy.

## Important reframing

The current server **never dials nodes**. Every node dials the server and keeps an
outbound mTLS session open. Therefore "the server cannot reach node B" really means
"B's outbound session to the server is down."

The cleanest fix is to give B another way to dial the server through A. The server
does not need a routing table, a peer graph, or a new "execute command via A"
protocol.

This is the key distinction:

- **Relay transport:** B gets a normal server session through A. Existing auth,
  session grants, audit, and node policy work unchanged.
- **Application relay:** A receives `exec` for B and forwards it. This requires new
  routing, new authorization for A, and extra encryption to stop A from reading or
  altering commands.

Application relay is larger and weaker for this use case. Relay transport is smaller
and preserves end-to-end confidentiality.

## Proposed data path

1. B's direct connection to the server fails.
2. B tries its cached relay candidates: `A:8790`, `C:8790`, and so on.
3. A accepts the TCP connection and opens a TCP connection to the server's control
   port.
4. A pipes bytes in both directions. It does not parse Tethergate messages.
5. B performs its normal TLS handshake with the server over that pipe.
6. The server validates B's client certificate and sees B online.
7. `remote_node_exec` works as it does today: server → A's TCP pipe → B → result back
   through A.
8. B periodically retries a direct connection and returns to direct when it works.

The server's existing duplicate-connection handling already covers the switch: B's
new session replaces the old one.

### What A can and cannot do

A is a **fixed-target TCP proxy**:

- It can accept a connection from B and dial the configured server control address.
- It pipes bytes; it does not terminate B's TLS session.
- It does not accept a client-supplied destination. There is no arbitrary forwarding.
- It cannot read commands or results.
- It cannot silently alter commands or results without breaking TLS integrity.
- It can drop, delay, or refuse traffic, so it is trusted for availability, not
  confidentiality or integrity.

The last point is the explicit trust boundary. A compromised relay can cause an
outage; it cannot decrypt or forge a session.

## Security model

| Concern | Result |
|---|---|
| Can A read commands? | No. A only forwards TLS ciphertext. |
| Can A alter commands or results? | No. TLS integrity detects modification. |
| Can A impersonate B? | No. A does not have B's private key. |
| Can A impersonate the server? | No. B verifies the server certificate against the CA. |
| Can an unauthorized LAN host use A as a proxy? | It can connect, but the server rejects it without a valid node certificate. |
| Can a rogue LLM bypass policy through a relay? | No. B still enforces its local hard-floor policy, and the server still enforces session grants. |
| Can A execute commands on B? | No. A is only a byte pipe. |
| What metadata does A learn? | B's IP, connection timing, and traffic volume. It cannot see command contents. |

The relay must not become an open TCP proxy:

- Fixed destination only: the configured server control host/port.
- Private-address bind only; public and wildcard binds are refused.
- Source restrictions to LAN/Tailscale ranges.
- Maximum concurrent connections and per-source connections.
- Handshake, idle, and total connection timeouts.
- No payload logging; only connection metadata and byte counts.
- Relay disabled unless the agent has a healthy direct session to the server.

### Revocation

The current revocation model closes A's server connection. The relay should follow the
same rule:

- When A loses its server session or is revoked, A stops accepting new relay
  connections and closes existing relay pipes.
- B then retries direct or another candidate.
- B's own certificate is still checked by the server on every new session, so
  revoking B blocks it through any relay.

A malicious or compromised A can continue proxying after revocation unless the relay
path is attested. That is an accepted limitation of phase 1. Phase 3 can add relay
attestation if strict relay revocation is required.

## What changes in Tethergate

### Agent

New config fields:

```json
{
  "relay_enabled": true,
  "relay_port": 8790,
  "relay_bind": "auto",
  "relay_candidates": [
    {"name": "relay-a", "host": "100.x.y.z", "port": 8790},
    {"name": "relay-b", "host": "192.168.1.10", "port": 8790}
  ]
}
```

Behavior:

- Start the relay proxy listener on a private interface.
- Prefer a direct server connection.
- On direct failure, try candidates in order with timeout and backoff.
- Remember the last working candidate.
- Retry direct periodically and switch back when stable.
- Advertise relay endpoints and relay capability in `hello`.
- Disable the relay listener while the agent itself is relayed, to avoid relay chains
  in the first version.

The relay proxy can bind the same private source IP the agent uses for its server
connection. That avoids guessing which interface is the Tailscale or LAN address.

### Server

Relatively small changes:

- Accept optional hello fields: `capabilities`, `relay_endpoints`, `transport`, and
  `relay_via`.
- Track transport metadata in memory for `node list` and `status`.
- Include `transport: direct|relay` and the relay endpoint in connect/exec audit
  payloads.
- Push a `relay_candidates` message to agents after `hello_ack`; agents persist it.
- Filter advertised relay endpoints to private addresses only.
- No new MCP tools.
- No server-side command routing.
- No change to session grants, mTLS validation, or policy.

### Installer and configuration

Global server config:

```bash
TETHER_RELAY_ENABLED=true
TETHER_RELAY_PORT=8790
TETHER_RELAY_CANDIDATES=relay-a.tailnet:8790,192.168.1.10:8790
```

The installer seeds the first candidate list. After that, the server can push the
current list. B caches it so it can still try relays after losing its direct session.

`tethergate node list` gains a transport column, for example:

```text
NAME         ONLINE  TRANSPORT        HOSTNAME
workstation  yes     direct           workstation
laptop       yes     relay:relay-a    laptop
```

## Discovery and "A can see B"

There are two different ideas here:

1. **B connects through A.** This is the phase-1 solution. A does not need to tell the
   server it can see B; B simply appears online through A. This is the strongest and
   simplest signal.
2. **A actively probes B and reports reachability.** This is useful telemetry, but by
   itself it does not let the server send commands to B. It can tell the operator
   "A can reach B's relay port," and it can help choose candidates.

A future `peer_report` message could look like:

```json
{
  "type": "peer_report",
  "reporter": "relay-a",
  "target": "laptop",
  "endpoint": "100.x.y.z:8790",
  "reachable": true,
  "rtt_ms": 12
}
```

This belongs in phase 2 as observability and diagnostics, not as the command path.

### Candidate discovery

1. Static `TETHER_RELAY_CANDIDATES` seeds first boot.
2. Each direct-connected relay advertises private `relay_endpoints` in `hello`.
3. The server pushes the current candidate list to capable agents.
4. Agents persist the list in a 0600 cache file.
5. When direct fails, the agent tries cached candidates and records the last success.
6. The agent filters itself and (in phase 1) any currently relayed peer out of the
   candidate set.

Candidate endpoints may include a Tailscale IP, a MagicDNS name, and a LAN IP. The
agent should try them in a stable order and prefer the last successful endpoint while
direct is unavailable.

## The important limitation

This works when **B can reach A**. On a normal LAN or tailnet, reachability is usually
bidirectional, so that is the common case.

It does **not** solve the asymmetric case where A can reach B but B cannot reach A.
That requires a reverse relay:

- A connects to B's relay listener.
- B accepts, authenticates A, and uses that inbound socket as a transport to the
  server through A.
- This is TLS-in-TLS and substantially more complex.

If one-way reachability is a hard requirement, that is a phase-3 feature. If B is
powered off or its agent is dead, no relay can help.

## Tailscale may already solve part of this

Before building custom relay code, test whether Tailscale is already doing what is
needed:

- `tailscale ping <node>` — direct vs DERP relay
- `tailscale status`
- Tailscale ACLs between server and node
- Whether the failure is a node→server ACL block or an actual path outage

If Tailscale DERP is available and allowed, it already provides encrypted relayed
paths. A custom relay is most useful for split LAN/tailnet setups, ACL-restricted
environments, or nodes where Tailscale is not the transport.

## Alternatives considered

| Option | Assessment |
|---|---|
| Relay transport through a peer (this proposal) | Best fit. Minimal server change, preserves end-to-end TLS, reuses all auth and policy. Requires a private relay listener and B→A reachability. |
| Application-level command relay | Server sends `exec` to A, A forwards to B. More routing code, needs end-to-end encryption inside the relay, and gives A a chance to affect command handling. Not recommended for phase 1. |
| Full peer-to-peer mesh with multi-hop routing | Handles more topologies, but adds route discovery, loop prevention, key management, and much more testing. Overkill for the stated outage case. |
| SSH jump host | Reintroduces SSH keys and an inbound SSH surface, which this project explicitly avoids. |
| Tailscale/WireGuard overlay | Already solves many NAT and relay cases. Prefer this when the network is fully on Tailscale. Custom relay is for split paths. |

## Failure behavior

| Failure | Expected behavior |
|---|---|
| B's direct server path fails | B tries cached relay candidates. |
| A goes offline | B closes the relayed session and tries another candidate or direct. |
| A is revoked | Server closes A; A stops relaying; B falls back. |
| B is revoked | Server rejects B's certificate on direct and relayed paths. |
| Direct path returns | B switches back to direct; server replaces the old session. |
| Candidate list is stale | B tries each candidate, then backs off; operator can update the list. |
| Relay port is public-bound | Agent refuses to start the relay listener. |
| Relay connection is idle | Relay closes it after a timeout longer than the heartbeat interval. |
| Relay chains form | Phase 1 disables the listener on a relayed agent; phase 3 may add TTL/loop prevention. |

The agent should keep one active session at a time. A relay switch may cause a brief
gap; the server's existing duplicate-session replacement handles reconnects.

## Phased scope

### Phase 0 — validate the premise (about 0.5 day)

- Reproduce a real "B cannot reach server, but B can reach A" scenario.
- Confirm whether Tailscale DERP or ACL changes already fix it.
- Decide whether a new private inbound port on relay nodes is acceptable.

### Phase 1 — relay transport (roughly 7–10 engineering days)

- Agent relay listener and fixed-target TCP proxy.
- Private-bind validation, connection limits, timeouts, source filtering.
- Direct-first / relay-fallback connection logic.
- Candidate cache and server-pushed candidate list.
- Hello capability and transport metadata.
- Server audit/status/list changes.
- Installer and `.env` configuration.
- Unit, integration, failover, revocation, and real-node tests.
- Documentation and security-model update.

### Phase 2 — peer visibility (roughly 3–5 days)

- Optional `peer_report` probes between relay candidates.
- In-memory or TTL-backed reachability table.
- `status`/`node list` diagnostics such as "A can reach B, but B has no active
  transport."
- Candidate ordering based on observed reachability.
- No change to the command path.

### Phase 3 — asymmetric / reverse relay (roughly 2–3 weeks)

- A dials B's relay listener.
- Outer relay authentication and inner TLS to the server.
- Relay attestation so the server can identify and revoke the relay path.
- Optional multi-hop with loop prevention and TTL.

Phase 3 should not be approved unless one-way reachability or multi-hop is a real
requirement.

## Testing strategy

### Unit tests

- Relay bind validation rejects public, wildcard, and non-private addresses.
- Relay proxy only dials the configured server control endpoint.
- Connection limits, source filtering, and idle timeouts.
- Candidate parsing rejects malformed and public endpoints.
- Agent never relays through itself or a relayed peer (phase 1).

### Integration tests

- Start a server and two agents, A and B.
- Block B's direct route to the server control port with a network namespace or
  firewall rule.
- Allow B→A and A→server.
- Verify B appears online, `remote_node_exec` works, and the result returns.
- Verify a sentinel command does not appear in A's logs.
- Verify session gating and `rm -rf /` denial still work through the relay.
- Kill A and verify B retries direct or another candidate.
- Revoke A and verify B falls back; revoke B and verify both paths fail.
- Verify relay port refusal for public binds and max-connection limits.

### Real-node test

Use two nodes/containers with a blocked direct path. Install the agent on B with A as
the relay candidate. Run:

- `uname -a` through the relay
- `id`
- `systemctl is-active tethergate-agent`
- a policy-denied command
- `tethergate audit verify`
- a revocation and failover test

Then remove the agent and relay configuration.

## Acceptance criteria for phase 1

- With B's route to `server:8788` blocked, but B→A:8790 and A→server healthy, B appears
  online within one heartbeat interval and executes commands normally.
- B's commands and results are end-to-end TLS; A's logs do not contain command text.
- A cannot alter a command without breaking the TLS session.
- Session gating still denies an ungranted session through a relay.
- B's local policy still denies `rm -rf /` through a relay.
- Revoking B blocks it through both direct and relayed paths.
- Revoking A causes B to fall back to direct or another relay.
- Relay port refuses public/wildcard binds and cannot be used as a general-purpose
  proxy.
- Direct connections remain unchanged when no relay is needed.
- No new MCP tools are exposed.

## Decisions needed

1. Is a new **private inbound relay port** on relay-enabled nodes acceptable? This is
   the main tradeoff versus the current "no inbound ports" property.
2. Should every node be a relay candidate, or only explicitly designated relay nodes?
3. Is **B→A** enough (normal bidirectional LAN/tailnet), or is the asymmetric **A→B**
   case required?
4. Are static candidate lists enough, or is server-pushed/dynamic candidates required?
5. Is single-hop enough, or is multi-hop genuinely required?
6. Should relay reachability be observable in `node list`/`status`, or is automatic
   failover enough?

## Recommendation

Approve **phase 1 only**:

- Fixed-target relay transport.
- Direct-first failover.
- Private binds and connection limits.
- End-to-end TLS through the relay.
- No server-side routing graph.
- No new MCP tools.
- No policy or session-grant changes.

This delivers most of the resilience with a fraction of the complexity and keeps
every existing security boundary intact. Revisit phase 2 only if operators need
reachability diagnostics; revisit phase 3 only if one-way reachability or multi-hop is
a hard requirement.
