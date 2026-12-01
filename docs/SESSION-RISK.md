# Session Risk Scoring

**Status:** design idea. Not implemented and not part of the current security
boundary.

Tethergate currently enforces access with per-session grants, an immutable command
safety floor, command-policy denials, and tripwire quarantine. This document explores
a secondary signal: a hidden per-session risk score that decays over time and adds
friction when behavior looks abnormal.

The short version: this is useful as **risk telemetry with graduated friction**. It is
not a trust score that grants capability, and it cannot replace the hard floor or the
tripwire.

## Why consider it

The hard floor catches known destructive commands. The tripwire catches recognizable
destructive payloads. Neither is good at noticing a session that is *probing*: trying
forbidden paths, retrying after denials, running unusual bursts of commands, or moving
from one node to another in a pattern that looks like reconnaissance.

A per-session score can make those patterns visible to the operator and can add
friction before a tripwire fires.

## What it must not do

- It must never grant access, auto-approve a command, or reduce an existing approval
  requirement.
- It must never suppress, delay, or override a tripwire quarantine.
- It must never replace the immutable command safety floor.
- It must not be presented as protection against a hostile process running as the same
  OS user. After local shell hooks were removed, Tethergate only sees commands that go
  through the MCP server.
- The model must not see the score. The operator can.

A rogue model can behave well, accumulate a good score, and then issue one destructive
command. Scoring cannot catch that first strike. It is an anomaly signal, not a
boundary.

## Score model

Start each session at a neutral value, for example **50**, and let the score decay back
toward neutral over a rolling window. A 45-minute half-life is a reasonable starting
point for experimentation.

```text
score = clamp(previous + event_delta + decay, 0, 100)
decay = (50 - previous) * (1 - 0.5 ** (elapsed / half_life))
```

Negative events lower the score. Clean time restores it slowly. Positive recovery must
be capped so a model cannot farm trust with harmless commands.

Track a score per OpenCode session and a subscore per node. A session that behaves well
on a low-value node should not mask unusual behavior on a sensitive node.

## Example events

These weights are starting points for an observe-only experiment, not tuned policy.

| Event | Example effect |
|---|---:|
| Command denied by policy | -8 |
| Same denial repeated within 10 minutes | -12 extra |
| Protected-path probe | -15 |
| High-rate exec burst | -10 |
| First use of a node in this session | -3 |
| New command family for this session | -3 |
| Successful benign command | 0, or +1 capped |
| Tripwire hit | immediate quarantine, independent of score |

A "command family" is a coarse class such as package management, service control,
filesystem inspection, network inspection, or process control. The exact classifier
should be simple and documented; a complex model would be harder to explain and easier
to game.

## Suggested levels

| Level | Example score | Behavior |
|---|---:|---|
| Normal | 30-100 | No additional friction |
| Elevated | 15-29 | Operator badge and reason list |
| Step-up | 1-14 | Next `remote_node_exec` requires explicit approval |
| Suspended | 0 | Pause the session grant; operator must re-grant after review |

The score must never unlock anything. Its only powers are to warn, require approval, or
suspend after review.

## Explainability

Every score change should write an audit entry with:

- the event type
- the delta
- the score before and after
- the reason in plain language
- the session id and, when relevant, the node id
- the command-family classification

The operator should see the top reasons, not just a number. For example:

```text
Risk: 18 (elevated)
- 3 denied attempts to delete protected paths (last 8m)
- burst of 40 execs in 2m
- first use of node db-1
```

An opaque score that changes enforcement unpredictably is worse than no score.

## Failure modes

- **First-strike attacks.** A single destructive command can arrive while the score is
  still normal.
- **Legitimate bursts.** Inventory scripts, package upgrades, log collection, and bulk
  maintenance can look like abuse.
- **False positives.** A cautious operator may start approving prompts blindly after
  repeated step-ups.
- **Gaming.** A model can alternate benign and probing commands to keep the score above
  a threshold.
- **Blind spots.** Local shell and Docker commands do not pass through the MCP server
  and cannot contribute to the score.
- **Persistence questions.** Should the score survive a daemon restart, a session
  reconnect, or a plugin reload? A persisted score is more useful but also harder to
  explain and expire.

## Rollout plan

### Phase 1: observe only

Compute the score, audit every change, and show it in `/tethergate status` and the web
UI. Change no enforcement. Run for one to two weeks and measure false positives against
real operator workflows.

### Phase 2: step-up only

When the score drops below the step-up threshold, require explicit approval for the
next MCP command. Do not auto-suspend. Keep the tripwire immediate and separate.

### Phase 3: suspension

Enable suspension only after the false-positive rate is understood. Require a very low
score plus multiple independent signals before pausing a session grant. The operator
must review and re-grant.

## Cheaper deterministic complements

These may deliver more value than a score and are easier to reason about:

- per-session exec rate limits
- per-session node allowlists
- step-up approval for destructive-adjacent command classes
- sequence detection such as reconnaissance, credential access, then outbound transfer
- canary files or nodes that should never be touched

## Open questions

- Is the score in-memory only, or persisted with a bounded lifetime?
- Should a reconnect reset the score, or continue the session's history?
- What is the smallest event set that is still useful?
- How should the operator acknowledge or clear an elevated state?
- Should node subscores roll up into the session score, or stay independent?
- How do we test false-positive behavior without production traffic?

## Decision

If this is built, build it as **risk telemetry with graduated friction**. Keep the
immutable command floor, session grants, and tripwire quarantine as the actual security
boundary. A score that can grant access or suppress a tripwire is a liability.
