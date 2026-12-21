# Runbook: Message Unverified After 15 Minutes

## Scenario

An external message-aware alert fires:

> CCIP message `0xabc...def` has not been verified after 15 minutes.

The verifier metrics deliberately do not include `message_id` labels. Before
using this runbook, use the message's trace (step 0), Atlas, the indexer, or
logs to resolve the message to its `verifier_id`, `source_chain_name`, and
`dest_chain_name`. Set the matching Grafana dashboard variables.

This runbook determines whether the message is blocked in the verifier, the
responsible pipeline stage, and whether the problem affects one message, one
lane, or shared infrastructure.

## 0. Find the Stalled Stage and Committee Member

Paste the message ID into the `CCIP 2.0 - Message Details` Grafana dashboard.
It reads the message from the `ccip.messages_flat` table and loads its Jaeger
trace. The trace ID is the first 32 hex characters of the message ID.

- **Timing breakdown** splits the delay into send to finality, finality to
  verified, and verified to first execution. A long finality stage points at
  the source chain (step 3). A long verified-to-execution stage belongs to
  [Runbook: Message Unexecuted After 15 Minutes](./unexecuted-message-after-15-minutes.md).
- **Timestamps and latencies (T1..T6)** shows when each verifier's result
  reached the aggregator (T3.x) and the indexer (T5.x).
- In the **Trace** panel, group the spans by their `node_id` tag. For each
  committee member, check when it discovered the message, when it signed, and
  whether its `BatchWriteCommitteeVerifierNodeResult` calls to the aggregators
  succeeded. The aggregators run aggregation each time a result arrives but
  commit only at quorum, in the same second as the result that completes it.
  The last successful write before the commit names the member that held the
  message up.

A trace exists only if the pipeline recorded one, so an empty panel is common.
Fall back to the aggregate metrics in the steps below.

A single slow or failing member delays a message only when the committee has
no spare members left. Count every member that is late or failing, not only the
last one. For example, message
`0x0c0390009c6ce35578081acfc000340e33bdc69f2888c7fda41522fe1556cb20`
(hyperliquid-mainnet to ethereum-mainnet) took 11 minutes to verify while
finality, indexing, and execution took under 30 seconds together. 8 of 10
members wrote their results within a minute. A 9th member signed on time, but
each of its writes to both aggregators failed after 2 seconds with
`rpc error: code = Canceled desc = context canceled`, and its 12th attempt,
10.5 minutes later, completed the quorum. The 10th member's discovery lagged
75 minutes, so it could not take the 9th member's place. Both are node operator
issues: the write failures point at the member's path to the aggregators
(step 7), and the discovery lag at its source reader (step 2).

## 1. Confirm Verifier Liveness

Check aggregator-side freshness:

```promql
time() - aggregator_heartbeat_verifier_heartbeat_timestamp{
  ccip_env="$ccip_env",
  caller_id=~"$client_id"
}
```

Here, `$ccip_env` refers to the environment that is being triaged, current values
as of writing are:

- `prod_mainnet`
- `prod_testnet`
- `staging_testnet`

`caller_id` is the `clientId` of the HMAC credential the NOP's verifier
authenticates with, from the aggregator's client config. It is not the node's
current CSA key: a node moved to standalone gets a new CSA key but keeps its
client ID. To see every NOP, drop the `caller_id` part of the query. For example,
this would show the delay for all mainnet NOPs on aggregator-1:

```promql
time() - aggregator_heartbeat_verifier_heartbeat_timestamp{
  ccip_env="prod_mainnet", 
  app="aggregator-1-mainnet"
}
```

A stale or absent heartbeat indicates that the verifier is not reporting to the
aggregator. Investigate the verifier process, deployment, heartbeat
configuration, and aggregator connectivity before continuing.

## 2. Check Source Reader Health

```promql
max by (node_id, state) (
  verifier_source_reader_state{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name"
  } == 1
)
```

Count committee members in each state:

```promql
sum by (state) (
  max by (node_id, state) (
    verifier_source_reader_state{
      verifier_id=~"$verifier_id",
      source_chain_name=~"$source_chain_name"
    } == 1
  )
)
```

A single member in `finality_blocked` is a node problem. Most of a committee in `finality_blocked`
is a committee incident, and no amount of message-level triage will find its cause. Scope it before
going further:

```promql
# Which source chains have disabled members, and how many.
count by (source_chain_name) (
  verifier_source_reader_state{ccip_env="$ccip_env", state="finality_blocked"} == 1
)
```

```promql
# Disabled versus running members for the lane under investigation.
count by (state) (
  verifier_source_reader_state{
    ccip_env="$ccip_env",
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name",
    state=~"finality_blocked|running"
  } == 1
)
```

One source chain disabled across every destination, with other chains healthy, means the lane is
blocked rather than one message. Unless enough members remain to reach quorum, nothing from that
chain can be verified, and recovery is per member: see
[4. Recover a Source Range](./remediating-stuck-or-dropped-messages.md#recover-a-source-range).
Expect the first per-message alert to lag such a condition by up to its threshold; do not wait for
it to repeat for every message before scoping the chain.

If the state is `running`, continue to step 3. This state is refreshed after a
successful source-reader poll; it is not itself a process-liveness signal. A
stopped verifier emits no replacement state and its last sample eventually
becomes stale.

If the state is `poll_error`, investigate source RPC availability, polling,
and source-reader logs. Check when polling last succeeded:

```promql
max by (node_id) (
  time() - verifier_source_reader_last_successful_poll_timestamp{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name"
  }
)
```

On a LogPoller-backed EVM source reader, a stalled LogPoller pins the reader's latest and
finalized heads to its last processed block. Polls keep succeeding against its tables, so the
query above can stay fresh while nothing advances. The signal is
`verifier_source_reader_last_processed_finalized_block` going flat against the chain head. A
standalone verifier also reports `source unhealthy` on `/health` when the LogPoller reports itself
unhealthy; a CL-mode verifier does not. Investigate the LogPoller (the node's in CL mode, or the
database in the EVM secrets file for a standalone verifier), then the source RPC behind it; see the
[standalone source-log reference](../verifier/evm-standalone.md#source-logs-rpc-or-a-logpoller).

If the state is `disabled`, verify configuration or deliberate operational
disablements. `finality_blocked` means a finality violation was detected and the
reader was disabled; it will not clear by waiting for more confirmations, and it
survives a restart as a disabled chain status.

Recovery differs by reader type, so establish it before choosing a procedure. The
reader names its checker at startup:

```text
"Using header-based finality violation checker"   # RPC source reader
"Using log poller finality violation checker"     # log poller backed
```

On a log poller reader follow [Resolving a Finality Violation](./resolving-finality-violation.md);
on an RPC reader follow the investigated reset in
[4. Recover a Source Range](./remediating-stuck-or-dropped-messages.md#recover-a-source-range).
`evm_log_poller_last_processed_block` existing for the chain on that pod corroborates the log
poller case.

Record the evidence before restarting anything. The in-memory header store, the
`finalityBlocked` flag and the violation gauge do not survive a restart, and the
chain then reports plain `disabled` with the cause only in older logs. Capture the
`FINALITY VIOLATION DETECTED` line with its `blockNumber`, `expectedParent` and
`actualParent`, the per-member state counts, and the boundary you intend to
assert. Many independent members reporting the same block and the same pair of
hashes indicate a real reorg; disagreement points at a single RPC endpoint.

`verifier_source_chain_finality_violated` is not reliable evidence on its own: it
can be absent, and after a successful reset the series written by the checker is
never cleared, so `== 1` keeps firing. Trust the logs and the state metric. After a
restart a disabled chain's reader is not started, so use metric history, logs, and
persisted chain status if the current series is absent.

Use the per-node result to distinguish an isolated node failure from a
committee-wide issue. For example, `poll_error` on 10 of 16 members can prevent
a 9-of-16 quorum, while one failing member ordinarily cannot.

## 3. Check Finality Backlog

```promql
verifier_messages_in_flight{
  verifier_id=~"$verifier_id",
  source_chain_name=~"$source_chain_name",
  dest_chain_name=~"$dest_chain_name",
  state="pending_finality"
}
```

```promql
verifier_oldest_message_age_seconds{
  verifier_id=~"$verifier_id",
  source_chain_name=~"$source_chain_name",
  dest_chain_name=~"$dest_chain_name",
  state="pending_finality"
}
```

Growing pending work or an oldest age above 15 minutes indicates a lane-wide
finality blockage. If these values are healthy, the issue may be specific to
the alerted message; retain its trace for later correlation and continue.

## 4. Find the Last Pipeline Stage

```promql
sum by (stage, outcome, reason) (
  increase(verifier_message_transitions_total{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name",
    dest_chain_name=~"$dest_chain_name"
  }[15m])
)
```

Use the latest applicable transition for the alerted message's lane:

| Last transition | Diagnosis | Next action |
| --- | --- | --- |
| No `source_read/discovered` | The verifier did not observe the message. | Verify the source event, reader configuration, polling range, and trace/indexer record; on a LogPoller-backed reader, also check that the LogPoller is advancing and that the range is within its log retention. |
| `pending_finality/queued` | The message entered the finality wait. | Investigate source-chain finality and reorg protection if it has not progressed. |
| `pending_finality/finality_blocked` with reason `finality_violation` | The reader flushed pending tasks and disabled the chain after a finality violation. | [Detect the violation and scope a rewind](./remediating-stuck-or-dropped-messages.md#detect-and-scope-the-range); ordinary confirmation waiting or job reschedule will not recover those tasks. |
| `admission/*` | A policy or publication decision blocked progress. | Continue to step 5. |
| `admission/published` | The message entered verification. | Continue to step 6. |
| `verification/*` | Verification has a result or is retrying. | Continue to step 6. |
| `storage_write/*` | Verification completed and persistence is the remaining stage. | Continue to step 7. |

## 5. Diagnose Admission

```promql
sum by (outcome, reason) (
  increase(verifier_message_transitions_total{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name",
    dest_chain_name=~"$dest_chain_name",
    stage="admission"
  }[15m])
)
```

| Outcome or reason | Diagnosis |
| --- | --- |
| `lane_cursed` / `remote_chain_cursed` | Remote lane is intentionally blocked. Confirm curse state. |
| `curse_state_unknown` | Curse checker or its RPC dependency is unavailable. |
| `message_disabled` | A disablement rule intentionally blocked the message. |
| `rules_state_unknown` | The verifier cannot determine disablement rules. |
| `queue_publish_error` | The verifier could not publish work for verification. Investigate the queue/publisher. |
| `published` | Continue to verification. |

Confirmed curse and disablement drops occur before queue admission and do not create
failed archive rows. Once the cause clears, use the remediation runbook's
[detection and rewind procedure](./remediating-stuck-or-dropped-messages.md#detect-and-scope-the-range).
`curse_state_unknown` and `rules_state_unknown` instead retain pending work and hold
the persisted checkpoint; resolve the dependency and allow polling to retry.

## 6. Diagnose Verification

```promql
sum by (outcome, reason) (
  increase(verifier_message_transitions_total{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name",
    dest_chain_name=~"$dest_chain_name",
    stage="verification"
  }[15m])
)
```

```promql
sum by (retryable, error_class) (
  increase(verifier_message_failures_total{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name",
    dest_chain_name=~"$dest_chain_name",
    stage="verification"
  }[15m])
)
```

`succeeded` means verification completed; continue to step 7. A
`retry_scheduled` transition indicates a transient failure. A
`permanently_failed` transition is terminal. Use `error_class` to distinguish
attestation readiness and retrieval failures, signing failures, and aggregator
deadline, availability, resource-exhaustion, or payload-size failures.

## 7. Diagnose Storage Write

```promql
sum by (outcome, reason) (
  increase(verifier_message_transitions_total{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name",
    dest_chain_name=~"$dest_chain_name",
    stage="storage_write"
  }[15m])
)
```

```promql
sum by (retryable, error_class) (
  increase(verifier_message_failures_total{
    verifier_id=~"$verifier_id",
    source_chain_name=~"$source_chain_name",
    dest_chain_name=~"$dest_chain_name",
    stage="storage_write"
  }[15m])
)
```

`storage_write/succeeded` proves the verifier completed its responsibility.
Hand off to indexer or executor triage. A `retry_scheduled` or
`permanently_failed` outcome indicates a storage/publisher issue. A
`batch_write_failed` reason indicates a batch-level problem affecting multiple
messages.

`ClassifyError` (`verifier/pkg/monitoring/metrics.go`) has no case for
`context canceled`, so an aggregator write that fails that way counts as
`error_class="unknown"`, or as `aggregator_unavailable` once the writer's
circuit breaker opens. Read `unknown` storage-write failures as possible
aggregator connectivity problems and confirm with the member's trace or logs.

## 8. Determine Incident Scope

```promql
topk(10,
  max by (verifier_id, source_chain_name, dest_chain_name) (
    verifier_oldest_message_age_seconds
  )
)
```

If multiple messages on the lane have elevated pending age or count, treat it
as a lane or dependency incident. If multiple lanes are affected, investigate
shared infrastructure. If aggregate metrics are healthy, use the alerted
message's trace and logs for message-specific evidence.

## 9. Remediate

Once scope is known, the recovery actions (rescheduling a dropped message,
rewinding the source-chain checkpoint, or blocking a class of traffic) are in
[Runbook: Remediating a Stuck or Dropped Message](./remediating-stuck-or-dropped-messages.md).
