# Runbook: Remediating a Stuck or Dropped Message

_Last reviewed: 2026-10-05._

Use after [unverified-message triage](./unverified-message-after-15-minutes.md) or [unexecuted-message triage](./unexecuted-message-after-15-minutes.md) identifies the affected owner, source and messages. Recovery is per affected committee member and database.

When the [admin console](../verifier/admin-console.md) is deployed, it is the primary path: each verifier serves its own console in-process, driving every action below from the browser and recording each mutation in its action log. The console administers the one verifier it runs beside, so repeat the flow per affected committee member; the CLI steps in this runbook remain the documented fallback.

## 1. Pick the Lever

Before recovery, check for `execution/skipped/not_default_executor`: verifier
results were returned but all named an executor other than the pool's default.
Inspect the message's executor address. `Client.NO_EXECUTION_ADDRESS`
(`0xeba517d200000000000000000000000000000000`) means the sender opted out of
automatic execution; verifier replay, rescheduling, and indexer backfill will not
change that. Otherwise investigate the designated executor and pool configuration.
The executor can continue to schedule `data_not_ready` retries and show the
message as pending even in this case.

| Problem | Recovery |
| --- | --- |
| Failed archived verification, valid saved source payload | `ccv job-queue reschedule --queue task-verifier`; verification and policy run again. |
| Failed persistence of a valid completed result | `ccv job-queue reschedule --queue storage-writer`; only persistence runs again. |
| Curse/rule drop before admission, expired archive, missed source interval, or canonicality needs checking | `ccv recovery replay`; bounded canonical source re-read and current admission checks while the reader stays live. |
| Reader disabled by a finality violation or at startup | On a log poller chain with a finality violation, follow [Resolving a Finality Violation](resolving-finality-violation.md). Otherwise investigate the canonical boundary, then `ccv recovery reset-reader`; explicit recorded reset and bounded source recovery. |
| Deployment/binary lacks the recovery CLI or upgraded reader | Stop, set checkpoint, optionally enable, start; legacy fallback in step 4. |
| Block/unblock a class of traffic | Aggregator disablement rules (step 5), followed by source recovery for already dropped traffic. |

**Reschedule uses the saved payload and skips source-reader finality, curse and disablement admission checks.** It is unsuitable for deciding whether an event remains canonical after a reorg. Source recovery re-reads events that still exist on the chain and enters ordinary verification/policy processing after admission. Neither path bypasses policy. Indexer backfill refreshes the indexer's view of results; it does not re-admit verifier source events or retry policy decisions.

In plain language: use a **reschedule** when the verifier already holds the message — a failed job retained in its archive — and the fix is to run verification and policy (or just persistence) again on the saved payload. Use **source replay** when the verifier never admitted the message (curse/rule drop, missed interval, expired archive) and the source chain must be re-read to decide. Use the **investigated reader reset** for the replay special case of a finality-disabled reader, and **indexer backfill** when the verifier and aggregator are fine and only the indexer's view needs repair (the indexer's own replay tooling; not a console action). [The admin console guide](../verifier/admin-console.md#the-recovery-actions) walks through what each action does and does not do; in the console these are the actions on the message detail and source recovery pages rather than CLI invocations.

On an EVM chain read through a LogPoller (a CL-mode verifier whose node runs one, or a standalone verifier with `log_poller_source_reader_enabled`; see [Source logs](../verifier/evm-standalone.md#source-logs-rpc-or-a-logpoller)), source recovery reads the LogPoller's tables, not RPC. Every start replays the LogPoller from the verifier's checkpoint, so a checkpoint rewind followed by a restart refills its range over RPC, while a live replay reads only what the LogPoller still holds. Step 4 has the details.

## 2. Check the Time Windows

Automatic retry remains **7 days**, with non-retryable failures (including policy FAIL) archived immediately. Archive retention remains **30 days after archiving**, swept every 4 hours. The message's creation time does not start that retention window.

On a LogPoller-backed chain, that archive retention is independent of the LogPoller's log retention (30 days by default), and a message can age out of either first. A live replay cannot read a range whose logs the LogPoller has pruned, even while its archive rows are still reschedulable. A restart from a rewound checkpoint can, because the startup replay fetches the range over RPC again.

This repo ships no archive inventory dashboard or alert, so nothing warns before rows reach the
30-day deletion. Check `job-queue list` (step 3) for the retained rows, their `Last Error`, and
`Archived At` before planning around reschedule. Even an archive row is only a recovery candidate:
it can refer to a message already attested by another path, or collide with an active job.

Drop evidence is separate from archives. It is retained for 30 days since its last observation and includes coverage limitations. Expired archive rows can no longer be rescheduled; source recovery remains possible when canonical source data is available.

## 3. Reschedule a Single Dropped Message

**Console path:** search the full message ID on the console's message search page, open the message detail, and use the reschedule action there. The preview shows the exact owners and jobs the reschedule will touch and rechecks attestation state before anything mutates; the action is recorded in the console's action log. The CLI steps below are the fallback.

1. Resolve the cause first. A policy endpoint must return PASS for the message before replay can succeed. Confirm that the source event remains valid and the message has not already been attested through another path.
2. Point the CLI at the affected member's database and find the full message IDs:

   ```bash
   verifier ccv job-queue list --queue task-verifier \
     --message-id 0x<FULL_ID_1>,0x<FULL_ID_2> --output json --limit 0
   ```

   Filters run before the per-queue limit. Omit the queue to search both queues and omit the owner to search every owner in this database. Repeated `--message-id` flags are also supported. JSON preserves complete diagnostic text, IDs, archive/retry times and decimal-string selectors.
3. Restore the selected job:

   ```bash
   verifier ccv job-queue reschedule --queue task-verifier --message-id 0x<FULL_ID>
   ```

   With one matching owner/job the CLI infers and prints the owner. Multiple owners require an explicit `--verifier-id` from the reported list. Multiple failed jobs for that owner/message require `--job-id <UUID>`. An explicit wrong owner fails; it never falls back. `--retry-duration` defaults to 1h and must be positive.
4. The running queue normally picks up the restored pending job within about 30 seconds. A matching active job or concurrent restore causes a safe error with the archive intact. A repeat after a successful restore reports that no matching failed archive row remains. Selection, removal and insertion share a transaction.
5. Confirm that the specific message ID reaches the aggregator/indexer. Queue admission or `storage_write/succeeded` metrics alone cannot identify the message. The `CCIP 2.0 - Message Details` Grafana dashboard shows it per message: the T3.x and T5.x columns of **Timestamps and latencies (T1..T6)** are each verifier's aggregator attestation and indexer ingestion times. Failed archive rows left by earlier attempts are not reconciled against later attestations.

See the [job-queue command reference](../../cli/jobqueue/README.md) and [policy hook guidance](../../verifier/docs/policy_hook.md).

<a id="4-rewind-the-checkpoint-for-a-range"></a>
<a id="recover-a-source-range"></a>

## 4. Recover a Source Range

**Console path:** the console's source recovery page queries the same drop/incident evidence and submits an ordinary replay or an investigated reader reset with the actor filled from your session and an evidence note required. Operations are durable, so progress, cancel and resume survive page reloads and console restarts. The CLI steps below are the fallback and remain the reference for exact semantics.

<a id="detect-and-scope-the-range"></a>

### Establish the scope

Identify each affected owner/node and source chain, then query retained evidence:

```bash
verifier ccv recovery events --verifier-id <OWNER> --chain-selector <SOURCE> \
  --since 2026-09-01T00:00:00Z --until 2026-09-10T00:00:00Z --limit 100
```

Filter by full message IDs, destination selector, source block range or reason as needed. Follow `next_cursor` with `--before-id` using the same filters. Reasons are `remote_chain_cursed`, `message_disablement_rule`, `finality_violation`, and `operator_reset`.

Known drops carry message IDs, block numbers and optional reader-provided transaction/block hashes. A finality incident separately records detection-height/hash evidence and pending/sent tracking counts, and links known pending messages by incident ID. A flush never deletes previously published jobs or undoes attestations. The rules checker does not currently expose a rule ID.

Read coverage metadata on every query. History starts at upgrade; disabled intervals, downtime, failed audit writes and expired data leave gaps. Unknown curse/rule state and ordinary confirmation waiting are not recorded as confirmed drops. Empty history cannot establish that no messages were affected. Use canonical source events, logs and traces to cover missing intervals.

On a LogPoller-backed EVM reader, logs pruned past the LogPoller's retention are one more gap source: a live replay of that range returns no events even though the chain has them. A LogPoller that is behind does not create a gap, because reads above its last processed block fail and are retried without advancing the checkpoint. A stalled LogPoller pins the reader's heads, so it shows as a stale `verifier_source_reader_last_processed_finalized_block` against the chain head. Corroborate affected ranges against canonical RPC before calling them clean.

Corroborate a finality block with `verifier_source_reader_state{state="finality_blocked"}` or `verifier_source_chain_finality_violated`, and logs `FINALITY VIOLATION DETECTED - block hash changed` / `parent hash mismatch`. Disabled readers now remain present for recovery control, including after startup; their registry state and history distinguish current health from past evidence.

For a finality incident, compare stored/observed hashes with canonical RPC headers to establish a known-good common boundary. The first detected mismatch may be later than the earliest affected block. Include pending messages and messages emitted while the reader was disabled. A disabled checkpoint of zero is not evidence of the fork boundary.

### Submit live recovery

Clear the curse/rule or other root cause and allow refreshed state to reach the verifier. Choose the inclusive first and last affected blocks. Source recovery covers all applicable lanes in that source range.

```bash
verifier ccv recovery replay --verifier-id <OWNER> --chain-selector <SOURCE> \
  --from-block <FIRST> --to-block <LAST> --actor <OPERATOR> --note '<INCIDENT_AND_REASON>'
```

Omit `--to-block` only when a fixed copy of the reader's recently advertised head is appropriate. The returned `to_block` is captured at submission and never follows later heads. Missing/stale head observations require an explicit upper bound. Keep the returned operation ID; supplying your own `--request-id <UUID>` lets a disconnected caller safely repeat submission.

A disabled reader requires an explicit investigated reset instead. This is for readers that use the RPC source reader. A log poller chain disabled by a finality violation follows [Resolving a Finality Violation](resolving-finality-violation.md) instead, because a reset does not repair the log poller's stored blocks:

```bash
verifier ccv recovery reset-reader --verifier-id <OWNER> --chain-selector <SOURCE> \
  --from-block <FIRST> --to-block <LAST> --actor <OPERATOR> \
  --note '<INCIDENT; EVIDENCE_FOR_KNOWN_GOOD_BOUNDARY>'
```

The reset boundary is `FIRST - 1` (zero for a range beginning at zero). This is an operator decision about canonical history. The live reset coordinates the database, buffered checkpoints and in-memory checker, records the action, and works for readers disabled at startup. An ordinary replay never clears disablement, and a replay submitted against a finality-blocked reader is refused for that reason. A new finality violation remains sticky and requires a new investigated reset; resuming an old applied reset cannot clear it.

On a LogPoller-backed EVM reader, both recovery forms read the LogPoller's tables rather than RPC. A range older than the LogPoller's retention returns no events, so recover it from saved payloads (reschedule), from canonical RPC evidence, or through the legacy fallback below, whose restart replays the LogPoller from the rewound checkpoint over RPC. Do not replay such a range into an empty result.

### Choose the reset range

A reset rewinds the checkpoint to `from-block - 1`. The range's `to-block` bounds only what the
operation itself re-admits: on completion the durable checkpoint is clamped to
`min(to-block, finalized head)` and normal polling resumes at `to-block + 1`, scanning forward to
the head. A narrow reset at the boundary therefore unblocks the chain, and the rest of the
disabled window is caught up by the ordinary poll path.

That matters when the source RPC is degraded, because recovery chunks fail the whole operation on
one transient fetch error, while normal polling only records `poll_error` and retries. Prefer a
small `to-block` — one chunk is 100 blocks — so the terminal-failure surface is a single chunk
instead of hundreds, and let normal polling absorb the backlog.

Both phases still run, in order:

1. The fresh checker validates headers from `from-block - 1` to the current finalized head, 1,000
   blocks per poll. A small `to-block` does not shorten this. Expected intermediate polls log
   `Failed to update finality checker | incomplete check: validated through ...` at ERROR; that is
   progress, not a fault.
2. The operation's chunks run over `[from-block, to-block]`, after which polling is released.

Constraints worth knowing before submitting:

- `reset-reader` requires a disabled reader, and once a reset has applied a second one is refused
  (`reader is already enabled`). A wide operation cannot be replaced by a narrow one in flight.
- A failed or cancelled reset keeps normal polling paused. Resume it to completion; cancelling does
  not release the chain.
- `next_block` survives cancel and resume, so repeated resumes never repeat committed work.
- `replay` is refused while the reader is finality-blocked. Only the reset clears the disablement.

### Observe completion and control work

```bash
verifier ccv recovery status --operation-id <UUID>
verifier ccv recovery list --verifier-id <OWNER> --chain-selector <SOURCE>
verifier ccv recovery cancel --operation-id <UUID>
verifier ccv recovery resume --operation-id <UUID>
```

Inspect state, fixed target, next block, admission/drop/conflict/filter/error counts and `last_error`. Waiting for finality, known admission state, a future head or queue capacity leaves the cursor unchanged. RPC/storage failures roll back a chunk and report `failed`; resolve the cause before resume. Requests survive restart at their last committed block. Cancellation waits for an in-flight transaction and leaves committed work intact.

Ordinary replay leaves the normal checkpoint alone and normal traffic continues. An applied reset holds normal polling until its range completes; cancelling/failing that reset intentionally keeps the durable pause. Resume that operation to finish. A superseding investigated reset is needed after another finality violation. Do not try to release the pause by editing checkpoint rows.

Each recovery poll is bounded to at most 100 source blocks, 1,000 returned events and the configured source RPC timeout, with one chunk per owner at a time in the process and an active verification-queue capacity guard. Overlapping ranges cannot duplicate active jobs. Messages already attested can be reverified and old failed archives remain. `completed` means the range's queue work and evidence committed; confirm the affected IDs' final results separately.

### Confirm the recovery is working

Use these in order. The obvious gauges are misleading for the duration of a rebuild.

1. `incomplete check: validated through block N` climbing toward the requested finalized block.
2. `Reader re-enabled by live recovery` — the reset applied.
3. `verifier_source_reader_last_processed_finalized_block` climbing after the operation completes:
   normal polling catching up through the remainder of the window.

Do not read these as faults while a reset is in flight: `verifier_source_reader_state` keeps its
previous value for the whole rebuild, because the rebuild branch of the poll loop never repaints
it and never runs the normal event cycle, and
`verifier_source_reader_last_successful_poll_timestamp` goes stale for the same reason. Both
recover once the operation completes.

### Legacy offline checkpoint fallback

Use for a deployment without this recovery capability, including a Chainlink core binary that has not wired in the commands. It is not a substitute for controlling an unfinished applied live reset.

1. Stop the node. Existing CL commands require the node database lease; neither offline checkpoint editing nor `enable` coordinates an already running reader.
2. Set `N` to one block before the first block to recover, and no later than the investigated common boundary after a finality violation:

   ```bash
   verifier ccv chain-statuses set-finalized-height \
     --chain-selector <SOURCE> --verifier-id <OWNER> --block-height <N>
   ```

   In CL mode use `chainlink node ccv chain-statuses set-finalized-height` with the same flags. The next start reads `N + 1`; this legacy path has no fixed end height.

   On a LogPoller-backed EVM reader nothing more is needed: the next start replays the LogPoller from `N + 1`, fetching that range over RPC again, including logs the LogPoller had already pruned. After a finality violation, remove the stale blocks first, as [Resolving a Finality Violation](resolving-finality-violation.md) describes (`find-lca`, then `remove-blocks`).
3. If disabled, also run `ccv chain-statuses enable` for the same owner/source while stopped, then verify both fields with `ccv chain-statuses list`. Enabling a zero checkpoint alone unintentionally starts at block 1.
4. Start the node. Confirm its logged start block, reader progress and the affected message IDs' results. Restart initializes a fresh checker and cannot recover its prior hash history or undo results. On a LogPoller-backed reader, the chain stays not ready until the startup replay finishes; confirm `Executing replay finished` in the LogPoller log for the requested start block, after which reader progress starts.

See the [live recovery reference](../../cli/recovery/README.md) and [chain-status command reference](../../cli/chainstatuses/README.md).

## 5. Block or Unblock a Class of Traffic

Use [aggregator message-disablement rules](../../aggregator/cli/messagedisablement/README.md) for a chain, lane or token. Allow both aggregator and verifier refresh intervals after deleting a rule. Removing a rule does not re-admit messages already dropped: recover the affected source range with step 4.

## 6. Deployment and Coverage Limits

The new recovery/job-queue commands are exposed by the standalone verifier. Wiring them into Chainlink core and indexer engine changes are outside this change; the [admin console](../verifier/admin-console.md) now provides the UI over these flows for the verifier it runs beside. Owner inference is local to one selected archive queue/database; source recovery always requires an explicit owner. There is no per-message policy bypass. Keep canonical-chain investigation and final-result verification in the operator workflow.
