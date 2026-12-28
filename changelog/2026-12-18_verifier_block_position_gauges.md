# Add verifier source chain head and source reader position gauges

## Executive Summary

- Adds `verifier_source_chain_block{head}` and `verifier_source_reader_block{position}`.
- The checkpoint was not exported, so the in-sync quorum alert measured the RPC head and missed verifiers whose checkpoint stopped advancing.
- Affects implementers of `vtypes.MetricLabeler` (two new methods) and consumers of verifier metrics.
- Additive: the five gauges they replace keep their names, labels and values until consumers migrate.

## AI Adapter Index

| Symbol | Kind | Search | Location | Section |
|---|---|---|---|---|
| `vtypes.MetricLabeler.RecordSourceChainBlock` | added | `\bRecordSourceChainBlock\(` | `verifier/pkg/vtypes/interfaces.go:170` | [#metriclabeler-implementers](#metriclabeler-implementers) |
| `vtypes.MetricLabeler.RecordSourceReaderBlock` | added | `\bRecordSourceReaderBlock\(` | `verifier/pkg/vtypes/interfaces.go:172` | [#metriclabeler-implementers](#metriclabeler-implementers) |
| `heartbeat.WithMetrics` | added | `heartbeat\.WithMetrics\(` | `verifier/pkg/heartbeat/reporter.go:42` | [#finalized-sent](#finalized-sent) |
| `heartbeat.NewReporter` variadic `opts ...ReporterOption` | added | `heartbeat\.NewReporter\(` | `verifier/pkg/heartbeat/reporter.go:54` | [#finalized-sent](#finalized-sent) |
| `verifier_source_chain_block` | added | `verifier_source_chain_block\b` | `verifier/pkg/monitoring/metrics.go:374` | [#new-gauges](#new-gauges) |
| `verifier_source_reader_block` | added | `verifier_source_reader_block\b` | `verifier/pkg/monitoring/metrics.go:382` | [#new-gauges](#new-gauges) |

## Breaking Changes

*No breaking changes.* External implementers of `vtypes.MetricLabeler` must add two no-op methods; see [#metriclabeler-implementers](#metriclabeler-implementers).

## New Gauges

Both gauges carry `verifier_id`, `source_chain` and `source_chain_name`.

| Gauge | Label value | Source | Replaces |
|---|---|---|---|
| `verifier_source_chain_block` | `head="latest"` | RPC head, `observed_source_reader.go` | `verifier_source_chain_latest_block` |
| | `head="safe"` | RPC safe head, skipped when nil | `verifier_source_chain_safe_block` |
| | `head="finalized"` | RPC finalized head | `verifier_source_chain_finalized_block` |
| `verifier_source_reader_block` | `position="latest_scanned"` | highest block the last log scan covered (`scannedThrough`) | — (not exported before) |
| | `position="finalized_processed"` | inclusive start of the next scan (`lastProcessedFinalizedBlock`) | `verifier_source_reader_last_processed_finalized_block` |
| | `position="finalized_checkpoint"` | checkpoint accepted by the chain status manager | — (not exported before) |
| | `position="finalized_sent"` | height in a heartbeat at least one aggregator accepted | `verifier_heartbeat_sent_chain_heads` |

The position prefix names the head that bounds it, so lag is a subtraction against the matching head, e.g. `head="finalized"` minus `position="finalized_checkpoint"`.

Expected relations, and where they break:

- `finalized_processed - finalized_checkpoint` is `0` when nothing is held, `1` right after startup or a reset (the scan start is the checkpoint + 1), and positive while tasks are held (admission unknown, awaiting scan, unconfirmed block hash, queue publish failure).
- `finalized_checkpoint - finalized_sent` is at most one chain status flush interval (default 30 s) of progress; it grows while flushes or heartbeats fail.
- A block-hash rewind lowers `latest_scanned` and `finalized_processed` below the last checkpoint until the next write; queries should not assume these differences are non-negative.
- `finalized_checkpoint` is not recorded when a chain is disabled (its durable height is written as `0`); use `verifier_source_reader_state`.

`finalized_processed` is now also recorded on block-hash rewind and on recovery reset paths, which also updates the existing `verifier_source_reader_last_processed_finalized_block` there; before, it stayed stale until the next successful scan.

## finalized_sent

`heartbeat.NewReporter` takes optional `ReporterOption`s. `heartbeat.WithMetrics(labeler)` records `finalized_sent` per chain after `SendHeartbeat` succeeds. With the fan-out sender that means at least one aggregator accepted it. The coordinator passes `monitoring.Metrics()`. It is emitted from the reporter, not from `heartbeatclient.ObservedHeartbeatClient`, so it has one series per chain without the `aggregator_name` label that the old gauge carries.

`verifier_heartbeat_sent_chain_heads` is unchanged: it is still recorded per aggregator, including attempts that fail.

## MetricLabeler Implementers

Add to every `vtypes.MetricLabeler` implementation:

```go
func (l *YourLabeler) RecordSourceChainBlock(context.Context, string, uint64)  {}
func (l *YourLabeler) RecordSourceReaderBlock(context.Context, string, uint64) {}
```

`monitoring.FakeVerifierMetricLabeler` records the last value per head and position; read it with `ChainBlock(head)` and `ReaderBlock(position)`.

## Deprecations

Planned for removal after `vm-alerts` and `grafana-sync` consume the new gauges, in a separate PR labeled `metrics-breaking-change`:

- `verifier_source_chain_latest_block`, `verifier_source_chain_safe_block`, `verifier_source_chain_finalized_block` → `verifier_source_chain_block{head}`
- `verifier_source_reader_last_processed_finalized_block` → `verifier_source_reader_block{position="finalized_processed"}`
- `verifier_heartbeat_sent_chain_heads` → `verifier_source_reader_block{position="finalized_sent"}`

Remove them only after every operator runs a release with the new gauges: the in-sync quorum alerts read `verifier_source_chain_latest_block` and count a verifier with no series as out of sync.
