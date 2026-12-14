# The CCV admin console

The admin console is an operational web UI shipped in the verifier and executor images
and served **in-process** by each service. When the container has a console config at
`/etc/ccv-admin/config.toml` (override with `CCV_ADMIN_CONFIG_PATH`), the service serves
the console on its own port; no config file means the console stays off. To enable it,
add the config file (and optionally the `[admin_ui]` credential) and restart the pod.

It is a server-rendered UI (templ/htmx). On a verifier it administers that verifier's own
application database and drives the same recovery machinery as the `ccv job-queue` and
`ccv recovery` CLIs, with the same semantics. The console searches the failed-job archive,
shows what happened to a message, executes the recovery action, and records it in an action
log. The [remediation runbook](../runbooks/remediating-stuck-or-dropped-messages.md) reads
console-first; the CLI remains the documented fallback.

Verifier recovery pages administer **verifier databases only** (committee and token
verifiers). The executor console is read-only: it shows its active job specification and
transmitter key balances, with no recovery or mutation routes. Indexer-data backfill and
other admin UIs remain out of scope.

What the verifier console does not change is recovery semantics: a reschedule from the
console is the same reschedule the CLI performs, against the same tables, with the same limits.

## Safety model

The console is a privileged tool: anyone who can load a page can, in principle, run a
recovery action against your verifier. The defaults assume it is a personal operator
tool, and anything beyond that is an explicit, validated choice.

- **Loopback by default.** `listen_address` defaults to `127.0.0.1:8105`. Reach it with
  an SSH port forward (`ssh -L 8105:127.0.0.1:8105 <host>`) and act as actor `local`. On
  Kubernetes, `kubectl port-forward <pod> 8105:8105` does the same; open it as
  `http://localhost:8105`, since without basic auth the console only answers loopback host
  names.
- **Non-loopback requires basic auth.** Serving a page grants privileged actions, so
  the console refuses to start on a non-loopback address unless `[admin_ui]` basic
  auth is configured in the service secrets file (the console verifies the
  credential itself).
- **Optional basic auth.** `[admin_ui]` username + password in the service secrets file
  gates every page except `/healthz` (kept open for probes); the authenticated username
  becomes the audit actor. A half-supplied pair is a startup error, never a silent
  downgrade to unauthenticated serving.
- **No new credentials or databases.** Verifier recovery shares the verifier's application
  database. Authentication uses the existing `[admin_ui]` secret shape, read only from a
  secrets file. Database URLs are never rendered into a page or logged.
- **Mutations are CSRF-protected.** Every state-changing request must carry the
  per-browser token (form field `csrf_token` or header `X-CSRF-Token`) matching the
  `ccv_admin_csrf` cookie. Pages also ship restrictive security headers
  (`Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`).
- **Every mutation is audited for the session.** The console records actor, target,
  outcome and detail for each mutation in an in-memory action log — deliberately
  session-scoped (a verifier restart or job replacement starts a fresh page), matching
  the Chainlink operator UI, which keeps no such trail; persisting it is a follow-up
  if session history proves insufficient.

## Setup

Add `/etc/ccv-admin/config.toml` (path override: `CCV_ADMIN_CONFIG_PATH`) and restart
the service. The file is decoded strictly: unknown keys are a startup error, and a
present-but-malformed file fails startup. The minimal config is empty — every field is
optional:

```toml
# /etc/ccv-admin/config.toml
listen_address = "127.0.0.1:8105"   # the default; shown for clarity
```

Optional fields:

| Field | What it enables |
| --- | --- |
| `trace_url` (base URL) | Your trace viewer (e.g. an internal Grafana/Tempo or Jaeger), linked from the message detail page. |

Attestation freshness checks use the verifier's own first configured aggregator
(`GetVerifierResultsForMessage`); a token verifier has no aggregators, so its reschedule
targets stay gated on `unknown` until a follow-up checks all configured aggregators.

Basic auth, if you want it, uses the same `[admin_ui]` table in both services. Verifiers read
it from their existing [verifier secrets file](../config/verifier/secrets.documented.toml).
Executors read it from `/etc/ccv-admin/secrets.toml` (override with
`CCV_ADMIN_SECRETS_PATH`). The path override carries no credential value; the secret itself is
only read from the file.

```toml
# <verifier secrets file or executor /etc/ccv-admin/secrets.toml>
[admin_ui]
  username = "operator"
  password = "<password>"
```

### Validate before restarting

```sh
verifier ccv admin check-config --config /etc/ccv-admin/config.toml
```

For verifier consoles, `check-config` runs the same loading, `[admin_ui]`, and access-policy
validation as console startup and prints the listen address and access mode. Run it after every
config change — it catches misspelled keys, a half-supplied `[admin_ui]` pair, and a
non-loopback bind without an identity source before the verifier does it at startup. The
executor performs the same checks when its console starts.

## Job, chain, and transmitter visibility

Both services expose `/job`, a read-only snapshot of the active job envelope (name, external
job ID, type, and schema version) and the raw application TOML from its `appConfig` field.
The snapshot belongs to the running job, so a JD job replacement restarts the console with
the replacement spec. Credentials must not be embedded in job specs.

Both services also expose `/chains`, showing each configured chain's roles, sanitized RPC
endpoints, effective attributes and their sources, and diagnostics. The data model is
chain-family neutral; each chain driver supplies and sanitizes its own view through the
optional `chainaccess.ChainInspector` capability. EVM is the first implementation. RPC URLs
are reduced to scheme and host, while user info, paths, query strings, credentials, raw secret
files, and private keys are never rendered. Chains without inspection support are named with
an unavailable diagnostic rather than omitted.

The executor also exposes `/transmitter-keys`, listing each configured destination chain,
public key name and address, native-token balance, and exact base-unit amount. Balances are
fetched through the executor's existing chain clients when the page loads; use **Refresh
balances** to query again. Each chain has a bounded, independent lookup, so an RPC or key
failure is shown beside that chain and does not blank the others. This is on-demand UI
visibility, not background balance alerting. The executor does not register message search,
recovery, rescheduling, or action-log routes.

## The recovery actions

Each action below is the console form of the corresponding CLI flow and inherits its
semantics and limits. Links go to the CLI references, which remain authoritative.

### Verification reschedule

For a message whose verification job failed and sits in the archive — the classic case
being a policy endpoint that answered FAIL and has since been cleared. The console
restores the archived job to the active queue; the running verifier picks it up on its
next queue poll (normally within about 30 seconds) and **runs verification and the
policy call again** on the saved payload. This is the supported FAIL-then-clears path
from the [policy hook guide](../../verifier/docs/policy_hook.md): clearing your endpoint
does not bring a message back on its own; rescheduling asks the endpoint again, and the
second call can answer PASS.

The console previews the exact owners and jobs a reschedule will touch and rechecks
attestation state before mutating — a message that already has a result is not a
reschedule candidate. Execution is one owner-scoped operation per target, reported per
target. The archive-row and attestation gate re-runs on **every** execution — a direct
execute post, a retry, or a preview that has gone stale — and each mutation writes its
action-log intent row before it runs; a retry resubmits only the targets that failed or
were skipped.

What it does **not** do: re-read the source event, or repeat source-reader finality,
curse or disablement admission checks. It cannot tell you whether the event is still
canonical after a reorg — that is source replay's job. It never bypasses policy: the
endpoint is asked again and can FAIL again. And it works only while the archive row is
retained: automatic retry runs for 7 days, failed rows are archived immediately, and
archives are deleted 30 days after archiving (swept every 4 hours). An expired archive
row can no longer be rescheduled; use source replay.

### Storage reschedule

Verification completed and a result was saved, but delivering it to storage failed. The
reschedule restores the `storage-writer` job and **only persistence runs again** — the
saved result is delivered as-is. The same limits apply: no source re-read, no admission
re-checks, and no effect once the archive row has expired.

### Source-range replay

For messages that never entered the queue: dropped before admission by a curse or a
disablement rule, missed while the reader was down, or aged out of the archive. The
console submits a durable recovery operation for an **inclusive source block range**;
the live source reader re-reads that range from the chain and re-runs full admission —
event filter, message-ID validation, curse check, disablement rules, finality — then
publishes ordinary verification tasks, so normal verification and policy processing
apply to whatever it finds. No policy or chain-specific bypass exists on this path.

Submission requires block bounds and an **evidence note** (the incident reference and
why the range is being replayed); the actor is taken from your session. Bounds are fixed
at submission and never follow the moving head. The preview generates a request ID and
carries it into the submission, so a lost submit response can be retried with the same
ID: a verifier that already accepted it returns the original operation. The operation is durable: you can watch
progress, counters and `last_error` on the recovery page, and cancel/resume across
reloads and restarts. Work is bounded — chunks of at most 100 blocks and 1,000
events, one chunk per owner at a time, normal traffic continues, and the normal reader
checkpoint is never rewound by an ordinary replay.

What it does **not** do: admit an event that fails current admission checks (a still-
cursed source stays dropped — clear the root cause first), reconcile old failed archive
rows against new attestations, or release a finality-disabled reader. `completed` means
the range's queue work committed; confirm the affected messages' final attestations
separately, exactly as in the CLI flow.

### Investigated reader reset

The special case of replay for a reader **disabled by a finality violation or disabled
at startup**. Ordinary replay never clears a disablement; the reset is an explicit,
recorded operator decision about canonical history. You establish the known-good
boundary out of band (compare stored/observed hashes against canonical RPC headers — the
first detected mismatch may be later than the earliest affected block), then submit the
reset with your evidence note. The console seeds a fresh finality checker at
`from-block - 1` and the reset **owns normal polling until its range completes**;
cancelling or failing it keeps that pause deliberately, and resuming the same operation
finishes it. A later finality violation stays sticky and needs a **new** investigated
reset — resuming an old applied reset cannot clear it. Published jobs and previous
attestations are never deleted by a reset; there is no automatic undo of prior results.

## Operation states

For a recovery operation, `accepted` is the state immediately after a successful resume; `running`
follows once the reader picks it up. A `failed` operation is not retried: it must be resumed, and
while a `reset-reader` is `failed` or `cancelled` normal polling stays paused, so a resume loop is
safer than clicking. See
[4. Recover a Source Range](../runbooks/remediating-stuck-or-dropped-messages.md#recover-a-source-range)
for range selection and the handoff back to normal polling.

## Operations

**Upgrades.** The console ships in the verifier and executor images and runs in the
corresponding process, so it upgrades with that service — there is nothing separate to
deploy. Recovery actions submitted through a verifier console take effect on the running
verifier (a restored job is picked up on the queue's fallback poll). Run the console from
the same image version as the service it administers: recovery features need the schema
that carries them.

**Console state.** A verifier console keeps no state of its own beyond the session audit
log (in-memory); recovery operations themselves are durable in the verifier's application
database. The executor console keeps no state. There is no separate console database to
provision, back up, or migrate.

**Health.** `GET /healthz` returns `200 {"status":"ok"}`. It is a process liveness
check only.

**Config checks.** `verifier ccv admin check-config` validates the verifier console config
file without starting anything.

## Serving beyond loopback

On loopback, every action is audited as actor `local` — appropriate for a personal tool
reached over SSH. Serving beyond loopback (including a wildcard bind) requires
`[admin_ui]` basic auth from the service secrets file: the console verifies the
credential itself on every request except `/healthz` (kept open for probes), and the
username becomes the audit actor. Basic auth carries the password base64-encoded, so
serve it over TLS — or keep the console on loopback and SSH-forward. A fronting proxy
can inject the `Authorization` header if you need shared access without handing out
per-user credentials. When a proxy terminates TLS in front of the console, also set
`secure_cookies = true` in the console config: requests arrive at the console over
plain HTTP, so without it the CSRF cookie is set without the `Secure` attribute.

## See also

- [Runbook: remediating a stuck or dropped message](../runbooks/remediating-stuck-or-dropped-messages.md) — the operational sequence, console-first.
- [Job-queue CLI reference](../../cli/jobqueue/README.md) — reschedule semantics, retention windows, owner resolution.
- [Live recovery CLI reference](../../cli/recovery/README.md) — replay and reset semantics, drop evidence, coverage limits.
- [Policy hook guide](../../verifier/docs/policy_hook.md) — the FAIL-then-clears flow a verification reschedule drives.
- [Config reference](../config/admin-console/config.documented.toml) — every config key, annotated.
- [Demo](admin-console-demo/README.md) — one-command disposable demo of the console over seeded data.
