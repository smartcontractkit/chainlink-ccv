# Serve all standalone health checks from the bootstrap port

## Executive Summary

- The bootstrap server now reports bootstrap and application health together. The application ports of the committee verifier, token verifier and executor no longer serve `/health`, `/health/live` or `/health/ready`.
- `[server].listen_port` is required in local mode too. It was already required in JD mode.
- Bootstrap `/health/ready` now returns 503 when a component of the running job is not ready. Before, it stayed 200 once the job had started.
- Health metrics cover the whole process lifetime, including the time before JD delivers a job.
- Move Kubernetes probes to the bootstrap port. The order differs per service, see [Rollout](#rollout).

## AI Adapter Index

| Symbol | Kind | Search | Location | Section |
|---|---|---|---|---|
| `bootstrap.ServiceDeps.HealthReporters` | removed | `\bdeps\.HealthReporters\b` | `bootstrap/bootstrap.go` | [#go-api](#go-api) |
| `bootstrap.ServiceDeps.HealthManager` | added | `\bHealthManager\b` | `bootstrap/bootstrap.go` | [#go-api](#go-api) |
| `bootstrap.ServiceDeps.RegisterHealth` | added | `\.RegisterHealth\(` | `bootstrap/bootstrap.go` | [#go-api](#go-api) |
| `api.NewHTTPAPI` | signature-changed | `\bNewHTTPAPI\(` | `verifier/pkg/token/api/api.go` | [#go-api](#go-api) |
| `bootstrap.ServerConfig.ListenPort` | behavior-changed | `\blisten_port\b` | `bootstrap/config.go` | [#configuration](#configuration) |

## Breaking Changes

### Health routes

| Route | Before | After |
|---|---|---|
| Application port `/health`, `/health/live`, `/health/ready` | Application health | 404 |
| Bootstrap `/health/ready` | 503 until the job started, then 200 | 503 until the job starts or while any component is `not_ready`; 200 for `ready` and `degraded`. The body lists each component. |
| Bootstrap `/health` | 200 `{"status":"ok"}` | 200 `{"status":"alive"}` |

Bootstrap `/health/live` and `/ready` are unchanged. The aggregator and indexer keep their existing health routes.

`/health` meant readiness on the application port and liveness on the bootstrap port. With the application routes removed, it only means liveness on these services.

### Configuration

Local mode fails at startup when `[server].listen_port` is missing. The token verifier is affected because it could previously run without a bootstrap server:

```toml
[server]
listen_port = 9988
```

Both modes also reject ports outside 1 to 65535.

### Go API

- `ServiceDeps.HealthReporters` is removed. Service factories call `deps.RegisterHealth(reporter, health.NotReady)` instead of building their own `health.Manager`. Pass `health.Degraded` for a component whose failure should not make the service unready.
- `NewHTTPAPI` no longer takes health reporters and returns only the `*gin.Engine`.

## Rollout

Committee verifier and executor in JD mode: move the probes before upgrading the image. Images built from PR #1521 on already serve `/health/live` and `/health/ready` on the bootstrap port.

Token verifier in local mode without a keystore: set `[server].listen_port`, move the probes and upgrade the image in one release. Older images start the bootstrap server only when a keystore is configured, so probes moved early would fail. A rollback must revert the image and the probes together.

Use `/health/live` for startup and liveness probes. A readiness probe on `/health/ready` holds the rollout until JD delivers a job. If the rollout must finish before that, use `/health/live` for readiness too and monitor `/health/ready` separately.

## Metrics

- `health` includes the `bootstrap` component and, when configured, `jd.UpdateNode` before a job starts. A running job adds `app.HTTPServer`, which reports whether the application port could be served.
- A failure of the application HTTP server makes the token verifier `not_ready` and the committee verifier or executor `degraded`. Before, it was only logged.
- `health` is 1 for both `ready` and `degraded`, as before.
- `uptime_seconds` gains `version` and `commit` labels and no longer restarts when a job is replaced.
