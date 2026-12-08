# Token verifier readiness during a chain RPC outage

## Executive Summary

- The token verifier uses the application lifecycle for its Kubernetes readiness probe on port 8100.
- A chain RPC outage can prevent all source readers from working while the API can still serve stored results.
- After application startup, the probe returns HTTP 200 during this outage so the rollout can proceed.
- Callers of the Go constructor must supply a readiness function. HTTP clients can read individual service reports from `/health`.

## AI Adapter Index

| Symbol | Kind | Search | Location | Section |
|---|---|---|---|---|
| `api.NewHTTPAPI` | signature-changed | `\bNewHTTPAPI\b` | `verifier/pkg/token/api/api.go:14` | [Token verifier constructor](#token-verifier-constructor) |
| `GET /health/ready` | behavior-changed | `/health/ready\b` | `verifier/pkg/token/api/api.go:32` | [Readiness response](#readiness-response) |
| `bootstrap.ServiceDeps.ApplicationReady` | added | `\bServiceDeps\b` | `bootstrap/bootstrap.go:78` | [Application lifecycle state](#application-lifecycle-state) |

## Breaking Changes

### Token verifier constructor

`api.NewHTTPAPI` previously took four arguments.
It now requires a fifth argument, `applicationReady func() bool`, so the handler can read the current application state on each request.

### Readiness response

Previously, `GET /health/ready` listed the registered services and returned HTTP 503 when a running coordinator had no ready source reader.
The new response always contains an empty `services` array.
The table shows the response when the server can answer.

| Application state | HTTP status | JSON body |
|---|---|---|
| Startup complete, including during a chain RPC outage | 200 | `{"status":"ready","services":[]}` |
| Starting or stopping | 503 | `{"status":"not_ready","services":[]}` |

## Migration Guide

1. Pass the lifecycle callback as the final constructor argument, as in `api.NewHTTPAPI(lggr, storage, reporters, monitoring, deps.ApplicationReady)`.
2. In tests that construct the API directly, supply a function that returns the required application state.
3. Use `GET /health/ready` for the readiness probe.
4. Use `GET /health` for individual service states and errors.

## New Features / Additions

### Application lifecycle state

Bootstrap supplies `ServiceDeps.ApplicationReady` in both Job Distributor mode and local configuration mode.
The callback reads the same flag as the bootstrap readiness handler.
