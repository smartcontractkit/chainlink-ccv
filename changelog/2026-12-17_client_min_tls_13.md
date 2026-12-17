# Outbound clients require TLS 1.3

## Executive Summary

- All outbound gRPC and HTTPS clients now require TLS 1.3. Before this change, they accepted TLS 1.2.
- The change applies to these paths: verifier to aggregator, indexer to aggregator, executor to indexer, indexer to REST verifiers, verifier to policy hook, and token verifier to attestation APIs.
- Plaintext connections do not change. The `InsecureConnection` flags and `http://` URLs work as before.

## AI Adapter Index

| Symbol | Kind | Search | Location | Section |
|---|---|---|---|---|
| `httpclient.New`, `httpclient.NewTransport`, `httpclient.MinTLSVersion` | added | `httpclient.New` | `common/httpclient/httpclient.go` | [#http-clients](#http-clients) |
| `storageaccess.AdapterMinTLSVersion` | behavior-changed | `AdapterMinTLSVersion` | `integration/storageaccess/aggregator_writer.go` | [#grpc-clients](#grpc-clients) |
| `heartbeatclient.MinTLSVersion` | behavior-changed | `MinTLSVersion` | `integration/pkg/heartbeatclient/heartbeatclient.go` | [#grpc-clients](#grpc-clients) |
| `messagerules.MinTLSVersion` | behavior-changed | `MinTLSVersion` | `integration/pkg/messagerules/client.go` | [#grpc-clients](#grpc-clients) |

## Breaking Changes

- A server that supports only TLS 1.2 or lower now fails the handshake. The client reports the server as unreachable.

## New Features / Additions

### gRPC clients

- **Aggregator writer and reader:** `AdapterMinTLSVersion` is now `tls.VersionTLS13`. The verifier writer and the indexer reader use it.
- **Admin results read:** `DialResultsClient` now uses `AdapterMinTLSVersion`.
- **Heartbeat and message rules:** `MinTLSVersion` is now `tls.VersionTLS13`.

### HTTP clients

- **New package:** `common/httpclient` gives an `http.Client` with a clone of `http.DefaultTransport` and `MinVersion: tls.VersionTLS13`.
- **Executor to indexer:** `cmd/executor` and `integration/pkg/constructors` use `httpclient.New`.
- **Indexer REST reader:** the default client uses `httpclient.New`. A caller-supplied `HTTPClient` does not change.
- **Policy hook client:** the cloned transport now sets the TLS 1.3 minimum.
- **Token attestation APIs (CCTP, Lombard):** the client no longer uses `http.DefaultClient`. It uses `httpclient.NewTransport`.

## Compatibility & Requirements

- Make sure that each HTTPS or gRPC TLS endpoint supports TLS 1.3 before the rollout.
- Examine the external endpoints with `openssl s_client -tls1_3 -connect <host>:443`: the attestation APIs, and the external REST verifiers of the indexer.
