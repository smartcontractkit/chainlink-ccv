# Deduplicate committee verifier destination discovery

## Executive Summary

- `adapters.AllDeployedCommitteeVerifierChains` now family-checks, deduplicates, and sorts discovered chain selectors.
- This prevents duplicate committee-verifier writes when multiple registered adapters return the same destination.
- Consumers of add/remove NOP and state-reconstruction flows receive deterministic destination lists without code changes.

## AI Adapter Index

| Symbol | Kind | Search | Location | Section |
|---|---|---|---|---|
| `adapters.AllDeployedCommitteeVerifierChains` | behavior-changed | `\bAllDeployedCommitteeVerifierChains\(` | `deployment/adapters/registry.go:150` | [#destination-discovery-behavior](#destination-discovery-behavior) |

## Breaking Changes

*No breaking changes.*

## Destination Discovery Behavior

Previously, the helper concatenated every aggregator adapter's `GetDeployedChains` result without validation. A mis-scoped adapter could contribute another family's selectors, and duplicate selectors caused repeated scans and duplicate MCMS batch operations.

The helper now skips selectors whose family differs from the adapter's registered family, emits each selector once, and sorts the result. The function signature is unchanged, and consumers do not need to migrate.

Regression coverage verifies duplicate and cross-family results at the discovery boundary and confirms `RemoveNOPFromCommittee` emits one MCMS operation for a duplicated destination.
