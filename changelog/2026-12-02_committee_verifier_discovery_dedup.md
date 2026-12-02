# Harden and consolidate NOP committee removal

## Executive Summary

- `adapters.AllDeployedCommitteeVerifierChains` now family-checks, deduplicates, and sorts discovered chain selectors.
- `RemoveNOPFromCommittee` owns the destination allowlist and exclusion behavior previously implemented by CLD's custom wrapper.
- EVM `ApplySignatureConfigs` splits large updates into separate MCMS operations of at most three source configs, keeping current 15-signer updates below Tempo's 30M transaction gas cap.
- Existing consumers retain their APIs; CLD can replace its remove-NOP datastore-filtering scaffold with the core changeset.

## AI Adapter Index

| Symbol | Kind | Search | Location | Section |
|---|---|---|---|---|
| `adapters.AllDeployedCommitteeVerifierChains` | behavior-changed | `\bAllDeployedCommitteeVerifierChains\(` | `deployment/adapters/registry.go:152` | [#destination-discovery-behavior](#destination-discovery-behavior) |
| `EVMCCVCommitteeVerifierOnchainAdapter.ApplySignatureConfigs` | behavior-changed | `\.ApplySignatureConfigs\(` | `integration/evm/adapters/ccv_committee_verifier_onchain.go:118` | [#evm-signature-config-chunking](#evm-signature-config-chunking) |
| `RemoveNOPFromCommitteeInput.DestChainSelectors` | added | `\bDestChainSelectors\b` | `deployment/changesets/remove_nop_from_committee.go:26` | [#scoped-nop-removal](#scoped-nop-removal) |
| `RemoveNOPFromCommitteeInput.ExcludeDestChainSelectors` | added | `\bExcludeDestChainSelectors\b` | `deployment/changesets/remove_nop_from_committee.go:28` | [#scoped-nop-removal](#scoped-nop-removal) |

## Breaking Changes

*No breaking changes.*

## Destination Discovery Behavior

Previously, the helper concatenated every aggregator adapter's `GetDeployedChains` result without validation. A mis-scoped adapter could contribute another family's selectors, and duplicate selectors caused repeated scans and duplicate MCMS batch operations.

The helper now skips selectors whose family differs from the adapter's registered family, emits each selector once, and sorts the result. The function signature is unchanged, and consumers do not need to migrate.

## Scoped NOP Removal

`RemoveNOPFromCommitteeInput` now accepts `DestChainSelectors` and `ExcludeDestChainSelectors`, preserving the payload field names used by CLD. The core changeset validates that every explicitly scoped destination has a `CommitteeVerifier` datastore ref, then filters discovered selectors directly without copying or modifying the datastore.

An empty allowlist selects every discovered verifier, exclusions take precedence, and the two filters can be combined. Add-NOP behavior is unchanged.

CLD follow-up: after adopting a dependency with these fields, register `changesets.RemoveNOPFromCommittee()` directly and remove `RemoveNOPFromCommitteeWithExclusions` plus its datastore-filtering helpers. Core tests cover payload decoding, scope validation, allowlists, exclusions, and combined filters through MCMS proposal generation.

## EVM Signature Config Chunking

`EVMCCVCommitteeVerifierOnchainAdapter.ApplySignatureConfigs` now writes at most three `NewConfigs` per call. A 12-config update therefore produces four MCMS operations rather than one oversized operation. `RemovedSourceChainSelectors` is included only in the first chunk; removal-only changes retain the existing single-call behavior.

Each chunk must remain a separate MCMS operation. Combining the chunks as calls in one `executeBatch` transaction would still exceed Tempo's per-transaction cap. The regression test decodes all four calls, executes them against a simulated EVM `CommitteeVerifier`, and verifies every update and the first-chunk removal.

Replacement proposals should still be simulated through the complete CallProxy → RBACTimelock → CommitteeVerifier path before signing, because wrapper overhead and future committee sizes can change gas requirements.
