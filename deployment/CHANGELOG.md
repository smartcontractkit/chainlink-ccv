# Changelog

## [0.3.0](https://github.com/smartcontractkit/chainlink-ccv/compare/deployment/v0.2.0...deployment/v0.3.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **deployment:** clarify verifier job scopes and group committees ([#1649](https://github.com/smartcontractkit/chainlink-ccv/issues/1649))

### Features

* **deployment:** clarify verifier job scopes and group committees ([#1649](https://github.com/smartcontractkit/chainlink-ccv/issues/1649)) ([29a6f0d](https://github.com/smartcontractkit/chainlink-ccv/commit/29a6f0d80e8d415ff2522bc98cbb2a5005025a79))


### Bug Fixes

* dependabump ([#1678](https://github.com/smartcontractkit/chainlink-ccv/issues/1678)) ([17ebd46](https://github.com/smartcontractkit/chainlink-ccv/commit/17ebd469b4c0d39adc978483b10ebf4acd0ee7f1))
* **deployment:** harden NOP committee removal ([#1659](https://github.com/smartcontractkit/chainlink-ccv/issues/1659)) ([2492d04](https://github.com/smartcontractkit/chainlink-ccv/commit/2492d04da317f23f2524b58fe630f8904f93a90b))
* **deps:** bump chain-selectors ([#1645](https://github.com/smartcontractkit/chainlink-ccv/issues/1645)) ([4e53d83](https://github.com/smartcontractkit/chainlink-ccv/commit/4e53d832e3093d09d5689361530944003d952c05))
* **deps:** downgrade github.com/prometheus/common to v0.74.0 and exclude retracted tag ([#1653](https://github.com/smartcontractkit/chainlink-ccv/issues/1653)) ([81508e0](https://github.com/smartcontractkit/chainlink-ccv/commit/81508e03e96d63091b01bcff369550268761240c))
* transfer ownership to mcms when deploying ([#1650](https://github.com/smartcontractkit/chainlink-ccv/issues/1650)) ([bfa568d](https://github.com/smartcontractkit/chainlink-ccv/commit/bfa568ddf84999650c7d3a2546d8ce536fd7bbaf))

## [0.2.0](https://github.com/smartcontractkit/chainlink-ccv/compare/deployment/v0.1.0...deployment/v0.2.0) (2026-11-25)


### ⚠ BREAKING CHANGES

* token verifier config validation strictness, validate-config CLI ([#1544](https://github.com/smartcontractkit/chainlink-ccv/issues/1544))
* **deployment:** return MCMS batch ops from committee verifier onchain adapter ([#1540](https://github.com/smartcontractkit/chainlink-ccv/issues/1540))
* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410))

### Features

* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410)) ([b84dbed](https://github.com/smartcontractkit/chainlink-ccv/commit/b84dbed0c9e95663dd93e3ea10cbe92f421cf775))
* Add lane off-chain readiness preflight ([#1432](https://github.com/smartcontractkit/chainlink-ccv/issues/1432)) ([26f851e](https://github.com/smartcontractkit/chainlink-ccv/commit/26f851ed033b80bdf8832b4668389c94c91a4713))
* add onramp upgrade verifier config changeset and refactor ApplyVerifierConfig with options ([#1356](https://github.com/smartcontractkit/chainlink-ccv/issues/1356)) ([b740c6d](https://github.com/smartcontractkit/chainlink-ccv/commit/b740c6d6fa7afce3923ca4d04698db77a3c9b0f8))
* automate node registration ([#1539](https://github.com/smartcontractkit/chainlink-ccv/issues/1539)) ([a8e8ca2](https://github.com/smartcontractkit/chainlink-ccv/commit/a8e8ca2d1f17b8514d88b4b1265fd2e80b0b3c72))
* **configdoc:** adopt chainlink-common x/config and check DocComments freshness ([#1477](https://github.com/smartcontractkit/chainlink-ccv/issues/1477)) ([b24e525](https://github.com/smartcontractkit/chainlink-ccv/commit/b24e525334177095293e26ab44393ab38540a50e))
* **deployment:** add chain-agnostic CCV inventory ([#1640](https://github.com/smartcontractkit/chainlink-ccv/issues/1640)) ([303b6d1](https://github.com/smartcontractkit/chainlink-ccv/commit/303b6d18e1141adb731765761bb24e2f60943c3e))
* **deployment:** persist JD node inventory for o11y ([#1600](https://github.com/smartcontractkit/chainlink-ccv/issues/1600)) ([817c8fb](https://github.com/smartcontractkit/chainlink-ccv/commit/817c8fb69ae89351e5a45a1ce2234ef3c158c625))
* **deployment:** return MCMS batch ops from committee verifier onchain adapter ([#1540](https://github.com/smartcontractkit/chainlink-ccv/issues/1540)) ([2f3eddd](https://github.com/smartcontractkit/chainlink-ccv/commit/2f3eddd7569cd5c0955bcc1c4a33d28ac2cc66d8))
* **evm:** Derive RMN Remote addresses from ramp contracts' on-chain static config ([#1357](https://github.com/smartcontractkit/chainlink-ccv/issues/1357)) ([32d9d53](https://github.com/smartcontractkit/chainlink-ccv/commit/32d9d534ef3c2d083443b6045f4f649836b0ad65))
* **executor:** enable EVM transmitter balance monitoring ([#1609](https://github.com/smartcontractkit/chainlink-ccv/issues/1609)) ([b4708b1](https://github.com/smartcontractkit/chainlink-ccv/commit/b4708b1409334534ae43649dae424015c749ad04))
* Implement aggregator status API ([#1484](https://github.com/smartcontractkit/chainlink-ccv/issues/1484)) ([cb0b4a4](https://github.com/smartcontractkit/chainlink-ccv/commit/cb0b4a406b64d97edfec71bdc79bb454d2f3d537))
* parse config doc comments via chainlink-common/x/config so pre-generated config can live outside the module ([#1451](https://github.com/smartcontractkit/chainlink-ccv/issues/1451)) ([bfd0913](https://github.com/smartcontractkit/chainlink-ccv/commit/bfd091335c44c8bcdb53830a7556be934862efac))
* remove configure lombard evm dependency ([#1394](https://github.com/smartcontractkit/chainlink-ccv/issues/1394)) ([14a9d8b](https://github.com/smartcontractkit/chainlink-ccv/commit/14a9d8ba943c707baedb50c3faf63a42e450bba8))
* token verifier config validation strictness, validate-config CLI ([#1544](https://github.com/smartcontractkit/chainlink-ccv/issues/1544)) ([c95a0b2](https://github.com/smartcontractkit/chainlink-ccv/commit/c95a0b2e7833a3010989aef0f548bd695aa8df12))
* **verifier:** policy hooks ([#1380](https://github.com/smartcontractkit/chainlink-ccv/issues/1380)) ([039ff50](https://github.com/smartcontractkit/chainlink-ccv/commit/039ff507b30c5d31a32f8745f5a82f4efca392ad))


### Bug Fixes

* bump chainlink-proto dependency ([#1457](https://github.com/smartcontractkit/chainlink-ccv/issues/1457)) ([1b32fa7](https://github.com/smartcontractkit/chainlink-ccv/commit/1b32fa7e6d5643411fff7146cab31083e76e26a6))
* bump to go 1.26.9 ([#1524](https://github.com/smartcontractkit/chainlink-ccv/issues/1524)) ([d468a05](https://github.com/smartcontractkit/chainlink-ccv/commit/d468a058d97978bd138bffa0aac5cbe331c53e5d))
* **deployment:** [CCIP-13618] prune stored job proposals to latest and active ([#1478](https://github.com/smartcontractkit/chainlink-ccv/issues/1478)) ([4e7896f](https://github.com/smartcontractkit/chainlink-ccv/commit/4e7896f85dd8aa533601f2daf1fb11dbcc824be4))
* **deployment:** guard multi-aggregator standalone verifier jobs ([#1593](https://github.com/smartcontractkit/chainlink-ccv/issues/1593)) ([2dcc0f8](https://github.com/smartcontractkit/chainlink-ccv/commit/2dcc0f8d51fdfb6c557104ba49e2b1fab1675ff9))
* **deployment:** route executor jobs and trim proposal metadata ([#1590](https://github.com/smartcontractkit/chainlink-ccv/issues/1590)) ([5a40feb](https://github.com/smartcontractkit/chainlink-ccv/commit/5a40febe67bda34397afa03d8fb1fa48f9c903a3))
* **deployment:** use current JD state for config apply ([#1617](https://github.com/smartcontractkit/chainlink-ccv/issues/1617)) ([fa3830e](https://github.com/smartcontractkit/chainlink-ccv/commit/fa3830e0a32cdd8ae4f9f3af933ff1066ffe3f0f))
* **deps:** bump chain-selectors ([#1347](https://github.com/smartcontractkit/chainlink-ccv/issues/1347)) ([694608e](https://github.com/smartcontractkit/chainlink-ccv/commit/694608e509526c17b9dec1da566c4599655d60a3))
* **deps:** bump chain-selectors ([#1425](https://github.com/smartcontractkit/chainlink-ccv/issues/1425)) ([ec06fe4](https://github.com/smartcontractkit/chainlink-ccv/commit/ec06fe497cd2991aa854c178bddeeeaff4311226))
* **deps:** bump chain-selectors ([#1448](https://github.com/smartcontractkit/chainlink-ccv/issues/1448)) ([e8913fc](https://github.com/smartcontractkit/chainlink-ccv/commit/e8913fc2a59078d8371debcb7ff84ce2ef12ddfb))
* **deps:** bump chain-selectors ([#1505](https://github.com/smartcontractkit/chainlink-ccv/issues/1505)) ([6d8cc8f](https://github.com/smartcontractkit/chainlink-ccv/commit/6d8cc8f90dd55599d714cc56c1588893898cbf19))
* detect executor config drift and stabilize tests ([#1622](https://github.com/smartcontractkit/chainlink-ccv/issues/1622)) ([9bd7f37](https://github.com/smartcontractkit/chainlink-ccv/commit/9bd7f3798d65f9aba00e5ecdec87433531f14f9f))
* devenv grafana service log ([#1452](https://github.com/smartcontractkit/chainlink-ccv/issues/1452)) ([8713af5](https://github.com/smartcontractkit/chainlink-ccv/commit/8713af57b8983c9177e77d675a6df5bcdf5368c7))
* **executor:** decouple source addresses from destination config ([#1619](https://github.com/smartcontractkit/chainlink-ccv/issues/1619)) ([4c6d6b9](https://github.com/smartcontractkit/chainlink-ccv/commit/4c6d6b93b954fb1a1e35e01ca694212440ff9148))
* Update dep and some small chore ([#1559](https://github.com/smartcontractkit/chainlink-ccv/issues/1559)) ([b299500](https://github.com/smartcontractkit/chainlink-ccv/commit/b299500e3f8be4839ff46b03a0d36a88972d0eb6))
* update lombard and cctp verifier tags to use v2.1.0 ([#1340](https://github.com/smartcontractkit/chainlink-ccv/issues/1340)) ([42174dd](https://github.com/smartcontractkit/chainlink-ccv/commit/42174dd7851db594f319a376caff44747fdfbe4b))
* **verifier:** reject [policy_hook] in Chainlink-node mode at boot ([#1414](https://github.com/smartcontractkit/chainlink-ccv/issues/1414)) ([23f8516](https://github.com/smartcontractkit/chainlink-ccv/commit/23f8516dbaf4b1e68154389956f642f9534464a5))

## [0.1.0](https://github.com/smartcontractkit/chainlink-ccv/compare/deployment/v0.0.1...deployment/v0.1.0) (2026-07-30)


### Features

* push signing key variants at JD registration; add family SigningIdentityReader ([#1230](https://github.com/smartcontractkit/chainlink-ccv/issues/1230)) ([b654f20](https://github.com/smartcontractkit/chainlink-ccv/commit/b654f20972d84ff0e40544ceab32a4b871df05a9))
* support JD-free devenvs ([#1257](https://github.com/smartcontractkit/chainlink-ccv/issues/1257)) ([4273608](https://github.com/smartcontractkit/chainlink-ccv/commit/4273608b44ab43b8cdf9cbaf3223bd2333e16767))
* unify JD for CL/standalone devenv flows ([#1264](https://github.com/smartcontractkit/chainlink-ccv/issues/1264)) ([0822fd8](https://github.com/smartcontractkit/chainlink-ccv/commit/0822fd827e1e3108d9e8ffdc8e68878641030a6a))
* verifier + executor bundle changeset ([#1288](https://github.com/smartcontractkit/chainlink-ccv/issues/1288)) ([73e8166](https://github.com/smartcontractkit/chainlink-ccv/commit/73e81665e03ff5c17803234cb803d28de1d56e85))


### Bug Fixes

* **deps:** bump chain-selectors ([#1313](https://github.com/smartcontractkit/chainlink-ccv/issues/1313)) ([6a75095](https://github.com/smartcontractkit/chainlink-ccv/commit/6a75095ee87a361b4fca05cb4a83ec7a71ae77d6))
* **evm:** force canonical signer identity ([#1310](https://github.com/smartcontractkit/chainlink-ccv/issues/1310)) ([620fac7](https://github.com/smartcontractkit/chainlink-ccv/commit/620fac72ead2531328f2efcbba2ecc429bff999f))
* **evm:** onramp lane expansion fixes ([#1306](https://github.com/smartcontractkit/chainlink-ccv/issues/1306)) ([41818c8](https://github.com/smartcontractkit/chainlink-ccv/commit/41818c8843bd522bbb49c076371e334ef3ea0909))
* skip JD chain support validation for non-EVM verifier adapter ([#1308](https://github.com/smartcontractkit/chainlink-ccv/issues/1308)) ([4015d2c](https://github.com/smartcontractkit/chainlink-ccv/commit/4015d2cf3dbf454d2d83c0a769abbddb3d1e068d))
