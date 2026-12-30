# Changelog

## [0.1.0](https://github.com/smartcontractkit/chainlink-ccv/compare/integration/evm/v0.0.1...integration/evm/v0.1.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **deployment:** return MCMS batch ops from committee verifier onchain adapter ([#1540](https://github.com/smartcontractkit/chainlink-ccv/issues/1540))
* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410))

### Features

* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410)) ([b84dbed](https://github.com/smartcontractkit/chainlink-ccv/commit/b84dbed0c9e95663dd93e3ea10cbe92f421cf775))
* add onramp upgrade verifier config changeset and refactor ApplyVerifierConfig with options ([#1356](https://github.com/smartcontractkit/chainlink-ccv/issues/1356)) ([b740c6d](https://github.com/smartcontractkit/chainlink-ccv/commit/b740c6d6fa7afce3923ca4d04698db77a3c9b0f8))
* **configdoc:** adopt chainlink-common x/config and check DocComments freshness ([#1477](https://github.com/smartcontractkit/chainlink-ccv/issues/1477)) ([b24e525](https://github.com/smartcontractkit/chainlink-ccv/commit/b24e525334177095293e26ab44393ab38540a50e))
* **deployment:** add chain-agnostic CCV inventory ([#1640](https://github.com/smartcontractkit/chainlink-ccv/issues/1640)) ([303b6d1](https://github.com/smartcontractkit/chainlink-ccv/commit/303b6d18e1141adb731765761bb24e2f60943c3e))
* **deployment:** return MCMS batch ops from committee verifier onchain adapter ([#1540](https://github.com/smartcontractkit/chainlink-ccv/issues/1540)) ([2f3eddd](https://github.com/smartcontractkit/chainlink-ccv/commit/2f3eddd7569cd5c0955bcc1c4a33d28ac2cc66d8))
* **evm:** Derive RMN Remote addresses from ramp contracts' on-chain static config ([#1357](https://github.com/smartcontractkit/chainlink-ccv/issues/1357)) ([32d9d53](https://github.com/smartcontractkit/chainlink-ccv/commit/32d9d534ef3c2d083443b6045f4f649836b0ad65))
* **executor:** enable EVM transmitter balance monitoring ([#1609](https://github.com/smartcontractkit/chainlink-ccv/issues/1609)) ([b4708b1](https://github.com/smartcontractkit/chainlink-ccv/commit/b4708b1409334534ae43649dae424015c749ad04))
* Implement aggregator status API ([#1484](https://github.com/smartcontractkit/chainlink-ccv/issues/1484)) ([cb0b4a4](https://github.com/smartcontractkit/chainlink-ccv/commit/cb0b4a406b64d97edfec71bdc79bb454d2f3d537))
* parse config doc comments via chainlink-common/x/config so pre-generated config can live outside the module ([#1451](https://github.com/smartcontractkit/chainlink-ccv/issues/1451)) ([bfd0913](https://github.com/smartcontractkit/chainlink-ccv/commit/bfd091335c44c8bcdb53830a7556be934862efac))
* push signing key variants at JD registration; add family SigningIdentityReader ([#1230](https://github.com/smartcontractkit/chainlink-ccv/issues/1230)) ([b654f20](https://github.com/smartcontractkit/chainlink-ccv/commit/b654f20972d84ff0e40544ceab32a4b871df05a9))
* remove configure lombard evm dependency ([#1394](https://github.com/smartcontractkit/chainlink-ccv/issues/1394)) ([14a9d8b](https://github.com/smartcontractkit/chainlink-ccv/commit/14a9d8ba943c707baedb50c3faf63a42e450bba8))


### Bug Fixes

* bump ccip, fix RMN refs ([#1335](https://github.com/smartcontractkit/chainlink-ccv/issues/1335)) ([ec35bc0](https://github.com/smartcontractkit/chainlink-ccv/commit/ec35bc0213d36e160e1f59db2286eb8fe07352b0))
* bump chainlink-proto dependency ([#1457](https://github.com/smartcontractkit/chainlink-ccv/issues/1457)) ([1b32fa7](https://github.com/smartcontractkit/chainlink-ccv/commit/1b32fa7e6d5643411fff7146cab31083e76e26a6))
* bump to go 1.26.9 ([#1524](https://github.com/smartcontractkit/chainlink-ccv/issues/1524)) ([d468a05](https://github.com/smartcontractkit/chainlink-ccv/commit/d468a058d97978bd138bffa0aac5cbe331c53e5d))
* dependabump ([#1678](https://github.com/smartcontractkit/chainlink-ccv/issues/1678)) ([17ebd46](https://github.com/smartcontractkit/chainlink-ccv/commit/17ebd469b4c0d39adc978483b10ebf4acd0ee7f1))
* **deployment:** harden NOP committee removal ([#1659](https://github.com/smartcontractkit/chainlink-ccv/issues/1659)) ([2492d04](https://github.com/smartcontractkit/chainlink-ccv/commit/2492d04da317f23f2524b58fe630f8904f93a90b))
* **deps:** bump chain-selectors ([#1313](https://github.com/smartcontractkit/chainlink-ccv/issues/1313)) ([6a75095](https://github.com/smartcontractkit/chainlink-ccv/commit/6a75095ee87a361b4fca05cb4a83ec7a71ae77d6))
* **deps:** bump chain-selectors ([#1347](https://github.com/smartcontractkit/chainlink-ccv/issues/1347)) ([694608e](https://github.com/smartcontractkit/chainlink-ccv/commit/694608e509526c17b9dec1da566c4599655d60a3))
* **deps:** bump chain-selectors ([#1425](https://github.com/smartcontractkit/chainlink-ccv/issues/1425)) ([ec06fe4](https://github.com/smartcontractkit/chainlink-ccv/commit/ec06fe497cd2991aa854c178bddeeeaff4311226))
* **deps:** bump chain-selectors ([#1448](https://github.com/smartcontractkit/chainlink-ccv/issues/1448)) ([e8913fc](https://github.com/smartcontractkit/chainlink-ccv/commit/e8913fc2a59078d8371debcb7ff84ce2ef12ddfb))
* **deps:** bump chain-selectors ([#1505](https://github.com/smartcontractkit/chainlink-ccv/issues/1505)) ([6d8cc8f](https://github.com/smartcontractkit/chainlink-ccv/commit/6d8cc8f90dd55599d714cc56c1588893898cbf19))
* **deps:** bump chain-selectors ([#1645](https://github.com/smartcontractkit/chainlink-ccv/issues/1645)) ([4e53d83](https://github.com/smartcontractkit/chainlink-ccv/commit/4e53d832e3093d09d5689361530944003d952c05))
* **deps:** downgrade github.com/prometheus/common to v0.74.0 and exclude retracted tag ([#1653](https://github.com/smartcontractkit/chainlink-ccv/issues/1653)) ([81508e0](https://github.com/smartcontractkit/chainlink-ccv/commit/81508e03e96d63091b01bcff369550268761240c))
* devenv grafana service log ([#1452](https://github.com/smartcontractkit/chainlink-ccv/issues/1452)) ([8713af5](https://github.com/smartcontractkit/chainlink-ccv/commit/8713af57b8983c9177e77d675a6df5bcdf5368c7))
* **evm:** onramp lane expansion fixes ([#1306](https://github.com/smartcontractkit/chainlink-ccv/issues/1306)) ([41818c8](https://github.com/smartcontractkit/chainlink-ccv/commit/41818c8843bd522bbb49c076371e334ef3ea0909))
* transfer ownership to mcms when deploying ([#1650](https://github.com/smartcontractkit/chainlink-ccv/issues/1650)) ([bfa568d](https://github.com/smartcontractkit/chainlink-ccv/commit/bfa568ddf84999650c7d3a2546d8ce536fd7bbaf))
* Update dep and some small chore ([#1559](https://github.com/smartcontractkit/chainlink-ccv/issues/1559)) ([b299500](https://github.com/smartcontractkit/chainlink-ccv/commit/b299500e3f8be4839ff46b03a0d36a88972d0eb6))
* update lombard and cctp verifier tags to use v2.1.0 ([#1340](https://github.com/smartcontractkit/chainlink-ccv/issues/1340)) ([42174dd](https://github.com/smartcontractkit/chainlink-ccv/commit/42174dd7851db594f319a376caff44747fdfbe4b))
