# Changelog

## [0.9.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.8.0...build/devenv/v0.9.0) (2026-12-30)


### Features

* add job and transmitter visibility to admin console ([#1595](https://github.com/smartcontractkit/chainlink-ccv/issues/1595)) ([00c4ddd](https://github.com/smartcontractkit/chainlink-ccv/commit/00c4ddd0a959b063ab143f060d0dcee801092760))
* **aggregator:** replace aggregation channels with a durable job queue ([#1592](https://github.com/smartcontractkit/chainlink-ccv/issues/1592)) ([13afa02](https://github.com/smartcontractkit/chainlink-ccv/commit/13afa020dbd8c3cf117c2f1520c04d065461a87b))
* **deployment:** persist JD node inventory for o11y ([#1600](https://github.com/smartcontractkit/chainlink-ccv/issues/1600)) ([817c8fb](https://github.com/smartcontractkit/chainlink-ccv/commit/817c8fb69ae89351e5a45a1ce2234ef3c158c625))
* **devenv:** run the indexer as 2 replicas behind a proxy ([#1632](https://github.com/smartcontractkit/chainlink-ccv/issues/1632)) ([169f412](https://github.com/smartcontractkit/chainlink-ccv/commit/169f412d95c753e95b6347a6f4f50fbd0d362a49))
* **executor:** enable EVM transmitter balance monitoring ([#1609](https://github.com/smartcontractkit/chainlink-ccv/issues/1609)) ([b4708b1](https://github.com/smartcontractkit/chainlink-ccv/commit/b4708b1409334534ae43649dae424015c749ad04))
* Indexer discovery leader election ([#1567](https://github.com/smartcontractkit/chainlink-ccv/issues/1567)) ([1e8fde4](https://github.com/smartcontractkit/chainlink-ccv/commit/1e8fde43ee33f979ab63a3e669de056e3fce1033))
* inject build version and commit into images ([#1597](https://github.com/smartcontractkit/chainlink-ccv/issues/1597)) ([3ceff9f](https://github.com/smartcontractkit/chainlink-ccv/commit/3ceff9fefbe741b5fcdfdcf711484fc1474480f9))
* **MTTP:** add MTTP smoke tests ([#1607](https://github.com/smartcontractkit/chainlink-ccv/issues/1607)) ([b3b10dc](https://github.com/smartcontractkit/chainlink-ccv/commit/b3b10dc7f73d5daf848385e35823ca0570f6350c))


### Bug Fixes

* dependabump ([#1678](https://github.com/smartcontractkit/chainlink-ccv/issues/1678)) ([17ebd46](https://github.com/smartcontractkit/chainlink-ccv/commit/17ebd469b4c0d39adc978483b10ebf4acd0ee7f1))
* **deployment:** route executor jobs and trim proposal metadata ([#1590](https://github.com/smartcontractkit/chainlink-ccv/issues/1590)) ([5a40feb](https://github.com/smartcontractkit/chainlink-ccv/commit/5a40febe67bda34397afa03d8fb1fa48f9c903a3))
* **deps:** bump chain-selectors ([#1645](https://github.com/smartcontractkit/chainlink-ccv/issues/1645)) ([4e53d83](https://github.com/smartcontractkit/chainlink-ccv/commit/4e53d832e3093d09d5689361530944003d952c05))
* **deps:** downgrade github.com/prometheus/common to v0.74.0 and exclude retracted tag ([#1653](https://github.com/smartcontractkit/chainlink-ccv/issues/1653)) ([81508e0](https://github.com/smartcontractkit/chainlink-ccv/commit/81508e03e96d63091b01bcff369550268761240c))
* **devenv:** bump loki to v3.7.9 and register hmac codec as CodecV2 ([#1579](https://github.com/smartcontractkit/chainlink-ccv/issues/1579)) ([1cb714e](https://github.com/smartcontractkit/chainlink-ccv/commit/1cb714e6b1bfbf8ea2f31fbf7776b11ce2064849))
* EVM load gun race condition ([#1644](https://github.com/smartcontractkit/chainlink-ccv/issues/1644)) ([4e8a763](https://github.com/smartcontractkit/chainlink-ccv/commit/4e8a763ebd64abc9feb8f87f92e0a50cbc4df819))
* **executor:** decouple source addresses from destination config ([#1619](https://github.com/smartcontractkit/chainlink-ccv/issues/1619)) ([4c6d6b9](https://github.com/smartcontractkit/chainlink-ccv/commit/4c6d6b93b954fb1a1e35e01ca694212440ff9148))
* transfer ownership to mcms when deploying ([#1650](https://github.com/smartcontractkit/chainlink-ccv/issues/1650)) ([bfa568d](https://github.com/smartcontractkit/chainlink-ccv/commit/bfa568ddf84999650c7d3a2546d8ce536fd7bbaf))

## [0.8.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.7.0...build/devenv/v0.8.0) (2026-11-02)


### Features

* automate node registration ([#1539](https://github.com/smartcontractkit/chainlink-ccv/issues/1539)) ([a8e8ca2](https://github.com/smartcontractkit/chainlink-ccv/commit/a8e8ca2d1f17b8514d88b4b1265fd2e80b0b3c72))
* standalone sr log poller ([#1523](https://github.com/smartcontractkit/chainlink-ccv/issues/1523)) ([877e783](https://github.com/smartcontractkit/chainlink-ccv/commit/877e7830280efddcc1a31e5c92b85fe8f9b49894))


### Bug Fixes

* **devenv:** respect destination max data limits ([#1557](https://github.com/smartcontractkit/chainlink-ccv/issues/1557)) ([bcee11f](https://github.com/smartcontractkit/chainlink-ccv/commit/bcee11f3a851f0dad4a8f0fa99421cb2f5363861))
* Update dep and some small chore ([#1559](https://github.com/smartcontractkit/chainlink-ccv/issues/1559)) ([b299500](https://github.com/smartcontractkit/chainlink-ccv/commit/b299500e3f8be4839ff46b03a0d36a88972d0eb6))

## [0.7.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.6.0...build/devenv/v0.7.0) (2026-10-20)


### ⚠ BREAKING CHANGES

* **tokenverifier:** CCTPCodec via the chain accessor ([#1450](https://github.com/smartcontractkit/chainlink-ccv/issues/1450))
* **verifier:** composable verifier gates via vtypes.Chain ([#1417](https://github.com/smartcontractkit/chainlink-ccv/issues/1417))

### Features

* add degraded health status and per-chain health metrics ([#1507](https://github.com/smartcontractkit/chainlink-ccv/issues/1507)) ([a1e5999](https://github.com/smartcontractkit/chainlink-ccv/commit/a1e5999fe8447a60c3581bb3d804a2de7c72bfcb))
* **configdoc:** adopt chainlink-common x/config and check DocComments freshness ([#1477](https://github.com/smartcontractkit/chainlink-ccv/issues/1477)) ([b24e525](https://github.com/smartcontractkit/chainlink-ccv/commit/b24e525334177095293e26ab44393ab38540a50e))
* enable verifier admin console in devenv and refine recovery UX ([#1517](https://github.com/smartcontractkit/chainlink-ccv/issues/1517)) ([985e291](https://github.com/smartcontractkit/chainlink-ccv/commit/985e29116c11261cb00d9331da16504c1c0ebfed))
* harden dockerfiles ([#1474](https://github.com/smartcontractkit/chainlink-ccv/issues/1474)) ([f6daab8](https://github.com/smartcontractkit/chainlink-ccv/commit/f6daab8956afe96222c196185a140fd4bd04198d))
* Implement aggregator status API ([#1484](https://github.com/smartcontractkit/chainlink-ccv/issues/1484)) ([cb0b4a4](https://github.com/smartcontractkit/chainlink-ccv/commit/cb0b4a406b64d97edfec71bdc79bb454d2f3d537))
* parse config doc comments via chainlink-common/x/config so pre-generated config can live outside the module ([#1451](https://github.com/smartcontractkit/chainlink-ccv/issues/1451)) ([bfd0913](https://github.com/smartcontractkit/chainlink-ccv/commit/bfd091335c44c8bcdb53830a7556be934862efac))
* source reader log poller ([#1482](https://github.com/smartcontractkit/chainlink-ccv/issues/1482)) ([cb1a5f8](https://github.com/smartcontractkit/chainlink-ccv/commit/cb1a5f88448bb5a3875c8e0d627cde9ee793df3d))
* standalone beholder support ([#1467](https://github.com/smartcontractkit/chainlink-ccv/issues/1467)) ([1033ffd](https://github.com/smartcontractkit/chainlink-ccv/commit/1033ffd42646c63623023df7b7247683b1c22294))
* standardize health checks ([#1476](https://github.com/smartcontractkit/chainlink-ccv/issues/1476)) ([3028543](https://github.com/smartcontractkit/chainlink-ccv/commit/302854375e10b1e548b76df2b64fd1c38066b178))
* **tokenverifier:** CCTPCodec via the chain accessor ([#1450](https://github.com/smartcontractkit/chainlink-ccv/issues/1450)) ([96ca522](https://github.com/smartcontractkit/chainlink-ccv/commit/96ca5224edc7295cea6df673432c46df36321ae8))
* **verifier:** job-queue archive lookup by message ID, JSON output, and owner inference ([#1443](https://github.com/smartcontractkit/chainlink-ccv/issues/1443)) ([6c81605](https://github.com/smartcontractkit/chainlink-ccv/commit/6c81605673b594accf94b929a1a733b8a0e07e7f))


### Bug Fixes

* bump chainlink-proto dependency ([#1457](https://github.com/smartcontractkit/chainlink-ccv/issues/1457)) ([1b32fa7](https://github.com/smartcontractkit/chainlink-ccv/commit/1b32fa7e6d5643411fff7146cab31083e76e26a6))
* bump to go 1.26.9 ([#1524](https://github.com/smartcontractkit/chainlink-ccv/issues/1524)) ([d468a05](https://github.com/smartcontractkit/chainlink-ccv/commit/d468a058d97978bd138bffa0aac5cbe331c53e5d))
* **deps:** bump chain-selectors ([#1448](https://github.com/smartcontractkit/chainlink-ccv/issues/1448)) ([e8913fc](https://github.com/smartcontractkit/chainlink-ccv/commit/e8913fc2a59078d8371debcb7ff84ce2ef12ddfb))
* **deps:** bump chain-selectors ([#1505](https://github.com/smartcontractkit/chainlink-ccv/issues/1505)) ([6d8cc8f](https://github.com/smartcontractkit/chainlink-ccv/commit/6d8cc8f90dd55599d714cc56c1588893898cbf19))
* devenv grafana service log ([#1452](https://github.com/smartcontractkit/chainlink-ccv/issues/1452)) ([8713af5](https://github.com/smartcontractkit/chainlink-ccv/commit/8713af57b8983c9177e77d675a6df5bcdf5368c7))
* improve JD connection reliability ([#1513](https://github.com/smartcontractkit/chainlink-ccv/issues/1513)) ([c3982fc](https://github.com/smartcontractkit/chainlink-ccv/commit/c3982fc37fe3ab0c2222e5115df27bddd3e527f8))
* **replay:** persist message drops ([#1447](https://github.com/smartcontractkit/chainlink-ccv/issues/1447)) ([78d7875](https://github.com/smartcontractkit/chainlink-ccv/commit/78d7875a84f1bb210db3494df66364666b5f52f1))
* tcapi max data size test needs to query the max data size from source FQ ([#1510](https://github.com/smartcontractkit/chainlink-ccv/issues/1510)) ([2190887](https://github.com/smartcontractkit/chainlink-ccv/commit/21908877345ab310603ac1113040689c3d1bc6fb))
* **tokenverifier:** CCTP codec selection for source chains ([#1475](https://github.com/smartcontractkit/chainlink-ccv/issues/1475)) ([43a93c9](https://github.com/smartcontractkit/chainlink-ccv/commit/43a93c9c6184b23d6913bf0604ec34167afd441c))


### Code Refactoring

* **verifier:** composable verifier gates via vtypes.Chain ([#1417](https://github.com/smartcontractkit/chainlink-ccv/issues/1417)) ([f920c80](https://github.com/smartcontractkit/chainlink-ccv/commit/f920c808e0ba7c886ca07aec50d3013dc360381b))

## [0.6.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.5.0...build/devenv/v0.6.0) (2026-09-09)


### ⚠ BREAKING CHANGES

* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410))
* **devenv:** declarative token pairing ([#1405](https://github.com/smartcontractkit/chainlink-ccv/issues/1405))

### Features

* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410)) ([b84dbed](https://github.com/smartcontractkit/chainlink-ccv/commit/b84dbed0c9e95663dd93e3ea10cbe92f421cf775))
* **devenv:** declarative token pairing ([#1405](https://github.com/smartcontractkit/chainlink-ccv/issues/1405)) ([0be567c](https://github.com/smartcontractkit/chainlink-ccv/commit/0be567ccfeb9aec4ce4a08dadcda01e0144d050f))
* **devenv:** gas limit support + NewTokenCombinationFromRefs ([#1398](https://github.com/smartcontractkit/chainlink-ccv/issues/1398)) ([3c7d1ce](https://github.com/smartcontractkit/chainlink-ccv/commit/3c7d1cef9c36bc4da75d251db7dcf6e9ffbb552a))
* remove configure lombard evm dependency ([#1394](https://github.com/smartcontractkit/chainlink-ccv/issues/1394)) ([14a9d8b](https://github.com/smartcontractkit/chainlink-ccv/commit/14a9d8ba943c707baedb50c3faf63a42e450bba8))
* **verifier:** policy hooks ([#1380](https://github.com/smartcontractkit/chainlink-ccv/issues/1380)) ([039ff50](https://github.com/smartcontractkit/chainlink-ccv/commit/039ff507b30c5d31a32f8745f5a82f4efca392ad))


### Bug Fixes

* **deps:** bump chain-selectors ([#1425](https://github.com/smartcontractkit/chainlink-ccv/issues/1425)) ([ec06fe4](https://github.com/smartcontractkit/chainlink-ccv/commit/ec06fe497cd2991aa854c178bddeeeaff4311226))

## [0.5.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.4.0...build/devenv/v0.5.0) (2026-08-31)


### Features

* Batch chain status updates ([#1373](https://github.com/smartcontractkit/chainlink-ccv/issues/1373)) ([2c733db](https://github.com/smartcontractkit/chainlink-ccv/commit/2c733dbd7182c8951cc31a211bb38bfecf605b97))
* devenv: Allow setting token verifier modifiers ([#1379](https://github.com/smartcontractkit/chainlink-ccv/issues/1379)) ([7fd4cfe](https://github.com/smartcontractkit/chainlink-ccv/commit/7fd4cfe03ca03c9f051348539f86c158e7a98b4f))
* **devenv:** agnostic infra for failover tests ([#1378](https://github.com/smartcontractkit/chainlink-ccv/issues/1378)) ([a066cf5](https://github.com/smartcontractkit/chainlink-ccv/commit/a066cf58abb015a4fdaf91a6875964a1e3ac7a87))
* Scope config to chains for that verifier's chain family ([#1384](https://github.com/smartcontractkit/chainlink-ccv/issues/1384)) ([49be32a](https://github.com/smartcontractkit/chainlink-ccv/commit/49be32a9332eb43df343e4291a7254f0ddb6b18e))

## [0.4.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.3.0...build/devenv/v0.4.0) (2026-08-21)


### Features

* add evm fire-forget flag ([#1359](https://github.com/smartcontractkit/chainlink-ccv/issues/1359)) ([40b5304](https://github.com/smartcontractkit/chainlink-ccv/commit/40b5304d670fecfd03d7f586e4fafc4e0803dfde))
* add onramp upgrade verifier config changeset and refactor ApplyVerifierConfig with options ([#1356](https://github.com/smartcontractkit/chainlink-ccv/issues/1356)) ([b740c6d](https://github.com/smartcontractkit/chainlink-ccv/commit/b740c6d6fa7afce3923ca4d04698db77a3c9b0f8))
* bump verifier_executor.json dash w/ new panels ([#1337](https://github.com/smartcontractkit/chainlink-ccv/issues/1337)) ([870200f](https://github.com/smartcontractkit/chainlink-ccv/commit/870200f58cb67508a6ef930092f4cbac01601a3b))
* **cli:** ccv migrate export/inspect commands ([#1320](https://github.com/smartcontractkit/chainlink-ccv/issues/1320)) ([e72f479](https://github.com/smartcontractkit/chainlink-ccv/commit/e72f479c52122c5eec86a2e0b2bea57423644acc))
* **devenv:** CL-to-standalone cutover tooling and migration e2e ([#1319](https://github.com/smartcontractkit/chainlink-ccv/issues/1319)) ([e8cbe91](https://github.com/smartcontractkit/chainlink-ccv/commit/e8cbe91f55bb31829ff8f804a089b8c84058501c))
* **evm:** Derive RMN Remote addresses from ramp contracts' on-chain static config ([#1357](https://github.com/smartcontractkit/chainlink-ccv/issues/1357)) ([32d9d53](https://github.com/smartcontractkit/chainlink-ccv/commit/32d9d534ef3c2d083443b6045f4f649836b0ad65))
* **evm:** drive restart-orphaned transactions to completion ([#1332](https://github.com/smartcontractkit/chainlink-ccv/issues/1332)) ([c20ed8a](https://github.com/smartcontractkit/chainlink-ccv/commit/c20ed8ad084b30e7bc504238fa60bd6b0c84e3e1))
* **executor:** add pipeline state metrics ([#1339](https://github.com/smartcontractkit/chainlink-ccv/issues/1339)) ([b25bb1a](https://github.com/smartcontractkit/chainlink-ccv/commit/b25bb1a6e9f79ea05daaf17b253a12fc7f7a60a0))
* Make the CSA key mode/backend-driven ([#1322](https://github.com/smartcontractkit/chainlink-ccv/issues/1322)) ([d8bcf56](https://github.com/smartcontractkit/chainlink-ccv/commit/d8bcf56adae5972c7f7dc654a9946a6cbb90f053))


### Bug Fixes

* bump ccip, fix RMN refs ([#1335](https://github.com/smartcontractkit/chainlink-ccv/issues/1335)) ([ec35bc0](https://github.com/smartcontractkit/chainlink-ccv/commit/ec35bc0213d36e160e1f59db2286eb8fe07352b0))
* **deps:** bump chain-selectors ([#1347](https://github.com/smartcontractkit/chainlink-ccv/issues/1347)) ([694608e](https://github.com/smartcontractkit/chainlink-ccv/commit/694608e509526c17b9dec1da566c4599655d60a3))
* **devenv:** retry tx receipt fetch with exponential backoff ([#1361](https://github.com/smartcontractkit/chainlink-ccv/issues/1361)) ([348cf20](https://github.com/smartcontractkit/chainlink-ccv/commit/348cf204a17ebdd945f356a5eb4f3ef52923112b))
* **evm:** harden standalone cutover parity ([#1343](https://github.com/smartcontractkit/chainlink-ccv/issues/1343)) ([8bff61f](https://github.com/smartcontractkit/chainlink-ccv/commit/8bff61f994cdcec4808ce0c5bbbf4bedeb410c97))
* update lombard and cctp verifier tags to use v2.1.0 ([#1340](https://github.com/smartcontractkit/chainlink-ccv/issues/1340)) ([42174dd](https://github.com/smartcontractkit/chainlink-ccv/commit/42174dd7851db594f319a376caff44747fdfbe4b))

## [0.3.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.2.0...build/devenv/v0.3.0) (2026-07-30)


### ⚠ BREAKING CHANGES

* **devenv:** expose src/dest tx hashes in tcapi run results ([#1289](https://github.com/smartcontractkit/chainlink-ccv/issues/1289))
* **devenv:** use narrower chain interfaces in tcapi ([#1281](https://github.com/smartcontractkit/chainlink-ccv/issues/1281))

### Features

* Add KMS support ([#1301](https://github.com/smartcontractkit/chainlink-ccv/issues/1301)) ([89d4e91](https://github.com/smartcontractkit/chainlink-ccv/commit/89d4e910ee5ffdb64d68a4eeefad003b353659f7))
* Backpressure improvements ([#1285](https://github.com/smartcontractkit/chainlink-ccv/issues/1285)) ([44cdcc0](https://github.com/smartcontractkit/chainlink-ccv/commit/44cdcc055b60a6cd4eb0433d92927cfa4095c94b))
* **devenv:** expose src/dest tx hashes in tcapi run results ([#1289](https://github.com/smartcontractkit/chainlink-ccv/issues/1289)) ([cb90ee4](https://github.com/smartcontractkit/chainlink-ccv/commit/cb90ee49ef8d052093e7ec85cc325e5788dff71b))
* **devenv:** use narrower chain interfaces in tcapi ([#1281](https://github.com/smartcontractkit/chainlink-ccv/issues/1281)) ([9002411](https://github.com/smartcontractkit/chainlink-ccv/commit/9002411014bbed57a7bb1a01669a559c01c74769))
* **evm:** deprecate CTF from evm standalone ([#1305](https://github.com/smartcontractkit/chainlink-ccv/issues/1305)) ([f72fd9b](https://github.com/smartcontractkit/chainlink-ccv/commit/f72fd9b209e7e03048026437242a543cd354d400))
* **evm:** RPC failover in standalone accessors ([#1299](https://github.com/smartcontractkit/chainlink-ccv/issues/1299)) ([46b6c7a](https://github.com/smartcontractkit/chainlink-ccv/commit/46b6c7ad820d2b80b14d44bfe4e71992a6286461))
* **evm:** use production chain services in standalone accessors ([#1292](https://github.com/smartcontractkit/chainlink-ccv/issues/1292)) ([10f02b0](https://github.com/smartcontractkit/chainlink-ccv/commit/10f02b07feb54c46ced9413ca127a4d57a718533))
* migrate chaos tests to e2e/chaos package and V3 RunScenario ([#1226](https://github.com/smartcontractkit/chainlink-ccv/issues/1226)) ([a0fde4d](https://github.com/smartcontractkit/chainlink-ccv/commit/a0fde4d69fe06522acd7b931718f9fec83d8496a))
* Remove blocking mechanism in enqueue ([#1298](https://github.com/smartcontractkit/chainlink-ccv/issues/1298)) ([ff0e27d](https://github.com/smartcontractkit/chainlink-ccv/commit/ff0e27d4391e7c4d9938c46d6f505bd9d71b2aed))
* Use redis for heartbeat config ([#1284](https://github.com/smartcontractkit/chainlink-ccv/issues/1284)) ([c2352c5](https://github.com/smartcontractkit/chainlink-ccv/commit/c2352c521f6e969121797e6d8efda4e7e035c3ac))


### Bug Fixes

* **deps:** bump chain-selectors ([#1313](https://github.com/smartcontractkit/chainlink-ccv/issues/1313)) ([6a75095](https://github.com/smartcontractkit/chainlink-ccv/commit/6a75095ee87a361b4fca05cb4a83ec7a71ae77d6))
* **evm:** onramp lane expansion fixes ([#1306](https://github.com/smartcontractkit/chainlink-ccv/issues/1306)) ([41818c8](https://github.com/smartcontractkit/chainlink-ccv/commit/41818c8843bd522bbb49c076371e334ef3ea0909))
* replace the empty executor args and token args with real optional params ([#1300](https://github.com/smartcontractkit/chainlink-ccv/issues/1300)) ([23bba21](https://github.com/smartcontractkit/chainlink-ccv/commit/23bba213dfd737157e3418457dc92173e82d452b))
* Revert "feat: Backpressure improvements" ([#1296](https://github.com/smartcontractkit/chainlink-ccv/issues/1296)) ([6b42ff1](https://github.com/smartcontractkit/chainlink-ccv/commit/6b42ff14db43c4c0dabe8efa45d97ad6ad2644e0))

## [0.2.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.1.0...build/devenv/v0.2.0) (2026-07-20)


### ⚠ BREAKING CHANGES

* remove blockchain_infos from application config (CCIP-12443) ([#1271](https://github.com/smartcontractkit/chainlink-ccv/issues/1271))

### Features

* **devenv:** less verbose "ccv up" ([#1244](https://github.com/smartcontractkit/chainlink-ccv/issues/1244)) ([c4567d7](https://github.com/smartcontractkit/chainlink-ccv/commit/c4567d77f9df7cf395f0b7914d928c469496502a))
* remove blockchain_infos from application config (CCIP-12443) ([#1271](https://github.com/smartcontractkit/chainlink-ccv/issues/1271)) ([2b5159a](https://github.com/smartcontractkit/chainlink-ccv/commit/2b5159afb28f5b6de74815940faf2468e1c51c3f))

## [0.1.0](https://github.com/smartcontractkit/chainlink-ccv/compare/build/devenv/v0.0.1...build/devenv/v0.1.0) (2026-07-16)


### ⚠ BREAKING CHANGES

* **bootstrap:** prune With* options in favor of config ([#1265](https://github.com/smartcontractkit/chainlink-ccv/issues/1265))

### Features

* **devenv/tcapi:** bound persistent-network event scans, add delivery-only Run mode ([#1221](https://github.com/smartcontractkit/chainlink-ccv/issues/1221)) ([60f7260](https://github.com/smartcontractkit/chainlink-ccv/commit/60f72600d913b9d2a424fc4ae756c8744d569e99))
* **devenv:** add LockRelease 1.6.1 token pool support  ([#1136](https://github.com/smartcontractkit/chainlink-ccv/issues/1136)) ([850b108](https://github.com/smartcontractkit/chainlink-ccv/commit/850b108a2623f0f75be9f2ae80522adc90531ec6))
* support JD-free devenvs ([#1257](https://github.com/smartcontractkit/chainlink-ccv/issues/1257)) ([4273608](https://github.com/smartcontractkit/chainlink-ccv/commit/4273608b44ab43b8cdf9cbaf3223bd2333e16767))
* unify JD for CL/standalone devenv flows ([#1264](https://github.com/smartcontractkit/chainlink-ccv/issues/1264)) ([0822fd8](https://github.com/smartcontractkit/chainlink-ccv/commit/0822fd827e1e3108d9e8ffdc8e68878641030a6a))
* use config instead of blockchain info ([#1267](https://github.com/smartcontractkit/chainlink-ccv/issues/1267)) ([3ac5492](https://github.com/smartcontractkit/chainlink-ccv/commit/3ac54920dd0862401c3779fd87eca26f4018e24e))


### Bug Fixes

* update ingestion timestamp on message replay/redelivery ([#1173](https://github.com/smartcontractkit/chainlink-ccv/issues/1173)) ([1951128](https://github.com/smartcontractkit/chainlink-ccv/commit/1951128abf2e556591f4824565b7e622c14cc24c))
* verifier target label ([#1200](https://github.com/smartcontractkit/chainlink-ccv/issues/1200)) ([7e4917a](https://github.com/smartcontractkit/chainlink-ccv/commit/7e4917ac4f0d1e3a747c3f8c4643e6208b268cf8))


### Code Refactoring

* **bootstrap:** prune With* options in favor of config ([#1265](https://github.com/smartcontractkit/chainlink-ccv/issues/1265)) ([931cc17](https://github.com/smartcontractkit/chainlink-ccv/commit/931cc17a239f992ae49c19f0dcbc20ee0b2e5b8b))
