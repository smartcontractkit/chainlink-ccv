# Changelog

## [0.24.3](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.24.2...v0.24.3) (2026-12-30)


### Bug Fixes

* dependabump ([#1678](https://github.com/smartcontractkit/chainlink-ccv/issues/1678)) ([17ebd46](https://github.com/smartcontractkit/chainlink-ccv/commit/17ebd469b4c0d39adc978483b10ebf4acd0ee7f1))
* get ccv message error non retryable ([#1670](https://github.com/smartcontractkit/chainlink-ccv/issues/1670)) ([e86176d](https://github.com/smartcontractkit/chainlink-ccv/commit/e86176ddbb80202b4c7ba3f5b7c2f6c4e144ab50))

## [0.24.2](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.24.1...v0.24.2) (2026-12-14)


### Bug Fixes

* **ccip:** CCIP-15133 log event msg is published ([#1667](https://github.com/smartcontractkit/chainlink-ccv/issues/1667)) ([5c887df](https://github.com/smartcontractkit/chainlink-ccv/commit/5c887dfd07a532ec2984c1ebe15b9a004971c405))
* **verifier:** clear finality violation gauge on reset ([#1669](https://github.com/smartcontractkit/chainlink-ccv/issues/1669)) ([ae3fbec](https://github.com/smartcontractkit/chainlink-ccv/commit/ae3fbec486dce1af41d15a1819562ca66e9a6487))

## [0.24.1](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.24.0...v0.24.1) (2026-12-11)


### Bug Fixes

* **deps:** downgrade github.com/prometheus/common to v0.74.0 and exclude retracted tag ([#1653](https://github.com/smartcontractkit/chainlink-ccv/issues/1653)) ([81508e0](https://github.com/smartcontractkit/chainlink-ccv/commit/81508e03e96d63091b01bcff369550268761240c))
* **executor:** add not_default_executor reason for skip ([#1665](https://github.com/smartcontractkit/chainlink-ccv/issues/1665)) ([f019bd3](https://github.com/smartcontractkit/chainlink-ccv/commit/f019bd3483868d942ed81a2bfd76ca7990b3b44f))

## [0.24.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.23.0...v0.24.0) (2026-11-30)


### Features

* **indexer:** keep the worker state on each message ([#1635](https://github.com/smartcontractkit/chainlink-ccv/issues/1635)) ([433f5ac](https://github.com/smartcontractkit/chainlink-ccv/commit/433f5acc3bfd78e02e12d7dca6a324805755ed78))
* **indexer:** lock database migrations across replicas ([#1631](https://github.com/smartcontractkit/chainlink-ccv/issues/1631)) ([3929116](https://github.com/smartcontractkit/chainlink-ccv/commit/39291167326c1c9e35ba1a3bbb24b4b80dfe61ac))
* **indexer:** message replay puts messages back in the worker queue ([#1637](https://github.com/smartcontractkit/chainlink-ccv/issues/1637)) ([c6797d2](https://github.com/smartcontractkit/chainlink-ccv/commit/c6797d201b87e72e5aec995798e1bac4eb44b3b5))
* **indexer:** workers claim messages from Postgres on all replicas ([#1636](https://github.com/smartcontractkit/chainlink-ccv/issues/1636)) ([71a6dac](https://github.com/smartcontractkit/chainlink-ccv/commit/71a6dac181c86adab673d9cea6e10f1347143c74))
* **pricer:** Add CCIP API Accessor for Address Decoding ([#1629](https://github.com/smartcontractkit/chainlink-ccv/issues/1629)) ([6661002](https://github.com/smartcontractkit/chainlink-ccv/commit/66610021d16fb06f12959adcc94c3b8dc0893cdf))


### Bug Fixes

* **aggregator:** Serialize seq_num increment for aggregator report ([#1643](https://github.com/smartcontractkit/chainlink-ccv/issues/1643)) ([b11e4a9](https://github.com/smartcontractkit/chainlink-ccv/commit/b11e4a9966572c9d340cb6f34ac5273d397862e8))
* **deps:** bump chain-selectors ([#1645](https://github.com/smartcontractkit/chainlink-ccv/issues/1645)) ([4e53d83](https://github.com/smartcontractkit/chainlink-ccv/commit/4e53d832e3093d09d5689361530944003d952c05))
* execution attempt poller log splitting ([#1652](https://github.com/smartcontractkit/chainlink-ccv/issues/1652)) ([ce1daed](https://github.com/smartcontractkit/chainlink-ccv/commit/ce1daed582db6a4fecc2663e0f17710aaf7f4f58))
* **indexer:** retry a message when a configured verifier did not start ([#1634](https://github.com/smartcontractkit/chainlink-ccv/issues/1634)) ([ec509c1](https://github.com/smartcontractkit/chainlink-ccv/commit/ec509c19793fb0ae67d1b6fae934614c535dc440))

## [0.23.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.22.1...v0.23.0) (2026-11-23)


### Features

* **evm:** support send-only nodes in standalone ([#1626](https://github.com/smartcontractkit/chainlink-ccv/issues/1626)) ([85341f9](https://github.com/smartcontractkit/chainlink-ccv/commit/85341f9e1da4434fd0accc735453d06c6fcbb783))
* **pricer:** FeeQuoter Reader include decimals in FQState ([#1620](https://github.com/smartcontractkit/chainlink-ccv/issues/1620)) ([b8f6cdd](https://github.com/smartcontractkit/chainlink-ccv/commit/b8f6cdd566855410d035866b9e72528d91356d65))


### Bug Fixes

* detect executor config drift and stabilize tests ([#1622](https://github.com/smartcontractkit/chainlink-ccv/issues/1622)) ([9bd7f37](https://github.com/smartcontractkit/chainlink-ccv/commit/9bd7f3798d65f9aba00e5ecdec87433531f14f9f))
* **executor:** release nonces after gas rejections ([#1624](https://github.com/smartcontractkit/chainlink-ccv/issues/1624)) ([bd85f2e](https://github.com/smartcontractkit/chainlink-ccv/commit/bd85f2ec3d8a27f0fcfedeee467055622379d68d))

## [0.22.1](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.22.0...v0.22.1) (2026-11-20)


### Bug Fixes

* **executor:** decouple source addresses from destination config ([#1619](https://github.com/smartcontractkit/chainlink-ccv/issues/1619)) ([4c6d6b9](https://github.com/smartcontractkit/chainlink-ccv/commit/4c6d6b93b954fb1a1e35e01ca694212440ff9148))
* **executor:** harden TXM v2 recovery and retries ([#1587](https://github.com/smartcontractkit/chainlink-ccv/issues/1587)) ([ca1fccb](https://github.com/smartcontractkit/chainlink-ccv/commit/ca1fccbf3067736d94f9c92bf28e84c57e6a8e76))
* **verifier:** honor RPC limits and detect stalled reads ([#1586](https://github.com/smartcontractkit/chainlink-ccv/issues/1586)) ([b4e10dc](https://github.com/smartcontractkit/chainlink-ccv/commit/b4e10dc4e738db0de65dac1746232eb085cc2e04))

## [0.22.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.21.0...v0.22.0) (2026-11-19)


### Features

* **aggregator:** replace aggregation channels with a durable job queue ([#1592](https://github.com/smartcontractkit/chainlink-ccv/issues/1592)) ([13afa02](https://github.com/smartcontractkit/chainlink-ccv/commit/13afa020dbd8c3cf117c2f1520c04d065461a87b))
* **executor:** enable EVM transmitter balance monitoring ([#1609](https://github.com/smartcontractkit/chainlink-ccv/issues/1609)) ([b4708b1](https://github.com/smartcontractkit/chainlink-ccv/commit/b4708b1409334534ae43649dae424015c749ad04))
* **Pricer:** Add Optional Gas Limit Overrides to Pricer Config ([#1605](https://github.com/smartcontractkit/chainlink-ccv/issues/1605)) ([3722768](https://github.com/smartcontractkit/chainlink-ccv/commit/3722768d2f7eb98ed13ed5661018a4108133bbc8))
* **pricer:** Add Update Price Estimation ([#1608](https://github.com/smartcontractkit/chainlink-ccv/issues/1608)) ([81c5abd](https://github.com/smartcontractkit/chainlink-ccv/commit/81c5abd3d2d23ca7c0cd6e844cbd781d5b878ff4))


### Bug Fixes

* **executor:** initialize only assigned standalone chains ([#1616](https://github.com/smartcontractkit/chainlink-ccv/issues/1616)) ([691d3a9](https://github.com/smartcontractkit/chainlink-ccv/commit/691d3a9b65d74543855fd5d18edd90cebcd4127d))

## [0.21.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.20.0...v0.21.0) (2026-11-17)


### Features

* **pricer:** add ability to trace transaction status ([#1602](https://github.com/smartcontractkit/chainlink-ccv/issues/1602)) ([2824a3d](https://github.com/smartcontractkit/chainlink-ccv/commit/2824a3d5e8655a07af81b868075feeac0ad7a229))

## [0.20.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.19.0...v0.20.0) (2026-11-16)


### Features

* add job and transmitter visibility to admin console ([#1595](https://github.com/smartcontractkit/chainlink-ccv/issues/1595)) ([00c4ddd](https://github.com/smartcontractkit/chainlink-ccv/commit/00c4ddd0a959b063ab143f060d0dcee801092760))

## [0.19.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.18.0...v0.19.0) (2026-11-13)


### Features

* **bootstrap:** update kms backend to support multiple key_ids ([#1596](https://github.com/smartcontractkit/chainlink-ccv/issues/1596)) ([e389ce6](https://github.com/smartcontractkit/chainlink-ccv/commit/e389ce665c82812a706f53721c17dbe13ab1382c))
* **CCTP:** Validate CCTP Domains On CCTP Attestation Service Startup ([#1585](https://github.com/smartcontractkit/chainlink-ccv/issues/1585)) ([1bfb2d1](https://github.com/smartcontractkit/chainlink-ccv/commit/1bfb2d1b2501c72c5568df915efabc2c8fcdfb04))
* **health:** emit health and uptime metrics ([#1598](https://github.com/smartcontractkit/chainlink-ccv/issues/1598)) ([483c9cc](https://github.com/smartcontractkit/chainlink-ccv/commit/483c9cc3081cd1bd922667eefb39a399fc599fe9))
* inject build version and commit into images ([#1597](https://github.com/smartcontractkit/chainlink-ccv/issues/1597)) ([3ceff9f](https://github.com/smartcontractkit/chainlink-ccv/commit/3ceff9fefbe741b5fcdfdcf711484fc1474480f9))
* **monitoring:** record beholder config info every hour ([#1599](https://github.com/smartcontractkit/chainlink-ccv/issues/1599)) ([949b9d1](https://github.com/smartcontractkit/chainlink-ccv/commit/949b9d1b7504df69b63261c74547a2f7251c0ae3))


### Bug Fixes

* **jd:** retry node registration and surface failures ([#1588](https://github.com/smartcontractkit/chainlink-ccv/issues/1588)) ([2ce98a8](https://github.com/smartcontractkit/chainlink-ccv/commit/2ce98a8f934e857554e59de35971da45b20d22c7))

## [0.18.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.17.0...v0.18.0) (2026-11-09)


### Features

* **CCTP:** Allow CCTP Domains to be configured through TOML ([#1572](https://github.com/smartcontractkit/chainlink-ccv/issues/1572)) ([116c939](https://github.com/smartcontractkit/chainlink-ccv/commit/116c939599336cae63b08cb8565de14c506c4f6b))
* **evm:** preserve Chainlink node chain settings ([#1575](https://github.com/smartcontractkit/chainlink-ccv/issues/1575)) ([54aa93d](https://github.com/smartcontractkit/chainlink-ccv/commit/54aa93dc21fb73e68fe68beabcc6df27741839ad))
* **evm:** resolve embedded CCIP chain defaults ([#1574](https://github.com/smartcontractkit/chainlink-ccv/issues/1574)) ([d71b25e](https://github.com/smartcontractkit/chainlink-ccv/commit/d71b25ed9950f102dce46f1185659bab8fa190cc))
* Indexer discovery leader election ([#1567](https://github.com/smartcontractkit/chainlink-ccv/issues/1567)) ([1e8fde4](https://github.com/smartcontractkit/chainlink-ccv/commit/1e8fde43ee33f979ab63a3e669de056e3fce1033))


### Bug Fixes

* add pharos testnet + mainnet cctp domain ([#1568](https://github.com/smartcontractkit/chainlink-ccv/issues/1568)) ([5d98419](https://github.com/smartcontractkit/chainlink-ccv/commit/5d98419039bb1c79b01b5e940fb8839216d4a39a))
* **devenv:** bump loki to v3.7.9 and register hmac codec as CodecV2 ([#1579](https://github.com/smartcontractkit/chainlink-ccv/issues/1579)) ([1cb714e](https://github.com/smartcontractkit/chainlink-ccv/commit/1cb714e6b1bfbf8ea2f31fbf7776b11ce2064849))

## [0.17.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.16.0...v0.17.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* token verifier config validation strictness, validate-config CLI ([#1544](https://github.com/smartcontractkit/chainlink-ccv/issues/1544))

### Features

* automate node registration ([#1539](https://github.com/smartcontractkit/chainlink-ccv/issues/1539)) ([a8e8ca2](https://github.com/smartcontractkit/chainlink-ccv/commit/a8e8ca2d1f17b8514d88b4b1265fd2e80b0b3c72))
* **common:** Generic dedup key ([#1495](https://github.com/smartcontractkit/chainlink-ccv/issues/1495)) ([e7ad8d7](https://github.com/smartcontractkit/chainlink-ccv/commit/e7ad8d70609ff296e9408a21e73bbe210bb12e76))
* **indexer:** add validate-config subcommand ([#1560](https://github.com/smartcontractkit/chainlink-ccv/issues/1560)) ([91aaa3c](https://github.com/smartcontractkit/chainlink-ccv/commit/91aaa3c95490a907385df5d0b18fd9d54f201cb3))
* **pricer:** add FeeQuoter writer to EVM accessor ([#1556](https://github.com/smartcontractkit/chainlink-ccv/issues/1556)) ([642017e](https://github.com/smartcontractkit/chainlink-ccv/commit/642017ed968194309f7c14fa2c66f4ab60e056ac))
* standalone sr log poller ([#1523](https://github.com/smartcontractkit/chainlink-ccv/issues/1523)) ([877e783](https://github.com/smartcontractkit/chainlink-ccv/commit/877e7830280efddcc1a31e5c92b85fe8f9b49894))
* token verifier config validation strictness, validate-config CLI ([#1544](https://github.com/smartcontractkit/chainlink-ccv/issues/1544)) ([c95a0b2](https://github.com/smartcontractkit/chainlink-ccv/commit/c95a0b2e7833a3010989aef0f548bd695aa8df12))
* Use advisory lock when running orphan recovery ([#1563](https://github.com/smartcontractkit/chainlink-ccv/issues/1563)) ([51125e9](https://github.com/smartcontractkit/chainlink-ccv/commit/51125e91f2d01d4ad326efa59f8d18beec780862))


### Bug Fixes

* improve verification and execution reliability ([#1538](https://github.com/smartcontractkit/chainlink-ccv/issues/1538)) ([07dc6fb](https://github.com/smartcontractkit/chainlink-ccv/commit/07dc6fbeb2f178889c88372cb052ac2f8687930b))
* Update dep and some small chore ([#1559](https://github.com/smartcontractkit/chainlink-ccv/issues/1559)) ([b299500](https://github.com/smartcontractkit/chainlink-ccv/commit/b299500e3f8be4839ff46b03a0d36a88972d0eb6))
* **verifier:** match signer_address by key or address ([#1564](https://github.com/smartcontractkit/chainlink-ccv/issues/1564)) ([51e69f3](https://github.com/smartcontractkit/chainlink-ccv/commit/51e69f36a61899c9096151f46e8edcb778bdd697))
* **verifier:** relaxed signer address validation ([#1561](https://github.com/smartcontractkit/chainlink-ccv/issues/1561)) ([316be49](https://github.com/smartcontractkit/chainlink-ccv/commit/316be49c1030d4fe993bd1891f61f3416d1c0a9b))


### Performance Improvements

* **aggregator:** batch DB insert and dedup aggregation trigger in batch write ([#1542](https://github.com/smartcontractkit/chainlink-ccv/issues/1542)) ([d1929f6](https://github.com/smartcontractkit/chainlink-ccv/commit/d1929f6a9e48691cd4fb0b66b7275681eb6126f2))

## [0.16.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.15.0...v0.16.0) (2026-10-27)


### Features

* **executor:** Align execution-attempt checks and coordinate pool retries ([#1525](https://github.com/smartcontractkit/chainlink-ccv/issues/1525)) ([6510e66](https://github.com/smartcontractkit/chainlink-ccv/commit/6510e66b2ef592d20a99b5ea040b5a259419233b))
* **metrics:** add ccip_service_name to ccip_service_started ([#1536](https://github.com/smartcontractkit/chainlink-ccv/issues/1536)) ([5352629](https://github.com/smartcontractkit/chainlink-ccv/commit/5352629dcb585390d4d5c74ff97707ed0520f095))
* runtime chain-liveness probes for verifier/executor readers ([#1521](https://github.com/smartcontractkit/chainlink-ccv/issues/1521)) ([03ff42e](https://github.com/smartcontractkit/chainlink-ccv/commit/03ff42ec29d887cb1c1ac634e63e9eaaecdaf081))


### Bug Fixes

* **cursechecker:** improve curse state freshness handling ([#1532](https://github.com/smartcontractkit/chainlink-ccv/issues/1532)) ([8fb1d0c](https://github.com/smartcontractkit/chainlink-ccv/commit/8fb1d0cc875905b18e69b6223ea011d91a9e6595))
* **executor:** improve coordinator lifecycle handling ([#1530](https://github.com/smartcontractkit/chainlink-ccv/issues/1530)) ([ee35e4d](https://github.com/smartcontractkit/chainlink-ccv/commit/ee35e4d5a6599e7bfdea1fae78a1533b21af42b2))
* **executor:** improve execution-attempt poller event handling ([#1531](https://github.com/smartcontractkit/chainlink-ccv/issues/1531)) ([923d4ad](https://github.com/smartcontractkit/chainlink-ccv/commit/923d4adbe64893d6eeb6c3b617196dab9337d9c5))
* improve request, storage, and reader error handling ([#1535](https://github.com/smartcontractkit/chainlink-ccv/issues/1535)) ([2e847c4](https://github.com/smartcontractkit/chainlink-ccv/commit/2e847c4a8fe9b7b41d3110f60204f15f96dce0d4))
* **verifier:** improve admin console request handling ([#1533](https://github.com/smartcontractkit/chainlink-ccv/issues/1533)) ([7580faa](https://github.com/smartcontractkit/chainlink-ccv/commit/7580faa3631e3aad6dbdaccca86ce37a6da46516))

## [0.15.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.14.0...v0.15.0) (2026-10-19)


### Features

* add admin detail-to-recovery deep links and post-reschedule continuity ([#1515](https://github.com/smartcontractkit/chainlink-ccv/issues/1515)) ([e94fc14](https://github.com/smartcontractkit/chainlink-ccv/commit/e94fc14d98a76f782fe53a1f22ac969a56ed6d0a))
* add degraded health status and per-chain health metrics ([#1507](https://github.com/smartcontractkit/chainlink-ccv/issues/1507)) ([a1e5999](https://github.com/smartcontractkit/chainlink-ccv/commit/a1e5999fe8447a60c3581bb3d804a2de7c72bfcb))
* enable verifier admin console in devenv and refine recovery UX ([#1517](https://github.com/smartcontractkit/chainlink-ccv/issues/1517)) ([985e291](https://github.com/smartcontractkit/chainlink-ccv/commit/985e29116c11261cb00d9331da16504c1c0ebfed))
* Implement aggregator status API ([#1484](https://github.com/smartcontractkit/chainlink-ccv/issues/1484)) ([cb0b4a4](https://github.com/smartcontractkit/chainlink-ccv/commit/cb0b4a406b64d97edfec71bdc79bb454d2f3d537))
* **pricer-service:** add chain agnostic family interface ([#1472](https://github.com/smartcontractkit/chainlink-ccv/issues/1472)) ([37d689a](https://github.com/smartcontractkit/chainlink-ccv/commit/37d689aaca9a35f039d7f0842772bfe78cfb77f0))
* **pricer:** add the FeeQuoter reader, a stub FeeQuoter writer and the gas price reader to the EVM accessor ([#1519](https://github.com/smartcontractkit/chainlink-ccv/issues/1519)) ([84c3957](https://github.com/smartcontractkit/chainlink-ccv/commit/84c395720624e4b5ab3be2b76e97c2db81fabe98))
* **tools:** noeagerio analyzer forbidding I/O in constructors and Start ([#1499](https://github.com/smartcontractkit/chainlink-ccv/issues/1499)) ([1e21946](https://github.com/smartcontractkit/chainlink-ccv/commit/1e21946a7cbdea848a1cbf519236f987a3518800))
* unify admin message search and add recent failure browsing ([#1514](https://github.com/smartcontractkit/chainlink-ccv/issues/1514)) ([7ba0426](https://github.com/smartcontractkit/chainlink-ccv/commit/7ba04261fdb56a6e2b18060c73431bd13e875fdf))
* **verifier:** add admin console copy buttons, status pills, and batch reschedule controls ([#1508](https://github.com/smartcontractkit/chainlink-ccv/issues/1508)) ([91fed38](https://github.com/smartcontractkit/chainlink-ccv/commit/91fed387f51433be964017036f320bf5bb1eb19c))
* **verifier:** admin console package (search, reschedule, recovery, action log) ([#1500](https://github.com/smartcontractkit/chainlink-ccv/issues/1500)) ([bb0c396](https://github.com/smartcontractkit/chainlink-ccv/commit/bb0c396a45a34c35a5c30febab3f76e1af680e58))
* **verifier:** confirm the source block before publishing tasks ([#1494](https://github.com/smartcontractkit/chainlink-ccv/issues/1494)) ([d0bfacb](https://github.com/smartcontractkit/chainlink-ccv/commit/d0bfacbbb9ce15f2eb6f507ceac7075c0e88b052))
* **verifier:** serve the admin console from the verifier factories ([#1501](https://github.com/smartcontractkit/chainlink-ccv/issues/1501)) ([65b1c81](https://github.com/smartcontractkit/chainlink-ccv/commit/65b1c812afdb8853c3435cbb31290b3e5f6ff886))


### Bug Fixes

* bound startup DB I/O by caller ctx; build chain accessors concurrently ([#1498](https://github.com/smartcontractkit/chainlink-ccv/issues/1498)) ([0b639df](https://github.com/smartcontractkit/chainlink-ccv/commit/0b639df194f903285a78b0f762585cc2c988f409))
* bump to go 1.26.9 ([#1524](https://github.com/smartcontractkit/chainlink-ccv/issues/1524)) ([d468a05](https://github.com/smartcontractkit/chainlink-ccv/commit/d468a058d97978bd138bffa0aac5cbe331c53e5d))
* **deps:** bump chain-selectors ([#1505](https://github.com/smartcontractkit/chainlink-ccv/issues/1505)) ([6d8cc8f](https://github.com/smartcontractkit/chainlink-ccv/commit/6d8cc8f90dd55599d714cc56c1588893898cbf19))
* **tokenverifier:** handle empty batches and attestation results ([#1506](https://github.com/smartcontractkit/chainlink-ccv/issues/1506)) ([8b3c66b](https://github.com/smartcontractkit/chainlink-ccv/commit/8b3c66bc8ef6f849df676de4ea2c478a9d31a405))
* tolerate per-chain/per-source startup failures ([#1497](https://github.com/smartcontractkit/chainlink-ccv/issues/1497)) ([55ef592](https://github.com/smartcontractkit/chainlink-ccv/commit/55ef5929e5f02bd02acca459b0b0a0644f28c785))
* update Fee Quoter accessor interface ([#1511](https://github.com/smartcontractkit/chainlink-ccv/issues/1511)) ([648ac45](https://github.com/smartcontractkit/chainlink-ccv/commit/648ac4538cdc4cfac866d4b3f8bb05dc59a03540))
* **verifier:** defer source reader init and tolerate per-chain start failures ([#1496](https://github.com/smartcontractkit/chainlink-ccv/issues/1496)) ([e05353b](https://github.com/smartcontractkit/chainlink-ccv/commit/e05353bf93b6d3fbdfd2c0fba593963cd047b449))

## [0.14.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.13.0...v0.14.0) (2026-10-05)


### ⚠ BREAKING CHANGES

* big int to uint for evm source reader ([#1480](https://github.com/smartcontractkit/chainlink-ccv/issues/1480))
* **tokenverifier:** CCTPCodec via the chain accessor ([#1450](https://github.com/smartcontractkit/chainlink-ccv/issues/1450))

### Features

* big int to uint for evm source reader ([#1480](https://github.com/smartcontractkit/chainlink-ccv/issues/1480)) ([7344ad7](https://github.com/smartcontractkit/chainlink-ccv/commit/7344ad71630e5907df1617a964bf722f468a11df))
* CCIP-12517 aggregator traces ([#1459](https://github.com/smartcontractkit/chainlink-ccv/issues/1459)) ([3d88ede](https://github.com/smartcontractkit/chainlink-ccv/commit/3d88ede379583c7237748c7cec7b405756755390))
* CCIP-12517 indexer traces ([#1464](https://github.com/smartcontractkit/chainlink-ccv/issues/1464)) ([c93b0d2](https://github.com/smartcontractkit/chainlink-ccv/commit/c93b0d2ef3c0e98170d09dd2db631d8ac9f6d100))
* **configdoc:** adopt chainlink-common x/config and check DocComments freshness ([#1477](https://github.com/smartcontractkit/chainlink-ccv/issues/1477)) ([b24e525](https://github.com/smartcontractkit/chainlink-ccv/commit/b24e525334177095293e26ab44393ab38540a50e))
* **evm:** harden CL node-config conversion for the standalone cutover ([#1461](https://github.com/smartcontractkit/chainlink-ccv/issues/1461)) ([1d28ed6](https://github.com/smartcontractkit/chainlink-ccv/commit/1d28ed6275a51186b0dc971fb4a4729a7206d3b1))
* harden dockerfiles ([#1474](https://github.com/smartcontractkit/chainlink-ccv/issues/1474)) ([f6daab8](https://github.com/smartcontractkit/chainlink-ccv/commit/f6daab8956afe96222c196185a140fd4bd04198d))
* move evm accessor registry into its own package ([#1479](https://github.com/smartcontractkit/chainlink-ccv/issues/1479)) ([fcf7c2e](https://github.com/smartcontractkit/chainlink-ccv/commit/fcf7c2ed0040c65fe0d83f6dd7c86ba6dfce4ef8))
* parse config doc comments via chainlink-common/x/config so pre-generated config can live outside the module ([#1451](https://github.com/smartcontractkit/chainlink-ccv/issues/1451)) ([bfd0913](https://github.com/smartcontractkit/chainlink-ccv/commit/bfd091335c44c8bcdb53830a7556be934862efac))
* standalone beholder support ([#1467](https://github.com/smartcontractkit/chainlink-ccv/issues/1467)) ([1033ffd](https://github.com/smartcontractkit/chainlink-ccv/commit/1033ffd42646c63623023df7b7247683b1c22294))
* standardize health checks ([#1476](https://github.com/smartcontractkit/chainlink-ccv/issues/1476)) ([3028543](https://github.com/smartcontractkit/chainlink-ccv/commit/302854375e10b1e548b76df2b64fd1c38066b178))
* **tokenverifier:** CCTPCodec via the chain accessor ([#1450](https://github.com/smartcontractkit/chainlink-ccv/issues/1450)) ([96ca522](https://github.com/smartcontractkit/chainlink-ccv/commit/96ca5224edc7295cea6df673432c46df36321ae8))


### Bug Fixes

* CCIP-13583 keep discovery span until finalized ([#1454](https://github.com/smartcontractkit/chainlink-ccv/issues/1454)) ([89cab36](https://github.com/smartcontractkit/chainlink-ccv/commit/89cab36b44f30a7cf552a788377cb1464b7fd9eb))
* **replay:** persist message drops ([#1447](https://github.com/smartcontractkit/chainlink-ccv/issues/1447)) ([78d7875](https://github.com/smartcontractkit/chainlink-ccv/commit/78d7875a84f1bb210db3494df66364666b5f52f1))
* **tokenverifier:** CCTP codec selection for source chains ([#1475](https://github.com/smartcontractkit/chainlink-ccv/issues/1475)) ([43a93c9](https://github.com/smartcontractkit/chainlink-ccv/commit/43a93c9c6184b23d6913bf0604ec34167afd441c))

## [0.13.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.12.0...v0.13.0) (2026-09-17)


### Features

* **verifier:** job-queue archive lookup by message ID, JSON output, and owner inference ([#1443](https://github.com/smartcontractkit/chainlink-ccv/issues/1443)) ([6c81605](https://github.com/smartcontractkit/chainlink-ccv/commit/6c81605673b594accf94b929a1a733b8a0e07e7f))


### Bug Fixes

* **aggregator:** storage config nil guard ([#1458](https://github.com/smartcontractkit/chainlink-ccv/issues/1458)) ([e1a6985](https://github.com/smartcontractkit/chainlink-ccv/commit/e1a698523cfba0ad6c6d91c99f88b6a6fa9ff1bb))
* bump chainlink-proto dependency ([#1457](https://github.com/smartcontractkit/chainlink-ccv/issues/1457)) ([1b32fa7](https://github.com/smartcontractkit/chainlink-ccv/commit/1b32fa7e6d5643411fff7146cab31083e76e26a6))
* **deps:** bump chain-selectors ([#1448](https://github.com/smartcontractkit/chainlink-ccv/issues/1448)) ([e8913fc](https://github.com/smartcontractkit/chainlink-ccv/commit/e8913fc2a59078d8371debcb7ff84ce2ef12ddfb))
* devenv grafana service log ([#1452](https://github.com/smartcontractkit/chainlink-ccv/issues/1452)) ([8713af5](https://github.com/smartcontractkit/chainlink-ccv/commit/8713af57b8983c9177e77d675a6df5bcdf5368c7))
* **dockerfiles:** upgrade openssl to patch CVEs ([#1453](https://github.com/smartcontractkit/chainlink-ccv/issues/1453)) ([ecac495](https://github.com/smartcontractkit/chainlink-ccv/commit/ecac49513535a06f4b8c35b02736e99b56f64f17))
* indexer scheduler backoff overflow  ([#1456](https://github.com/smartcontractkit/chainlink-ccv/issues/1456)) ([e345c02](https://github.com/smartcontractkit/chainlink-ccv/commit/e345c02e2097a6064421664ce95aad9bfa2684a9))
* **tokenverifier:** bump defaultStartupTimeout to 2 min ([#1463](https://github.com/smartcontractkit/chainlink-ccv/issues/1463)) ([3cef5e4](https://github.com/smartcontractkit/chainlink-ccv/commit/3cef5e491ceaf9b0af76c70ee611199956da6679))

## [0.12.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.11.0...v0.12.0) (2026-09-14)


### ⚠ BREAKING CHANGES

* **verifier:** composable verifier gates via vtypes.Chain ([#1417](https://github.com/smartcontractkit/chainlink-ccv/issues/1417))

### Features

* **hooks:** policy hook followups ([#1437](https://github.com/smartcontractkit/chainlink-ccv/issues/1437)) ([1703932](https://github.com/smartcontractkit/chainlink-ccv/commit/1703932e82679ca01afad527788d6e6fa5d08810))
* support resilient reader config for indexer and add retry policy ([#1364](https://github.com/smartcontractkit/chainlink-ccv/issues/1364)) ([02af09e](https://github.com/smartcontractkit/chainlink-ccv/commit/02af09e86d1b5f552625003b9eab95ca421766a5))


### Bug Fixes

* **indexer:** anchor generate-docs.sh to its own directory ([#1420](https://github.com/smartcontractkit/chainlink-ccv/issues/1420)) ([177abec](https://github.com/smartcontractkit/chainlink-ccv/commit/177abecf0a631cb2ad6b7df01c999a2d5de24cf5))
* **indexer:** unsigned selector and sequence number in client response models ([#1419](https://github.com/smartcontractkit/chainlink-ccv/issues/1419)) ([4238033](https://github.com/smartcontractkit/chainlink-ccv/commit/423803322296347cb879a14107289978311dfda8))
* reduce `maxFilterBlockRange` to 1000 ([#1446](https://github.com/smartcontractkit/chainlink-ccv/issues/1446)) ([7cdff50](https://github.com/smartcontractkit/chainlink-ccv/commit/7cdff50bd78dac70b09fd0daf56653455824b796))
* **verifier:** grow policy hook retry delay with attempt count ([#1416](https://github.com/smartcontractkit/chainlink-ccv/issues/1416)) ([dd536f0](https://github.com/smartcontractkit/chainlink-ccv/commit/dd536f08756ef37aef0a354bba9677f0775bce36))
* **verifier:** option to disable finality checker in token verifier ([#1438](https://github.com/smartcontractkit/chainlink-ccv/issues/1438)) ([554fc9a](https://github.com/smartcontractkit/chainlink-ccv/commit/554fc9ab0becaa17f63c05ddd37f0dc25cba14c9))


### Code Refactoring

* **verifier:** composable verifier gates via vtypes.Chain ([#1417](https://github.com/smartcontractkit/chainlink-ccv/issues/1417)) ([f920c80](https://github.com/smartcontractkit/chainlink-ccv/commit/f920c808e0ba7c886ca07aec50d3013dc360381b))

## [0.11.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.10.1...v0.11.0) (2026-09-09)


### Features

* remove configure lombard evm dependency ([#1394](https://github.com/smartcontractkit/chainlink-ccv/issues/1394)) ([14a9d8b](https://github.com/smartcontractkit/chainlink-ccv/commit/14a9d8ba943c707baedb50c3faf63a42e450bba8))
* **verifier:** policy endpoint latency histogram ([#1415](https://github.com/smartcontractkit/chainlink-ccv/issues/1415)) ([51663c6](https://github.com/smartcontractkit/chainlink-ccv/commit/51663c652f04181703510d344002bf2c99c85a8b))


### Bug Fixes

* pass unbounded queries through without bisection ([#1429](https://github.com/smartcontractkit/chainlink-ccv/issues/1429)) ([0228036](https://github.com/smartcontractkit/chainlink-ccv/commit/02280364f9676b02d81523c9a5442b1ebadb6099))
* **verifier:** reduce aggregator retry spam, use exponential backoff ([#1436](https://github.com/smartcontractkit/chainlink-ccv/issues/1436)) ([33570c0](https://github.com/smartcontractkit/chainlink-ccv/commit/33570c0f7c1771f5d4babef5b0649c13a9fb2385))
* **verifier:** reject [policy_hook] in Chainlink-node mode at boot ([#1414](https://github.com/smartcontractkit/chainlink-ccv/issues/1414)) ([23f8516](https://github.com/smartcontractkit/chainlink-ccv/commit/23f8516dbaf4b1e68154389956f642f9534464a5))

## [0.10.1](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.10.0...v0.10.1) (2026-09-08)


### Bug Fixes

* **deps:** bump chain-selectors ([#1425](https://github.com/smartcontractkit/chainlink-ccv/issues/1425)) ([ec06fe4](https://github.com/smartcontractkit/chainlink-ccv/commit/ec06fe497cd2991aa854c178bddeeeaff4311226))

## [0.10.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.9.1...v0.10.0) (2026-09-08)


### ⚠ BREAKING CHANGES

* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410))

### Features

* Add GCP support ([#1410](https://github.com/smartcontractkit/chainlink-ccv/issues/1410)) ([b84dbed](https://github.com/smartcontractkit/chainlink-ccv/commit/b84dbed0c9e95663dd93e3ea10cbe92f421cf775))


### Bug Fixes

* **indexer:** skip nil-message verifier results so they cannot poison a shared batch ([#1427](https://github.com/smartcontractkit/chainlink-ccv/issues/1427)) ([0d9d551](https://github.com/smartcontractkit/chainlink-ccv/commit/0d9d5515d44b997f66289ad2ce4019cf3a0c36df))

## [0.9.1](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.9.0...v0.9.1) (2026-09-07)


### Bug Fixes

* **integration:** defer rmn remote read to query time ([#1424](https://github.com/smartcontractkit/chainlink-ccv/issues/1424)) ([f0dfb98](https://github.com/smartcontractkit/chainlink-ccv/commit/f0dfb9834c5a3122387a92ccbac8272972121228))

## [0.9.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.8.1...v0.9.0) (2026-09-04)


### Features

* **token:** add metrics and traces for cctp and lombard ([#1409](https://github.com/smartcontractkit/chainlink-ccv/issues/1409)) ([5785515](https://github.com/smartcontractkit/chainlink-ccv/commit/57855155f1d1fdc19fa89ec80d4f5a8094e825c2))

## [0.8.1](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.8.0...v0.8.1) (2026-09-03)


### Bug Fixes

* **verifier:** handle nil keystore in service factory ([#1406](https://github.com/smartcontractkit/chainlink-ccv/issues/1406)) ([08ce1f3](https://github.com/smartcontractkit/chainlink-ccv/commit/08ce1f38e5ad43d89818d25ee4e61be719576acc))

## [0.8.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.7.0...v0.8.0) (2026-09-03)


### Features

* **verifier:** policy hooks ([#1380](https://github.com/smartcontractkit/chainlink-ccv/issues/1380)) ([039ff50](https://github.com/smartcontractkit/chainlink-ccv/commit/039ff507b30c5d31a32f8745f5a82f4efca392ad))
* **verifier:** support explicit auto-adoption of keystore signer address ([#1395](https://github.com/smartcontractkit/chainlink-ccv/issues/1395)) ([8dacb27](https://github.com/smartcontractkit/chainlink-ccv/commit/8dacb279a671b9f27e3ff955db0970bd796dbd1d))


### Bug Fixes

* **evm:** bump down default batch size to 25 ([#1404](https://github.com/smartcontractkit/chainlink-ccv/issues/1404)) ([16bee77](https://github.com/smartcontractkit/chainlink-ccv/commit/16bee7726963bb037756976957f4deb9fe2655db))
* **verifier:** add adaptive log fetching and return early on no progress ([#1370](https://github.com/smartcontractkit/chainlink-ccv/issues/1370)) ([92ca56b](https://github.com/smartcontractkit/chainlink-ccv/commit/92ca56b6fa987433550d6d85004d574bd0536fb9))

## [0.7.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.6.0...v0.7.0) (2026-09-01)


### Features

* Signal based job queue ([#1391](https://github.com/smartcontractkit/chainlink-ccv/issues/1391)) ([4d0dcce](https://github.com/smartcontractkit/chainlink-ccv/commit/4d0dcce7c395d019ba67247b06b3f8cdd42bcd52))


### Bug Fixes

* **verifier:** attest using any reachable aggregator's rules ([#1388](https://github.com/smartcontractkit/chainlink-ccv/issues/1388)) ([84b6b7c](https://github.com/smartcontractkit/chainlink-ccv/commit/84b6b7c8dd4ea6d2a15e599b636e0d6cd43d2795))

## [0.6.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.5.0...v0.6.0) (2026-08-28)


### Features

* **evm:** batch block header fetches ([#1381](https://github.com/smartcontractkit/chainlink-ccv/issues/1381)) ([4b7db6f](https://github.com/smartcontractkit/chainlink-ccv/commit/4b7db6f8d6e53a825483be4847357ca1bb9236d1))

## [0.5.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.4.0...v0.5.0) (2026-08-25)


### Features

* Batch chain status updates ([#1373](https://github.com/smartcontractkit/chainlink-ccv/issues/1373)) ([2c733db](https://github.com/smartcontractkit/chainlink-ccv/commit/2c733dbd7182c8951cc31a211bb38bfecf605b97))
* **evm:** Derive RMN Remote addresses from ramp contracts' on-chain static config ([#1357](https://github.com/smartcontractkit/chainlink-ccv/issues/1357)) ([32d9d53](https://github.com/smartcontractkit/chainlink-ccv/commit/32d9d534ef3c2d083443b6045f4f649836b0ad65))
* refactor token verifier factory ([#1365](https://github.com/smartcontractkit/chainlink-ccv/issues/1365)) ([5d5c08c](https://github.com/smartcontractkit/chainlink-ccv/commit/5d5c08cc5b59266a4528a14402f9152567540dd5))
* **standalone:** staging migration prep ([#1369](https://github.com/smartcontractkit/chainlink-ccv/issues/1369)) ([5adf356](https://github.com/smartcontractkit/chainlink-ccv/commit/5adf35643a31dba82c93e29bf5e2ea2add504994))
* token-verifier: Support Solana format for Lombard ([#1366](https://github.com/smartcontractkit/chainlink-ccv/issues/1366)) ([f58abe6](https://github.com/smartcontractkit/chainlink-ccv/commit/f58abe613a63cc80f186274a4f9b6f82aca8d1ae))


### Bug Fixes

* **deps:** bump chain-selectors ([#1347](https://github.com/smartcontractkit/chainlink-ccv/issues/1347)) ([694608e](https://github.com/smartcontractkit/chainlink-ccv/commit/694608e509526c17b9dec1da566c4599655d60a3))
* **evm:** extract load config functionality away from init ([#1375](https://github.com/smartcontractkit/chainlink-ccv/issues/1375)) ([fd4de11](https://github.com/smartcontractkit/chainlink-ccv/commit/fd4de1180dbf90f9e1fed3669c281e2d2add196d))
* **executor:** fail on pyroscope start errors, settle deprecated [Monitoring] ([#1352](https://github.com/smartcontractkit/chainlink-ccv/issues/1352)) ([01a8773](https://github.com/smartcontractkit/chainlink-ccv/commit/01a87733ff1aa7e4f3e61563c46ec4089ac4de08))
* **indexer:** no hmac if empty/default api pair ([#1368](https://github.com/smartcontractkit/chainlink-ccv/issues/1368)) ([00f1fb9](https://github.com/smartcontractkit/chainlink-ccv/commit/00f1fb9a5eeff410e5f360c33ec3e978cb1aa2ed))
* Remove EVM specific address validation for CCTP transaction hash  ([#1371](https://github.com/smartcontractkit/chainlink-ccv/issues/1371)) ([c5fefe6](https://github.com/smartcontractkit/chainlink-ccv/commit/c5fefe6e1d29c26e10821fb67589a93081b747e8))
* **standalone:** executor o11y ([#1349](https://github.com/smartcontractkit/chainlink-ccv/issues/1349)) ([8f97557](https://github.com/smartcontractkit/chainlink-ccv/commit/8f975576ee60d8680c041dbfac073c97e33bdd65))
* **verifier:** unify poll timing, drop dead SourceConfig.RMNRemoteAddress ([#1351](https://github.com/smartcontractkit/chainlink-ccv/issues/1351)) ([eb69b02](https://github.com/smartcontractkit/chainlink-ccv/commit/eb69b02119278da6a24d2be21bc60f367decf998))

## [0.4.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.3.0...v0.4.0) (2026-08-13)


### Features

* **executor:** add pipeline state metrics ([#1339](https://github.com/smartcontractkit/chainlink-ccv/issues/1339)) ([b25bb1a](https://github.com/smartcontractkit/chainlink-ccv/commit/b25bb1a6e9f79ea05daaf17b253a12fc7f7a60a0))
* **verifier:** add message pipeline state metrics ([#1334](https://github.com/smartcontractkit/chainlink-ccv/issues/1334)) ([3f28b1f](https://github.com/smartcontractkit/chainlink-ccv/commit/3f28b1f843029f8cc04091731de7790a7ab90977))


### Bug Fixes

* **evm:** harden standalone cutover parity ([#1343](https://github.com/smartcontractkit/chainlink-ccv/issues/1343)) ([8bff61f](https://github.com/smartcontractkit/chainlink-ccv/commit/8bff61f994cdcec4808ce0c5bbbf4bedeb410c97))
* **evm:** standalone parity items batch 1 ([#1342](https://github.com/smartcontractkit/chainlink-ccv/issues/1342)) ([3da1b7d](https://github.com/smartcontractkit/chainlink-ccv/commit/3da1b7daca4b605e2de9e044a40f914d9ea57848))
* update lombard and cctp verifier tags to use v2.1.0 ([#1340](https://github.com/smartcontractkit/chainlink-ccv/issues/1340)) ([42174dd](https://github.com/smartcontractkit/chainlink-ccv/commit/42174dd7851db594f319a376caff44747fdfbe4b))
* **verifier:** restore standalone source-reader monitoring ([#1345](https://github.com/smartcontractkit/chainlink-ccv/issues/1345)) ([6691a13](https://github.com/smartcontractkit/chainlink-ccv/commit/6691a13783b5295283201f1102d43035cdb1bcfb))

## [0.3.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.2.0...v0.3.0) (2026-08-10)


### Features

* add evm doc generation ([#1312](https://github.com/smartcontractkit/chainlink-ccv/issues/1312)) ([bf4890d](https://github.com/smartcontractkit/chainlink-ccv/commit/bf4890d1793982c6a45bd7b7c69421c3c68b7c66))
* Add KMS support ([#1301](https://github.com/smartcontractkit/chainlink-ccv/issues/1301)) ([89d4e91](https://github.com/smartcontractkit/chainlink-ccv/commit/89d4e910ee5ffdb64d68a4eeefad003b353659f7))
* Backpressure improvements ([#1285](https://github.com/smartcontractkit/chainlink-ccv/issues/1285)) ([44cdcc0](https://github.com/smartcontractkit/chainlink-ccv/commit/44cdcc055b60a6cd4eb0433d92927cfa4095c94b))
* **bootstrap:** adopt Chainlink node keys via [key_import] ([#1317](https://github.com/smartcontractkit/chainlink-ccv/issues/1317)) ([18539d6](https://github.com/smartcontractkit/chainlink-ccv/commit/18539d60fc1d090363c3b6cf95af64b2f1f998ef))
* **cli:** ccv migrate export/inspect commands ([#1320](https://github.com/smartcontractkit/chainlink-ccv/issues/1320)) ([e72f479](https://github.com/smartcontractkit/chainlink-ccv/commit/e72f479c52122c5eec86a2e0b2bea57423644acc))
* **evm:** accept a Chainlink node TOML config in the EVM accessor ([#1321](https://github.com/smartcontractkit/chainlink-ccv/issues/1321)) ([bb329b8](https://github.com/smartcontractkit/chainlink-ccv/commit/bb329b8504cd57f68e5aeba472fe4cef6fb28602))
* **evm:** deprecate CTF from evm standalone ([#1305](https://github.com/smartcontractkit/chainlink-ccv/issues/1305)) ([f72fd9b](https://github.com/smartcontractkit/chainlink-ccv/commit/f72fd9b209e7e03048026437242a543cd354d400))
* **evm:** drive restart-orphaned transactions to completion ([#1332](https://github.com/smartcontractkit/chainlink-ccv/issues/1332)) ([c20ed8a](https://github.com/smartcontractkit/chainlink-ccv/commit/c20ed8ad084b30e7bc504238fa60bd6b0c84e3e1))
* **evm:** support per-node RPC prioritization in the standalone accessor ([#1326](https://github.com/smartcontractkit/chainlink-ccv/issues/1326)) ([35c93df](https://github.com/smartcontractkit/chainlink-ccv/commit/35c93dff2831dfd5ca08efb460e216c3ad8dac45))
* **evm:** use production chain services in standalone accessors ([#1292](https://github.com/smartcontractkit/chainlink-ccv/issues/1292)) ([10f02b0](https://github.com/smartcontractkit/chainlink-ccv/commit/10f02b07feb54c46ced9413ca127a4d57a718533))
* **executor:** Add ErrMessageRejectedByTransmitter to executor non retryable errors ([#1330](https://github.com/smartcontractkit/chainlink-ccv/issues/1330)) ([92f44ec](https://github.com/smartcontractkit/chainlink-ccv/commit/92f44ec95a9da828c19490eeadc91b292b3cf3ca))
* Make the CSA key mode/backend-driven ([#1322](https://github.com/smartcontractkit/chainlink-ccv/issues/1322)) ([d8bcf56](https://github.com/smartcontractkit/chainlink-ccv/commit/d8bcf56adae5972c7f7dc654a9946a6cbb90f053))
* **migration:** node key export shared between CLI and devenv ([#1318](https://github.com/smartcontractkit/chainlink-ccv/issues/1318)) ([7ea702e](https://github.com/smartcontractkit/chainlink-ccv/commit/7ea702ecae863efcb9e95c9deb735d0034fc793f))
* Remove blocking mechanism in enqueue ([#1298](https://github.com/smartcontractkit/chainlink-ccv/issues/1298)) ([ff0e27d](https://github.com/smartcontractkit/chainlink-ccv/commit/ff0e27d4391e7c4d9938c46d6f505bd9d71b2aed))
* Use redis for heartbeat config ([#1284](https://github.com/smartcontractkit/chainlink-ccv/issues/1284)) ([c2352c5](https://github.com/smartcontractkit/chainlink-ccv/commit/c2352c521f6e969121797e6d8efda4e7e035c3ac))
* verifier & executor traces (CCIP-12516) ([#1297](https://github.com/smartcontractkit/chainlink-ccv/issues/1297)) ([669bb6e](https://github.com/smartcontractkit/chainlink-ccv/commit/669bb6e63021da14d7611b815ed098fa377c7f5c))


### Bug Fixes

* **configdoc:** error on nil fields in example config ([#1311](https://github.com/smartcontractkit/chainlink-ccv/issues/1311)) ([408abc4](https://github.com/smartcontractkit/chainlink-ccv/commit/408abc41060560a575a01a457a13d20e4a392af2))
* **deps:** bump chain-selectors ([#1313](https://github.com/smartcontractkit/chainlink-ccv/issues/1313)) ([6a75095](https://github.com/smartcontractkit/chainlink-ccv/commit/6a75095ee87a361b4fca05cb4a83ec7a71ae77d6))
* **evm:** onramp lane expansion fixes ([#1306](https://github.com/smartcontractkit/chainlink-ccv/issues/1306)) ([41818c8](https://github.com/smartcontractkit/chainlink-ccv/commit/41818c8843bd522bbb49c076371e334ef3ea0909))
* Revert "feat: Backpressure improvements" ([#1296](https://github.com/smartcontractkit/chainlink-ccv/issues/1296)) ([6b42ff1](https://github.com/smartcontractkit/chainlink-ccv/commit/6b42ff14db43c4c0dabe8efa45d97ad6ad2644e0))

## [0.2.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.1.0...v0.2.0) (2026-07-20)


### ⚠ BREAKING CHANGES

* remove blockchain_infos from application config (CCIP-12443) ([#1271](https://github.com/smartcontractkit/chainlink-ccv/issues/1271))

### Features

* **jd:** stage replacement jobs before cutover (CCIP-11875) ([#1270](https://github.com/smartcontractkit/chainlink-ccv/issues/1270)) ([ec7a327](https://github.com/smartcontractkit/chainlink-ccv/commit/ec7a327d5e17efd21f20ae32ee9bd5d171921ac1))
* push signing key variants at JD registration; add family SigningIdentityReader ([#1230](https://github.com/smartcontractkit/chainlink-ccv/issues/1230)) ([b654f20](https://github.com/smartcontractkit/chainlink-ccv/commit/b654f20972d84ff0e40544ceab32a4b871df05a9))
* remove blockchain_infos from application config (CCIP-12443) ([#1271](https://github.com/smartcontractkit/chainlink-ccv/issues/1271)) ([2b5159a](https://github.com/smartcontractkit/chainlink-ccv/commit/2b5159afb28f5b6de74815940faf2468e1c51c3f))
* use config instead of blockchain info ([#1267](https://github.com/smartcontractkit/chainlink-ccv/issues/1267)) ([3ac5492](https://github.com/smartcontractkit/chainlink-ccv/commit/3ac54920dd0862401c3779fd87eca26f4018e24e))


### Bug Fixes

* Initialize lastSeenTime to InitialQueryTime ([#1275](https://github.com/smartcontractkit/chainlink-ccv/issues/1275)) ([d938b37](https://github.com/smartcontractkit/chainlink-ccv/commit/d938b371c5d69374ee0c03c1ae61a76ba81b7c2a))

## [0.1.0](https://github.com/smartcontractkit/chainlink-ccv/compare/v0.0.1...v0.1.0) (2026-07-14)


### ⚠ BREAKING CHANGES

* **bootstrap:** prune With* options in favor of config ([#1265](https://github.com/smartcontractkit/chainlink-ccv/issues/1265))

### Features

* consolidate verifier config ([#1213](https://github.com/smartcontractkit/chainlink-ccv/issues/1213)) ([660cccb](https://github.com/smartcontractkit/chainlink-ccv/commit/660cccbf112c85a1acbfc55753a5a348c5b96acb))
* ensure envar is not defaulted if missing ([660cccb](https://github.com/smartcontractkit/chainlink-ccv/commit/660cccbf112c85a1acbfc55753a5a348c5b96acb))
* ensure envar is not defaulted if missing ([660cccb](https://github.com/smartcontractkit/chainlink-ccv/commit/660cccbf112c85a1acbfc55753a5a348c5b96acb))
* **executor:** attach CCIP messageID to TXM transaction meta ([690f203](https://github.com/smartcontractkit/chainlink-ccv/commit/690f2037e6bee959091b5ac551d340165c2a7ee9))
* **executor:** attach CCIP messageID to TXM transaction meta (CCIP-11890) ([#1242](https://github.com/smartcontractkit/chainlink-ccv/issues/1242)) ([690f203](https://github.com/smartcontractkit/chainlink-ccv/commit/690f2037e6bee959091b5ac551d340165c2a7ee9))
* **jd-lifecycle:** instrument job proposal error paths ([#1260](https://github.com/smartcontractkit/chainlink-ccv/issues/1260)) ([b04a2f1](https://github.com/smartcontractkit/chainlink-ccv/commit/b04a2f1f568383c78097ba634c05693bbf4c1a2e))
* parallelise attestation fetching and verification ([#1209](https://github.com/smartcontractkit/chainlink-ccv/issues/1209)) ([976073d](https://github.com/smartcontractkit/chainlink-ccv/commit/976073d878d40fec4ab960fec305e467abbcafba))
* support JD-free devenvs ([#1257](https://github.com/smartcontractkit/chainlink-ccv/issues/1257)) ([4273608](https://github.com/smartcontractkit/chainlink-ccv/commit/4273608b44ab43b8cdf9cbaf3223bd2333e16767))


### Bug Fixes

* api middleware ignore unknown paths ([#1161](https://github.com/smartcontractkit/chainlink-ccv/issues/1161)) ([1012aca](https://github.com/smartcontractkit/chainlink-ccv/commit/1012acac526a458e56d6247a9fb82275acae59e9))
* cap finality_checker fetch range to MaxFinalityBlocksStored ([#1112](https://github.com/smartcontractkit/chainlink-ccv/issues/1112)) ([41c305b](https://github.com/smartcontractkit/chainlink-ccv/commit/41c305bc58b5dc71bab113bfced749d48866df6f))
* ignore unknown monitoring in app config ([#1241](https://github.com/smartcontractkit/chainlink-ccv/issues/1241)) ([315e8ef](https://github.com/smartcontractkit/chainlink-ccv/commit/315e8efeab50966559a3649ba13ea568a1797868))
* Increase fee limit to compensate for EIP-150 gas attenuation ([#1139](https://github.com/smartcontractkit/chainlink-ccv/issues/1139)) ([d99b5c6](https://github.com/smartcontractkit/chainlink-ccv/commit/d99b5c6434be330f1b495dfb93e9ada9975e3b23))
* tmp no strict bootstrap config parsing ([#1232](https://github.com/smartcontractkit/chainlink-ccv/issues/1232)) ([f565685](https://github.com/smartcontractkit/chainlink-ccv/commit/f56568515e8ad749f71e437342fa170f4ec12a0b))
* update ingestion timestamp on message replay/redelivery ([#1173](https://github.com/smartcontractkit/chainlink-ccv/issues/1173)) ([1951128](https://github.com/smartcontractkit/chainlink-ccv/commit/1951128abf2e556591f4824565b7e622c14cc24c))
* verifier target label ([#1200](https://github.com/smartcontractkit/chainlink-ccv/issues/1200)) ([7e4917a](https://github.com/smartcontractkit/chainlink-ccv/commit/7e4917ac4f0d1e3a747c3f8c4643e6208b268cf8))


### Code Refactoring

* **bootstrap:** prune With* options in favor of config ([#1265](https://github.com/smartcontractkit/chainlink-ccv/issues/1265)) ([931cc17](https://github.com/smartcontractkit/chainlink-ccv/commit/931cc17a239f992ae49c19f0dcbc20ee0b2e5b8b))
