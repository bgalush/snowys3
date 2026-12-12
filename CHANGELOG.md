# Changelog

## [0.12.0](https://github.com/bgalush/snowys3/compare/v0.11.0...v0.12.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* add control-plane capabilities, bucket caller access, and S3 REST hardening ([#91](https://github.com/bgalush/snowys3/issues/91))

### Features

* add control-plane capabilities, bucket caller access, and S3 REST hardening ([#91](https://github.com/bgalush/snowys3/issues/91)) ([62ba29f](https://github.com/bgalush/snowys3/commit/62ba29f91c32c164a0e70e2de79d61bfcbe8163ccb9575d0efcc7bfaf395b033))
* **cli:** add completion install and uninstall commands ([#88](https://github.com/bgalush/snowys3/issues/88)) ([577eac2](https://github.com/bgalush/snowys3/commit/577eac2d47d77be9bdee0e3662697b987c2cc82d3bfb8f39bb494c1aba8c159a))
* **website:** add on-the-fly zstd and gzip HTTP compression ([#92](https://github.com/bgalush/snowys3/issues/92)) ([68fec4f](https://github.com/bgalush/snowys3/commit/68fec4fa878aeca728edcc2f735f3956897bfd579fe495a1616ee857d42c3827))

## [0.11.0](https://github.com/bgalush/snowys3/compare/v0.10.0...v0.11.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **cli:** enforce pre-v1 CLI output, safety, and key parity contracts ([#85](https://github.com/bgalush/snowys3/issues/85))

### Features

* **cli:** add S3 transfer, multipart, sync, and Control-Plane parity ([#87](https://github.com/bgalush/snowys3/issues/87)) ([408e3ac](https://github.com/bgalush/snowys3/commit/408e3acc4c0c8ccf0f79203608d60d7d90b21ef97078b748754a2948c91b5f5c))
* **cli:** enforce pre-v1 CLI output, safety, and key parity contracts ([#85](https://github.com/bgalush/snowys3/issues/85)) ([5e9e7f5](https://github.com/bgalush/snowys3/commit/5e9e7f5c4b02020934e7f7ad19d1902ff7e8cdbd91e38da59fb77296b438be46))
* **cli:** overhaul shell completions, grouped help, and TTY UX ([#86](https://github.com/bgalush/snowys3/issues/86)) ([0afd380](https://github.com/bgalush/snowys3/commit/0afd380135948229a429456295ea2378958438875770612e007fd61c62f637a1))


### Bug Fixes

* **vectors,test:** lift JSON field limits on vector endpoints and unify Python conformance suite ([#83](https://github.com/bgalush/snowys3/issues/83)) ([fcaae8f](https://github.com/bgalush/snowys3/commit/fcaae8f35366724f85dba446f26637d47341065998fae3a05cb339c077cef7f2))

## [0.10.0](https://github.com/bgalush/snowys3/compare/v0.9.0...v0.10.0) (2026-12-11)


### Features

* **auth,cli:** add interactive CLI browser device login flow ([#73](https://github.com/bgalush/snowys3/issues/73)) ([58f6398](https://github.com/bgalush/snowys3/commit/58f63985077f2e8f1edd36416e02d295ea205a62a96f8fe49a16f2e72d834e93))


### Bug Fixes

* **ci:** prevent template injection in runner-image workflow ([#78](https://github.com/bgalush/snowys3/issues/78)) ([a502c21](https://github.com/bgalush/snowys3/commit/a502c218b9021fb1579aa6f7ad9b34350dd4ed2b1219c373d90cc5e77217e1e5))
* **sqlite,docs,ci:** bound shutdown WAL checkpoints for Litestream, add E2E suite and docs ([#79](https://github.com/bgalush/snowys3/issues/79)) ([36d8345](https://github.com/bgalush/snowys3/commit/36d8345798224835077744b3f1928de5a7f13e480f4f44bab096b527b737ff84))


### Documentation

* refresh README highlights and prepare v0.10.0 ([#81](https://github.com/bgalush/snowys3/issues/81)) ([58c439a](https://github.com/bgalush/snowys3/commit/58c439a6edd209fc52a1f2684d9a38bca7718677e7886e19d1ea6af3281a0393))

## [0.9.0](https://github.com/bgalush/snowys3/compare/v0.8.0...v0.9.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **v1:** SQLite baseline squashed to v1 (PRAGMA user_version=1 + .snowy-layout-version); Control-Plane collection GET endpoints return paginated {items, next_cursor} envelopes, duplicate creates return 409, Bucket.cors_rules is a structured array, and /lifecycle/run takes JSON {dry_run}; --default-block-public-access defaults to true and --secret-key / SNOWY_SERVER_SECRET_KEY* renamed to --master-key / SNOWY_SERVER_MASTER_KEY*; CLI folds rotate-key into encryption rotate --offline, nests bucket grant list|set|delete, moves bucket config commands onto Control-Plane Bearer auth, splits profile create/update, and introduces structured exit codes 0-5.

### Features

* **s3:** add OwnershipControls CRUD, literal RenameObject keys, idempotent multipart retries, and mise tooling ([#70](https://github.com/bgalush/snowys3/issues/70)) ([7757664](https://github.com/bgalush/snowys3/commit/77576644e73a2b4539aabfa86878aed7303d9a171aaf3447689a6d007661db92))
* **v1:** complete pre-v1 retrospective across storage, API, observability, security, CLI, and quality ([#66](https://github.com/bgalush/snowys3/issues/66)) ([3af5db9](https://github.com/bgalush/snowys3/commit/3af5db9ffeff26589df445776fc7f576663f655f906cf807fcd35e832130b39a))
* **vectors:** add pure-Go per-bucket vector indexes backed by sqlite-vec ([#71](https://github.com/bgalush/snowys3/issues/71)) ([c0864a1](https://github.com/bgalush/snowys3/commit/c0864a11ff433a4f637c4398cd8f3e36592929ac954f70a5c0f53a1317c00654))


### Bug Fixes

* **docs:** improve mobile landing page layout and styling ([#55](https://github.com/bgalush/snowys3/issues/55)) ([e82a594](https://github.com/bgalush/snowys3/commit/e82a594b609fda6f52789d49725a441802236102a5da88e8d2d772a21d1ea5c1))
* **test:** freeze test clock in token-bucket rate-limit tests ([#69](https://github.com/bgalush/snowys3/issues/69)) ([d66126d](https://github.com/bgalush/snowys3/commit/d66126d7c2ddb43f92d246b1ab0d3ab641a0f7c36338ab304e8368f8a700a95b))


### Performance Improvements

* **test,ci:** accelerate local Go test suites and consolidate gVisor CI ([#54](https://github.com/bgalush/snowys3/issues/54)) ([638f2f4](https://github.com/bgalush/snowys3/commit/638f2f49a5d853619a97355d8e49d3bcb8bc125e44d1ea8a24746bc03caa33b2))

## [0.8.0](https://github.com/bgalush/snowys3/compare/v0.7.0...v0.8.0) (2026-12-09)


### Features

* **notifications:** add S3 bucket event notifications and pure in-memory dispatcher ([#51](https://github.com/bgalush/snowys3/issues/51)) ([b2921e2](https://github.com/bgalush/snowys3/commit/b2921e275a2f306c39415536bc6d1c3c9b3f0cf19470fd8ed1c5b657cd817b0b))
* **webhook:** add admin-managed webhook targets, encrypted secrets, and test ping ([#50](https://github.com/bgalush/snowys3/issues/50)) ([b413373](https://github.com/bgalush/snowys3/commit/b41337322f95bf69642351095a145dcdc33539ac7df6dc54778ec2152a44fb04))
* **webhook:** add SSRF-hardened webhook engine and audit HTTP webhook sink ([#48](https://github.com/bgalush/snowys3/issues/48)) ([2d15c0a](https://github.com/bgalush/snowys3/commit/2d15c0ab3f69c0046459928f405d1ece92d338cffe3a0aa0bde89589e83087b4))


### Bug Fixes

* **webhook:** redact transport error URLs, close idle conns, validate tokens, and fix ARC mise trust ([#53](https://github.com/bgalush/snowys3/issues/53)) ([08950eb](https://github.com/bgalush/snowys3/commit/08950eb98a9e6fe1026d5a40039ba8f8362df53dea1f1d95d15b4f74d8a83acc))

## [0.7.0](https://github.com/bgalush/snowys3/compare/v0.6.1...v0.7.0) (2026-12-08)


### Features

* **lifecycle:** add dynamic x-amz-expiration response header ([#44](https://github.com/bgalush/snowys3/issues/44)) ([3a3eab5](https://github.com/bgalush/snowys3/commit/3a3eab5a23d63d589d35bf8c927e2136df0de987aae777c6793a09118698567c))
* **s3:** add bucket PublicAccessBlock and PolicyStatus ([#46](https://github.com/bgalush/snowys3/issues/46)) ([bf2145a](https://github.com/bgalush/snowys3/commit/bf2145a5fcf674b98bcff5dda7050b409cbb5ddaa1a364b5d9f5b0ddfc85e4fb))
* **website:** add S3 Static Website Hosting and live serving ([#47](https://github.com/bgalush/snowys3/issues/47)) ([de57691](https://github.com/bgalush/snowys3/commit/de57691f0057f3a0598e490ebc8f7f00b1d31babca00897a61418d0a9a39d16f))

## [0.6.1](https://github.com/bgalush/snowys3/compare/v0.6.0...v0.6.1) (2026-12-08)


### Bug Fixes

* **sse:** harden scrubber, key rotation, SSE-C, and memory refcounts ([#42](https://github.com/bgalush/snowys3/issues/42)) ([f16bb5d](https://github.com/bgalush/snowys3/commit/f16bb5d69dafa3f07ac58e3ce171fdb3ecc1deb90f09094f19731985a6e5b42a))

## [0.6.0](https://github.com/bgalush/snowys3/compare/v0.5.0...v0.6.0) (2026-12-08)


### Features

* **audit:** add audit & diagnostic logging core, strict mode, and server instrumentation ([#38](https://github.com/bgalush/snowys3/issues/38)) ([0394c9d](https://github.com/bgalush/snowys3/commit/0394c9d0b1ea1c3744dfc7b8615e84ea7af288ab5e03a2b674dc9796190bca6a))
* **cli:** add audit & diagnostic logging CLI, SIGHUP reopen, docs, and archive OpenSpec ([#39](https://github.com/bgalush/snowys3/issues/39)) ([466a6ca](https://github.com/bgalush/snowys3/commit/466a6ca1b056f2a3c685b4555f5efc23f04161862b8d615cdfc290b7d46eb2ff))

## [0.5.0](https://github.com/bgalush/snowys3/compare/v0.4.0...v0.5.0) (2026-12-08)


### Features

* **cli:** add encryption & key-rotation CLI, conformance ratchet, docs, and archive Phase 7 ([#37](https://github.com/bgalush/snowys3/issues/37)) ([9184914](https://github.com/bgalush/snowys3/commit/91849140ae70ea4c3f245632ac7ca5ef925efcc4377fdaeb04305aacb1288b25))
* **sse:** add at-rest SSE-S3 & SSE-C encryption and master key rotation ([#35](https://github.com/bgalush/snowys3/issues/35)) ([107de20](https://github.com/bgalush/snowys3/commit/107de2005a7fb56ead1b65668a3a66032747cffb851cc6a2ee531506c5d6e7f5))

## [0.4.0](https://github.com/bgalush/snowys3/compare/v0.3.0...v0.4.0) (2026-12-07)


### Features

* **cli:** add Object Lock CLI, conformance ratchet, docs, and archive Phase 6 ([#34](https://github.com/bgalush/snowys3/issues/34)) ([478c103](https://github.com/bgalush/snowys3/commit/478c103c7fe7b08c49fc1948a69a990cab8d2d024c10e96496d79652d5a1b386))
* **s3:** implement S3 Object Lock WORM server vertical slice ([#32](https://github.com/bgalush/snowys3/issues/32)) ([7930cdb](https://github.com/bgalush/snowys3/commit/7930cdbaad8436bead04fcffbd8d33c804759b99caa3da5c74f3a7c7ed220d67))

## [0.3.0](https://github.com/bgalush/snowys3/compare/v0.2.0...v0.3.0) (2026-12-07)


### Features

* **cli:** add S3 checksum CLI flags, conformance ratchet, docs, and archive Phase 5 specs ([#31](https://github.com/bgalush/snowys3/issues/31)) ([e47414b](https://github.com/bgalush/snowys3/commit/e47414be89b457c9586ba8e4aa8d28a70d487864a36e092bb6569c3a6896af50))
* **s3:** add ?partNumber reads, GetObjectAttributes, and ListBuckets pagination ([#30](https://github.com/bgalush/snowys3/issues/30)) ([4729bd4](https://github.com/bgalush/snowys3/commit/4729bd4e0d48c1890af90cab41e0f7d96734c03e251a6979b732615a4236ecf2))
* **s3:** persist flexible S3 checksums and object_parts metadata ([#29](https://github.com/bgalush/snowys3/issues/29)) ([b12275d](https://github.com/bgalush/snowys3/commit/b12275d0ed706b98a246ae9e14cba1b420b487d075ff85ca2f857abbbfc10a37))


### Bug Fixes

* **s3:** add Phase 5 specs/ADR, resolve packaging GAPs, and fix 3 S3 edge cases ([#27](https://github.com/bgalush/snowys3/issues/27)) ([4800a2a](https://github.com/bgalush/snowys3/commit/4800a2a127ed5fa3bb060ec3eca111529e2516ee31e596f3017557ad88292d37))

## [0.2.0](https://github.com/bgalush/snowys3/compare/v0.1.0...v0.2.0) (2026-12-07)


### Features

* **cli:** add versioning/lifecycle/tagging CLI, conformance ratchet, docs, and archive Phase 4 specs ([#26](https://github.com/bgalush/snowys3/issues/26)) ([45eb781](https://github.com/bgalush/snowys3/commit/45eb781a0ed532cb8ae2ead1f128667649e8b839bc51329bf970d1ffc33a4cbe))
* **lifecycle:** add S3 bucket lifecycle rules, scheduled sweep, and on-demand dry-run API ([#25](https://github.com/bgalush/snowys3/issues/25)) ([d41e5e8](https://github.com/bgalush/snowys3/commit/d41e5e83bfcff6a6e69991015f1a3c700f7c817e71bd30dc8b69d03a58214c19))
* **s3:** add migration 0004, object HTTP header persistence, and object/bucket tagging ([#23](https://github.com/bgalush/snowys3/issues/23)) ([208b94a](https://github.com/bgalush/snowys3/commit/208b94a80c1b496653823de1484bb1c44ebf5dafbdd92b07541a072559edf31c))
* **s3:** add object versioning for cas and memory buckets ([#24](https://github.com/bgalush/snowys3/issues/24)) ([8fd3cab](https://github.com/bgalush/snowys3/commit/8fd3cab806ad079924f086a5806bc41423fb7bf4985afe146b9ef79872eef2e0))
* **site:** adopt Hollow Ledger design system and landing page ([#21](https://github.com/bgalush/snowys3/issues/21)) ([e4829f3](https://github.com/bgalush/snowys3/commit/e4829f364e097d5b6b3e507502a1b95dbaa8cbe324daf0519f2b19242e13c207))

## [0.1.0](https://github.com/bgalush/snowys3/compare/v0.0.4...v0.1.0) (2026-12-07)


### Features

* **cli:** add Vault-style control-plane CLI, snowy s3 commands, and force bucket delete ([#18](https://github.com/bgalush/snowys3/issues/18)) ([5bf6008](https://github.com/bgalush/snowys3/commit/5bf60085a255e9b2cc1e21eca3a921ffbe38ad92f0066f36e41a1df8abfbb203))
* **conformance:** add Ceph s3-tests workflow, expand Hugo docs, and archive Phase 3 specs ([#19](https://github.com/bgalush/snowys3/issues/19)) ([2a3b6bf](https://github.com/bgalush/snowys3/commit/2a3b6bf0b6eb2b78352ad4705717ede3525a162416104129e3af617a3e8ef737))
* **filetree:** add durable bucket scan workflow and live --watch filesystem watcher ([#17](https://github.com/bgalush/snowys3/issues/17)) ([b2ba9d6](https://github.com/bgalush/snowys3/commit/b2ba9d6e686d12844e1b11d0ba4bafc8b3dd6b03054d8698c5a60fd5a73feac9))
* **maintenance:** add orphan sweeper, bit-rot scrubber, online backups, and offline restore ([#15](https://github.com/bgalush/snowys3/issues/15)) ([0110913](https://github.com/bgalush/snowys3/commit/011091350512e5e107f58e7b5c1b3edfebb94e205a7d7483ffe99bca3a4b82ce))


### Bug Fixes

* **s3:** resolve Ceph s3-tests protocol bugs, filetree deadlocks, and v0.1.0 conformance exclusions ([#20](https://github.com/bgalush/snowys3/issues/20)) ([2a1068c](https://github.com/bgalush/snowys3/commit/2a1068cdb21650202eb293487695a7e17bdef329f058b8af5bf190fa7a704f43))

## [0.0.4](https://github.com/bgalush/snowys3/compare/v0.0.3...v0.0.4) (2026-12-06)


### Features

* **auth:** implement principals, RBAC, bootstrap, login, tokens, and S3 credentials ([#10](https://github.com/bgalush/snowys3/issues/10)) ([ed547f1](https://github.com/bgalush/snowys3/commit/ed547f127699c7970bea541bf864e6f0f5d4d4bcf7864d9077dd39619a2fc7b1))
* **control-plane:** implement buckets, grants, Prometheus metrics, status, and OpenAPI 3.1 parity ([#12](https://github.com/bgalush/snowys3/issues/12)) ([e771974](https://github.com/bgalush/snowys3/commit/e7719741285058744779d8f0d0715904e64189ff16ce8ba4dee599752a900eb6))
* **s3:** implement SigV4 engine, S3 XML/header/policy/CORS codecs, and security fuzzers ([#13](https://github.com/bgalush/snowys3/issues/13)) ([5a85620](https://github.com/bgalush/snowys3/commit/5a85620f237bc31e53d29047a8e9d7e8f62c91170bbd91edc1baae3cb6aa15c3))
* **s3:** wire S3 HTTP data plane, aws-sdk-go-v2 integration suite, and Tigris CI conformance ratchet ([#14](https://github.com/bgalush/snowys3/issues/14)) ([2040a58](https://github.com/bgalush/snowys3/commit/2040a58a5f33606fd1db545949e5dd63e46e12241476dae09329a77fc310c0a8))

## [0.0.3](https://github.com/bgalush/snowys3/compare/v0.0.2...v0.0.3) (2026-12-06)


### Features

* **foundation:** sync specs, fix SQLite/HTTP boundaries, and wire CLI config catalog ([#6](https://github.com/bgalush/snowys3/issues/6)) ([daab4c4](https://github.com/bgalush/snowys3/commit/daab4c4535701bae1fff296c10ac7bb0946d0adc48ff7ad45364e5450d242c7b))
* **storage:** implement storage migrations, quotas, memory/cas/filetree backends, and rapid/fuzz suites ([#8](https://github.com/bgalush/snowys3/issues/8)) ([64ff14e](https://github.com/bgalush/snowys3/commit/64ff14edfc295594ebece20d5dd4169389cb26550a9a11149e58d62b2d18bceb))

## [0.0.2](https://github.com/bgalush/snowys3/compare/v0.0.1...v0.0.2) (2026-12-05)


### Features

* **control-plane:** serve OpenAPI 3.1 spec, add naming fuzzers, and wire public CI/docs ([#3](https://github.com/bgalush/snowys3/issues/3)) ([0d7ae10](https://github.com/bgalush/snowys3/commit/0d7ae103d926c1698301cf271252ccb0e006fa3ebd0c2983944243db81e299b3))

## 0.0.1 (2026-12-05)


### Features

* **observability:** verify SQLite responsiveness on /snowy/readyz ([#1](https://github.com/bgalush/snowys3/issues/1)) ([799f37f](https://github.com/bgalush/snowys3/commit/799f37f32faf38d2315ee8c35b7a91802f68f20f3d19783f826142e1ce3fdf13))
