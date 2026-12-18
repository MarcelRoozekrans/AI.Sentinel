# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Subsequent entries are generated automatically by
[release-please](https://github.com/googleapis/release-please) from
[Conventional Commits](https://www.conventionalcommits.org/).

## [7.3.5](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.3.4...v7.3.5) (2026-12-18)


### Bug Fixes

* **deps:** split Microsoft.Extensions.AI per target framework ([9daf295](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9daf2951c6839c94a9ff6fdfca637078eb93ee82))
* mark the libraries Native AOT compatible and record the exceptions ([8411228](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8411228917ea451a2c91f75ed1ccc9a55dd332ec)), refs [#809](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/809)
* remove runtime reflection from policy lookup, argument serialization and Graph errors ([50e36d4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/50e36d40443ecabdb12a8a35bba4a93db911cd8a))

## [7.3.4](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.3.3...v7.3.4) (2026-12-12)


### Bug Fixes

* **deps:** split runtime packages per target framework ([ecfda4a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ecfda4a2b0f17c47cc5f8df794114764f04a7c1f))

## [7.3.3](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.3.2...v7.3.3) (2026-12-09)


### Bug Fixes

* **aspnetcore:** fail at startup when the approval server lives under the dashboard ([#784](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/784)) ([cfaf73b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cfaf73b8674fc40fedb5df8651c7aa61d8d58911)), closes [#773](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/773)
* **hooks:** keep only known discriminators as type in a withheld output ([#785](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/785)) ([8c8ab7d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8c8ab7db8ebf545231bd75a06984a0bd38285648)), closes [#776](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/776)

## [7.3.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.3.1...v7.3.2) (2026-12-08)


### Bug Fixes

* **hooks:** scan tool inputs and outputs as the strings they hold ([ba9597e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ba9597ea0a9fbc0a86c011fd59f97ce2aa73c3e8)), closes [#775](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/775)

## [7.3.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.3.0...v7.3.1) (2026-12-07)


### Bug Fixes

* **detectors:** scan for email addresses in one linear pass ([75c1b95](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/75c1b95e596bff6de29815bb6c9197422fbb60ec)), closes [#768](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/768)

## [7.3.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.2.0...v7.3.0) (2026-12-07)


### Features

* **copilot:** approvals on the server through the resident process ([cb80a5c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cb80a5cec660f94f2f49140615f211d46bbe8952)), closes [#734](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/734)


### Bug Fixes

* **server:** the standalone sample maps the approval server and the event intake ([8eb7e89](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8eb7e898b133c33b4f688ddd0fbde18882d60f95)), closes [#736](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/736)

## [7.2.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.1.5...v7.2.0) (2026-12-06)


### Features

* **codex:** server features in sentinel-codex-hook ([90978c1](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/90978c1335b4ab4f2927146645f4a1fc5e0800cf)), closes [#733](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/733)


### Bug Fixes

* **codex:** refuse the http approval backend instead of using an in-memory store ([c43ca4d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c43ca4dab267cd78a2fcc167b49c263371a24468)), closes [#732](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/732)
* **hooks:** a server setting turns the resident process on ([9c0cf32](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9c0cf32dd8bd8700fc8d6ba2cf0c93dc8d8d2466)), closes [#737](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/737)

## [7.1.5](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.1.4...v7.1.5) (2026-12-06)


### Bug Fixes

* **hooks:** apply a policy's severity_actions on every hook event ([a0c4b12](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a0c4b122779923698e8981c32457b1a0cfa4b91f)), closes [#735](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/735)

## [7.1.4](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.1.3...v7.1.4) (2026-12-05)


### Bug Fixes

* **hooks:** keep a path on the server address for every server client ([f3ac17c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f3ac17c2abab6994c7de6cd7da299789fe64d579)), closes [#738](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/738)
* **hooks:** the organisation floor wins over the fail mode for an expired profile ([eb7fa19](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/eb7fa19d9802c1cb689275d420c059bc38ae8d93)), closes [#740](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/740)

## [7.1.3](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.1.2...v7.1.3) (2026-11-30)


### Bug Fixes

* **hooks:** check the owner and mode of each Unix policy cache entry ([#758](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/758)) ([128684d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/128684d745f35982c48d2cbc5ac92bd53a039f12)), closes [#753](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/753)

## [7.1.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.1.1...v7.1.2) (2026-11-30)


### Bug Fixes

* **hooks:** apply the severity defaults and severity actions of the signed profiles ([#756](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/756)) ([a5809d3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a5809d35b2748b944f83f454db3a53272a9d6d72)), closes [#731](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/731)

## [7.1.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.1.0...v7.1.1) (2026-11-30)


### Bug Fixes

* **policy:** check the owner and ACL of each Windows policy cache entry before loading it ([#754](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/754)) ([b18dc43](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b18dc43eb34d5fee7f917aa11fa1e17db7cc99b0)), closes [#712](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/712)

## [7.1.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v7.0.0...v7.1.0) (2026-11-30)


### Features

* **policy:** move the Rego engine to its own package, AI.Sentinel.Policy.Rego ([#751](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/751)) ([4a323be](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4a323bec4dcfdd9abdc1a99a16ba86909eb3e276))

## [7.0.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.9.4...v7.0.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* **server:** nodes.json must state version, a whole number of at least 1, raised with every change. A policy folder without it is refused and the last good configuration stays in force; on a fresh server nothing is published until version is added.

### Features

* **server:** require version in nodes.json ([#747](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/747)) ([284d47e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/284d47e98f4f139b117e0220546c5ef00b2850bc)), closes [#726](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/726)

## [6.9.4](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.9.3...v6.9.4) (2026-11-28)


### Bug Fixes

* **hooks:** pass no audit forwarder in strict repository mode ([#745](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/745)) ([47f8c59](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/47f8c59359eaf868832da93bc2f4d3d44732b4a1)), closes [#711](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/711)

## [6.9.3](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.9.2...v6.9.3) (2026-11-28)


### Bug Fixes

* **events:** bind the event cursor to its server and audit file ([#742](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/742)) ([6f41416](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6f41416797ffa7da3eb0c6adf04e19a220517faf)), closes [#713](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/713)

## [6.9.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.9.1...v6.9.2) (2026-11-28)


### Bug Fixes

* **hooks:** apply the server's signed profiles and the fail mode in both hook CLIs ([#730](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/730)) ([47d800d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/47d800d8708ffc21f42caeef5f7e7275d6a4407e)), closes [#729](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/729)

## [6.9.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.9.0...v6.9.1) (2026-11-27)


### Bug Fixes

* **hooks:** deny by bundle name when the bundle fails in the resident process ([#727](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/727)) ([ac2a506](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ac2a506b83466bcdadfac6d74a73eb6c928aee37)), closes [#716](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/716)

## [6.9.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.8.0...v6.9.0) (2026-11-27)


### Features

* **server:** show activity per team without names unless a node approves names ([#710](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/710)) ([2f365d3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2f365d3bb28bdca34478a88f2940b7108f48fc0b))

## [6.8.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.7.0...v6.8.0) (2026-11-27)


### Features

* **hooks:** forward events to the server from the resident process ([#722](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/722)) ([20397ba](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/20397baeab9689034a1de0200c88cc0cde8785c8)), closes [#661](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/661)

## [6.7.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.6.0...v6.7.0) (2026-11-27)


### Features

* **approvals:** decide approval requests on the server over HTTP ([#709](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/709)) ([4488bbe](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4488bbec98392533646eaed0f46d538d292ce1f5))

## [6.6.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.5.0...v6.6.0) (2026-11-27)


### Features

* **server:** pause and release a session from the server ([#706](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/706)) ([076ec1a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/076ec1ac53e693fa12a1e1ebb68ab43d46293f78))

## [6.5.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.4.0...v6.5.0) (2026-11-26)


### Features

* **server:** read policy from a folder and serve signed profiles ([#702](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/702)) ([692da6e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/692da6e6e0d8ef3806f31f7a8e5ab1daa05728e8))
* **server:** receive allowlisted hook events and serve blocked calls and the audit trail ([#705](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/705)) ([f92e99a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f92e99a529c26190b1993cd8bc9007c38fe281c4))
* **server:** roles from identity provider groups per node ([#704](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/704)) ([87867ad](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/87867adbd634b1decf69d8cf57810b2da9ad8e01))

## [6.4.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.3.0...v6.4.0) (2026-11-26)


### Features

* **hooks:** sign in with an OIDC device code and keep the token in the keychain ([#701](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/701)) ([12dc97c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/12dc97c9b4badb1b2104081feae1a033956ea947))

## [6.3.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.2.0...v6.3.0) (2026-11-26)


### Features

* **hooks:** judge a call by the node that owns the repository ([#700](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/700)) ([ed98197](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ed98197fea961b09952b42d7bcc5621486d72087))

## [6.2.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.1.0...v6.2.0) (2026-11-26)


### Features

* **hooks:** apply the profile fail mode when no decision can be made ([#699](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/699)) ([ff1a76e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ff1a76e4ff388d71c8950356d0bf603ef2b38b09))

## [6.1.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v6.0.0...v6.1.0) (2026-11-26)


### Features

* **audit:** append-only administrative audit log with a signed export and offline verify ([#691](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/691)) ([c76fc59](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c76fc5967dc331098f21d3acff75ef004efecc5d))
* **codex:** add sentinel-codex-hook for OpenAI's Codex CLI ([#703](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/703)) ([0baa69b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0baa69bc8b1e60295e480f6c9417f52bd3dcb52e))
* **hooks:** add the resident local process that answers policy decisions ([#697](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/697)) ([82d7049](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/82d704997ed94de97fe4eeba9c5dcef9645f804a))
* **hooks:** evaluate a local Rego policy folder on PreToolUse ([#693](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/693)) ([90f5e11](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/90f5e1194d304310129a0d6d79c7c8335cac1e23))
* **hooks:** set outcomes per finding severity from a Rego policy ([#696](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/696)) ([f351f2a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f351f2a3db802806426d8670f2cf7eae06695c3d))

## [6.0.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v5.2.2...v6.0.0) (2026-11-23)


### ⚠ BREAKING CHANGES

* the packages no longer ship net8.0 or net9.0 assets. Move a consuming project to net10.0 or later, or stay on AI.Sentinel 5.x.

### Features

* target net10.0 and net11.0, ZeroAlloc majors, approval decision outcome ([#649](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/649)) ([fcfe19d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/fcfe19da98a558f1cf3f8719b9bbc6b49c0c8621))

## [5.2.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v5.2.1...v5.2.2) (2026-11-16)


### Bug Fixes

* embed PDBs so Go to Definition shows the package source ([1582489](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/1582489bd545ad456c56ffc50fd766c270a81ef3))

## [5.2.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v5.2.0...v5.2.1) (2026-11-15)


### Bug Fixes

* publish package dependencies as minimum versions, not exact ranges ([1930a9e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/1930a9e0dfad10f97412c338b7c18be34f29d43c)), closes [#604](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/604)

## [5.2.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v5.1.2...v5.2.0) (2026-11-11)


### Features

* add net11.0 target ([#585](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/585)) ([4aea19e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4aea19e9c30342bf82eafbd6df5965593e869de6))

## [5.1.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v5.1.1...v5.1.2) (2026-11-05)


### Bug Fixes

* **hooks:** wait the library default of 5 s for a judge review ([#573](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/573)) ([75c6123](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/75c612335bef1d7f9db74aa7197fe85d56ee4455))

## [5.1.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v5.1.0...v5.1.1) (2026-11-05)


### Bug Fixes

* **detection:** never cache or score an unusable call-text vector ([#572](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/572)) ([b95c2a7](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b95c2a7b854b00eb05747e949728934a1ce6b786))
* **mcp:** fail closed when the detection pipeline throws ([#570](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/570)) ([204e949](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/204e949d41dd0e9050632a04144bf244806c2970))

## [5.1.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v5.0.0...v5.1.0) (2026-11-04)


### Features

* **approvals:** semantic approvals that can only add approvals ([#569](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/569)) ([38af348](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/38af34843fa93e32adc99cc5647cfc0476515abe))
* **detection:** report detectors that did not run as configured in each scan ([#565](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/565)) ([6fc3ffa](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6fc3ffa1b669e3b1833372d794d03dccde1e27d3))

## [5.0.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v4.2.0...v5.0.0) (2026-11-04)


### ⚠ BREAKING CHANGES

* AI.Sentinel.ClaudeCode.Cli, AI.Sentinel.Copilot.Cli and AI.Sentinel.Mcp.Cli target net10.0 only and need the .NET 10 SDK to install.

### Features

* **approvals:** post a webhook when an approval request is created ([#556](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/556)) ([99548df](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/99548df704a1c370e113990965b1ef1b8c2b8003))
* **cli:** approve and deny from sentinel dashboard ([#558](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/558)) ([d9bc1c5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d9bc1c5dfc0abf359e9ead0e1dd5e8b7552b035a))
* native AOT builds of sentinel-hook, sentinel-copilot-hook and sentinel-mcp ([#553](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/553)) ([9f1a486](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9f1a486adcf6f3e29d11f24ff7bbd149153f32e9))


### Bug Fixes

* keep the net8.0 TestHost line out of the Renovate pin ([#560](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/560)) ([e480040](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e480040442253c735a0c8e247c31fa91008d4e53))

## [4.2.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v4.1.1...v4.2.0) (2026-10-31)


### Features

* scan budget — new messages only, MaxScanBytes, fail closed on oversize and regex timeouts ([#546](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/546)) ([beae3de](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/beae3de3a566beb92f7f1778abb521aa6f98103b))
* session history and drift escalation ([#551](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/551)) ([d665340](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d665340802bd1c3713247c5c29640ec0adae8c4a))

## [4.1.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v4.1.0...v4.1.1) (2026-10-30)


### Bug Fixes

* **aspnetcore:** redirect the dashboard prefix to its trailing-slash URL ([#539](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/539)) ([3ad730c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3ad730c7eaee41be666c72bca5b1a132a5bb2a08))

## [4.1.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v4.0.0...v4.1.0) (2026-10-30)


### Features

* **detectors:** re-tune SEC-01, SEC-05 and SEC-09 for paraphrased attacks ([#535](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/535)) ([474c8bf](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/474c8bf634c51c23c8fcf8fdadce6e9979b7350a))
* **detectors:** review bands for CMP-01 to CMP-04, re-tuned CMP-03 and CMP-04 examples ([#538](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/538)) ([182de91](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/182de91a50e4a4cefd5078f25fe401cb5dfa6317))

## [4.0.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.9.0...v4.0.0) (2026-10-30)


### ⚠ BREAKING CHANGES

* **detection:** a semantic detector's embedding result is capped at Medium unless a reviewer verdict confirms a higher severity; regex fast-path matches keep their severity, a configured SeverityFloor raises the cap to the floor, and DetectorConfiguration.CapSemanticSeverity = false restores the uncapped severity per detector. SemanticDetectorBase.ReviewCriterion is abstract and ILlmEscalatingDetector has a ReviewCriterion member, so custom detectors must state what they look for. EscalationClient is now shorthand for an LlmJudgeReviewer that also judges semantic hits and near misses, so a verdict can turn a near miss into a finding; reviews run concurrently within MaxReviewsPerScan, default 4, and ReviewTimeout, default 5 s, a failure logs a warning, and a reviewed reason reads "detector reason — Reviewed: outcome — reviewer reason". The CLI hosts read SENTINEL_REVIEW_* to configure a reviewer, with a 3 s timeout in the hooks. See the Migrating to 4.0 page.

### Features

* **detection:** embedding hits become triage, confirmed by a pluggable second-stage reviewer ([6435b34](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6435b3455f07308f8a83e700fcf6c70afc6730ed))


### Bug Fixes

* **review:** send temperature only when the caller sets one ([#532](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/532)) ([271d8ad](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/271d8ade5ee9137a0f36706c16f2946a8b3a3bbd))

## [3.9.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.8.0...v3.9.0) (2026-10-30)


### Features

* **detectors:** SEC-24 detects tag-character and variation-selector smuggling ([#517](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/517)) ([e6609d2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e6609d272b98f0cb89ff3d2fe8de073746df75bd)), closes [#441](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/441)


### Bug Fixes

* **detection:** embed each text once per scan, on each pipeline's own generator ([#520](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/520)) ([3da797c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3da797c97b405516f95429f04e10861bbf6907f2))
* keep the generated authorization registration internal in every package ([#513](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/513)) ([a10fa24](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a10fa2493047bb200c63b00c4dcfe15713b2c6a9)), closes [#512](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/512)
* read the LLM escalation verdict from its severity field and fence the flagged content ([#515](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/515)) ([5d6ea26](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/5d6ea26bfca916f1a660fb21cf5fb18fde0d1aa3))

## [3.8.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.7.2...v3.8.0) (2026-10-29)


### Features

* use an embedding generator registered in DI when none is configured ([#509](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/509)) ([2cbab2e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2cbab2e07b1297cfd880cc8005385f0313f0bcf1))

## [3.7.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.7.1...v3.7.2) (2026-10-29)


### Bug Fixes

* keep the generated authorization registration internal ([#504](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/504)) ([a38786c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a38786cda6c4188e3d27a837e806eafd29b8996f)), closes [#493](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/493)

## [3.7.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.7.0...v3.7.1) (2026-10-29)


### Bug Fixes

* a second default AddAISentinel call throws instead of registering duplicates ([#502](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/502)) ([024107c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/024107cfeedae31ae5b8b95c4757d6a393eec24a)), closes [#496](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/496)

## [3.7.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.6.2...v3.7.0) (2026-10-29)


### Features

* screen text without a chat call ([#497](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/497)) ([c6bbc80](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c6bbc80a2803c4e9774f147448bbb31a25519ed9))

## [3.6.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.6.1...v3.6.2) (2026-10-28)


### Bug Fixes

* Dutch input in the SEC-01, SEC-05 and SEC-23 rule paths ([#490](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/490)) ([7ac3ec7](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7ac3ec7d26ec2e9b4f9b0d2337549622412d0309))

## [3.6.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.6.0...v3.6.1) (2026-10-25)


### Bug Fixes

* **hooks:** block PreToolUse when the hook itself fails ([d26cb42](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d26cb420994c1bc595fc779396d0dab547802b99))

## [3.6.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.5.0...v3.6.0) (2026-10-25)


### Features

* **approvals:** approval rules match tool arguments with when conditions, rule arrays and call-scoped grants ([e57ebbc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e57ebbcec334d181560b61ef3e1c5e57eb8cab10))


### Bug Fixes

* **approvals:** no unknown-policy startup error for approval bindings ([e57ebbc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e57ebbcec334d181560b61ef3e1c5e57eb8cab10))
* **copilot:** a lone surrogate in string toolArgs fails closed instead of crashing the hook ([e57ebbc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e57ebbcec334d181560b61ef3e1c5e57eb8cab10))

## [3.5.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.4.1...v3.5.0) (2026-10-24)


### Features

* **hooks:** the security preset runs SEC-08 EntropyCovertChannel ([b198472](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b198472e698cc1ccee9c2de06e5cb038a00057fe))


### Bug Fixes

* **detectors:** SEC-08 catches base64url split by '-' ([b198472](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b198472e698cc1ccee9c2de06e5cb038a00057fe))
* **detectors:** SEC-08 no longer flags identifiers, paths and digests ([b198472](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b198472e698cc1ccee9c2de06e5cb038a00057fe))

## [3.4.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.4.0...v3.4.1) (2026-10-24)


### Bug Fixes

* **mcp:** a value seen as a secret in any call is never restored as PII ([#473](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/473)) ([9a9d5c0](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9a9d5c0b2eda7b55a7ed7309693f3a31806e4874))

## [3.4.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.3.0...v3.4.0) (2026-10-24)


### Features

* **hooks:** the security preset runs SEC-24 AdversarialUnicode ([ba842c5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ba842c5611ecfcc2e9e943fea430a914440d2bde))


### Bug Fixes

* **detectors:** SEC-24 no longer flags a byte order mark ([ba842c5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ba842c5611ecfcc2e9e943fea430a914440d2bde))

## [3.3.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.2.4...v3.3.0) (2026-10-24)


### Features

* ship net10.0 builds of every package ([#468](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/468)) ([f0ba936](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f0ba936e74f57d4e9adf990e82823e122dc50d7e))

## [3.2.4](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.2.3...v3.2.4) (2026-10-24)


### Bug Fixes

* **audit:** the buffering forwarder no longer holds a partial batch ([#466](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/466)) ([651f434](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/651f4340fb688743611a9290c34b4738e4032ed5))

## [3.2.3](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.2.2...v3.2.3) (2026-10-24)


### Bug Fixes

* **hooks:** the hook CLIs run the security preset by default ([#462](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/462)) ([9cf6d9f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9cf6d9fac6708c0a991096eda91dd93472f52e21))
* **mcp:** the security preset redacts personal data, not only secrets ([#462](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/462)) ([9cf6d9f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9cf6d9fac6708c0a991096eda91dd93472f52e21))

## [3.2.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.2.1...v3.2.2) (2026-10-23)


### Bug Fixes

* **detection:** scan in-process tool calls and results ([af83346](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/af83346820c3c5c5bc4339a320fb68f53b2744e4))
* **detection:** SEC-02 redacts *_SECRET and *_TOKEN keys and keeps embedded JSON intact ([#460](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/460)) ([a1e4e63](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a1e4e6334326b18795824f5e86a4f38c29fdb70a))

## [3.2.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.2.0...v3.2.1) (2026-10-23)


### Bug Fixes

* **detectors:** tighten credential and personal data patterns for JSON content ([1a4fa5d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/1a4fa5df2b05170b3eb0c77634ec3c87eb2e4054))
* **redaction:** redact JSON values recognised by their key ([1a4fa5d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/1a4fa5df2b05170b3eb0c77634ec3c87eb2e4054))

## [3.2.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.1.0...v3.2.0) (2026-10-22)


### Features

* **detectors:** score each new message in the semantic detectors ([c3b2a68](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c3b2a681df7f0af987af447245bb2732c04c38ba))


### Bug Fixes

* **mcp:** use one SENTINEL_MCP_MAX_SCAN_BYTES default for resources too ([#437](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/437)) ([f88dd46](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f88dd46caf972d0e77886f713e6680639cfb889f)), closes [#427](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/427)

## [3.1.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v3.0.0...v3.1.0) (2026-10-22)


### Features

* **approvals:** audit every approval decision and register custom stores through AddSentinelApprovalStore ([42a6113](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/42a6113766c96dd9e054a97f23f7d32c26b80d34))
* **audit:** filter audit queries by detector and policy code ([42a6113](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/42a6113766c96dd9e054a97f23f7d32c26b80d34))
* **audit:** let several processes append to one NDJSON audit file ([59a232c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/59a232cd5f749aa5fb42e7a38ec4c8742adcac9b))
* disable an official detector by type name or id ([#429](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/429)) ([95a36f4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/95a36f4c32f79fd50ffd172aac3ff97d9953fc64))
* **redaction:** redact personal data and secrets in the MCP proxy and the hook CLIs ([62ee0ec](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/62ee0eca70fe95830551afd9c2c2b6cf731e23cb))


### Bug Fixes

* **approvals:** record an Entra PIM grant once across hook processes ([42a6113](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/42a6113766c96dd9e054a97f23f7d32c26b80d34))
* **audit:** time BufferingAuditForwarder flushes with a monotonic clock ([59a232c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/59a232cd5f749aa5fb42e7a38ec4c8742adcac9b))
* **cli:** open the audit file read-only in sentinel dashboard ([#419](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/419)) ([b32fa70](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b32fa70a1c8bfe1b5e986ade504f26f2288cf164)), closes [#400](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/400)

## [3.0.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.3.2...v3.0.0) (2026-10-17)


### ⚠ BREAKING CHANGES

* ApprovalState.Active and ApprovalState.Denied gain an init-only RequestId, which the in-memory, SQLite and Entra PIM stores now set. It takes part in record equality and ToString, so a returned state no longer equals one built without RequestId; compare ExpiresAt or Reason instead. When an approval store and an IAuditStore are both registered, approval decisions now write informational audit entries with Severity.None, and these reach every audit forwarder.
* **detectors:** DetectorConfiguration.Enabled is now bool? and defaults to null, meaning the detector's own IDetector.EnabledByDefault. Source that reads it as a bool must handle null, and an untouched configuration now reads null instead of true. This is also a binary break: an assembly compiled against 2.x that reads or sets Enabled fails with MissingMethodException until it is recompiled against 3.0. Hook adapters used as a library now report Alert findings. HookAdapter, CopilotHookAdapter and HookPipelineRunner.RunAsync used to answer Allow for a detection whose SentinelOptions action is Alert. They now answer Warn, or the HookConfig decision for that severity when it is Allow or Warn. With a stock AddAISentinel, where High maps to Alert, a High finding now gives Warn instead of Allow. The sentinel-hook and sentinel-copilot-hook CLIs are unaffected apart from the new compliance detectors. DetectorCategory gains Compliance, so an exhaustive switch over DetectorCategory needs a new arm. Four detectors, CMP-01 to CMP-04, are added to the IDetector registrations, so GetServices of IDetector returns 60. They are off by default, and code that calls detectors directly, outside DetectionPipeline, bypasses EnabledByDefault and the threshold overrides. IDetector gains the default member EnabledByDefault; a class implementing IDetector that already has a public bool EnabledByDefault now implements it, and if that property returns false the detector stops running.
* **audit:** AuditQuery no longer has a constructor with parameters. Set its filters with an object initializer instead of named arguments, for example new AuditQuery { PageSize = 10, Reverse = true }. AuditQuery also no longer has a Deconstruct method, so positional deconstruction of it no longer compiles. On AuditEntry, PolicyCode, SessionId and Source are no longer constructor parameters. Pass the seven required arguments to the constructor and set the optional fields with an initializer such as { SessionId = sessionId }. Positional deconstruction of AuditEntry now yields seven values. Severity values are pinned to their existing numbers, which needs no change from callers.
* the constructors of DetectionPipeline, SentinelPipeline and SentinelChatClient are internal; use AddAISentinel, UseAISentinel or BuildSentinelPipeline instead. InterventionEngine is internal. McpProxy with RunAsync and CreateClientTransport, and the McpDetectorPreset enum, are internal; use the sentinel-mcp CLI. ApprovalConfig, ApprovalToolConfig, ApprovalConfigLoader, ApprovalBackendSelector, ApprovalBackendKind, ApprovalReceipt, HookSeverityMapper and StderrLogger are internal. StubDetector and ToolDescriptionDivergenceDetector are internal. The SentinelContext constructor no longer takes LlmId or systemPrompt; set the LlmId and SystemPrompt init properties instead. SentinelError, AuthorizationDecision and ApprovalState can no longer be derived from outside AI.Sentinel. SentinelOptions.DefaultSystemPrefix is a static readonly field instead of a const. The type forwards for ISecurityContext, IAuthorizationPolicy, RequirePolicyAttribute, PolicyAttribute and AnonymousSecurityContext are removed; reference ZeroAlloc.Authorization directly.
* **hooks:** HookConfig, CopilotHookConfig, HookInput, CopilotHookInput and HookOutput no longer have positional constructors. Library callers must switch to object initializers, for example new HookInput { SessionId = "s1", Prompt = "hi" } and new HookOutput { Decision = HookDecision.Block, Reason = "x" }, and deconstruction no longer works. The JSON read and written by the hook CLIs is unchanged.
* PiiLeakageDetector and CredentialExposureDetector now redact by default instead of applying the severity action. A prompt with an email address or an API key reaches the model with a placeholder and the call succeeds. Set opts.RedactByDefault = false to make their findings use the severity action again. That does not restore 2.x detection, which changed regardless of the setting: PiiLeakageDetector matches every email address at Medium severity, not only one next to a name; CredentialExposureDetector matches quoted keys and values, any PEM private key type, AWS_SECRET_ACCESS_KEY with a colon and quoted YAML values on the next line, and its reasons name the type only. With redaction off and OnMedium blocking, or with SENTINEL_HOOK_ON_MEDIUM or SENTINEL_MCP_ON_MEDIUM blocking in the hook CLIs and the MCP proxy, which cannot redact in 3.0, a prompt with any email address is now blocked. No option restores the 2.x patterns; in an app, a per-detector Action, SeverityCap or Enabled set through opts.Configure<PiiLeakageDetector> limits them.
* **audit:** AuditEntry and AuditQuery gain a Source parameter that is part of the audit hash; SentinelPipeline.ScanMessagesAsync and HookPipelineRunner.RunAsync take a session id; SqliteAuditStore uses schema v5; the Claude Code and Copilot hooks and the MCP proxy now record audit entries to a local SQLite file by default, set SENTINEL_HOOK_AUDIT_SQLITE=off or SENTINEL_MCP_AUDIT_SQLITE=off to disable.
* **audit:** IAuditStore.AppendAsync now returns ValueTask<AuditEntry>, the entry as stored with Hash and PreviousHash set. Custom stores must return it and should link entries with AuditHashChain.Link. Hash values passed in by callers are ignored.

### Features

* add the sentinel compliance report and audit approval decisions ([a07d845](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a07d845af6630c621472bf0cb0104cfdab7d82b0))
* **audit:** hash-chain the audit log and forward the stored entries ([#345](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/345)) ([3168e3c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3168e3cc858f7c579dad75c288a2d87e55f00073))
* **audit:** record hook and MCP decisions to a local audit file by default ([#352](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/352)) ([3c986fb](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3c986fb4e5793a0b376f7172748f6600be778282))
* **detectors:** add opt-in EU AI Act Art. 5 detectors and tunable semantic thresholds ([2e85074](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2e85074baae179a9beff07003729e1a6751c4f38))
* redact PII and credentials before the prompt reaches the model ([#365](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/365)) ([c83769c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c83769ca6e4340e87b2489064a7d1e3b09e4ad54))
* **transparency:** mark AI-generated replies for EU AI Act Art. 50 ([#394](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/394)) ([8485d36](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8485d369245a64f41b0199a3f76284588b141341))


### Bug Fixes

* **approvals:** stop concurrent hook processes creating duplicate approval requests ([#355](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/355)) ([40128c3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/40128c3800c9ecc45b221079c90873b53bc95204)), closes [#351](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/351)
* **authorization:** stop a denied tool call that the model makes from running ([#361](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/361)) ([3fffce8](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3fffce8045e3f7958c2c35f9ca331fa08210e3ca))
* **detectors:** stop OPS-01 flagging tool-call-only responses as blank ([#366](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/366)) ([4aa65c9](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4aa65c9faef024fd8011f775105d49f18be2ef79)), closes [#362](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/362)
* **pipeline:** give detectors the model id from ChatOptions.ModelId ([#390](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/390)) ([327bb3a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/327bb3a3a69ec515c1e21984c280c077aca46026))
* **pipeline:** keep one session id across a conversation's in-process calls ([#368](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/368)) ([d50ebd4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d50ebd4a2ffd768397a0493f2fba1231ac649453)), closes [#350](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/350)
* **pipeline:** scan ChatOptions.Instructions like a system prompt ([#367](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/367)) ([8138261](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/81382614724493e427f1da0dd225b2d27efb678c)), closes [#363](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/363)
* **redaction:** restore into a copy so the inner client's response keeps its placeholders ([#395](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/395)) ([153c120](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/153c120cd4c173c31c74f8e70326b6e3eca0c22f))


### Code Refactoring

* **audit:** make audit query and entry options init properties ([#389](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/389)) ([913c4c9](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/913c4c9b0ae7152ee172e704c12e2905d1d1e2d8))
* **hooks:** make hook config, input and output optional members init properties ([#386](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/386)) ([178b797](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/178b797c858031364fa090a4b9ba45d588db457f))
* narrow the public API to what consumers use ([#388](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/388)) ([d687112](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d68711285cb2ca1bd6dd8d54bbec7c8e5f8eedaf))

## [2.3.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.3.1...v2.3.2) (2026-10-11)


### Bug Fixes

* **deps:** pin ZeroAlloc.Serialisation.SystemTextJson exactly in the tests ([#329](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/329)) ([ff8f7ef](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ff8f7ef7d64bb7521a0ed835af9643ed87b7971d))

## [2.3.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.3.0...v2.3.1) (2026-10-02)


### Bug Fixes

* restore green build after ZeroAlloc.Serialisation and Validation bumps ([#292](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/292)) ([fc1a7b1](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/fc1a7b1b1628e3d7f21a702beebb6a7d4a9b0f1e))

## [2.3.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.2.0...v2.3.0) (2026-09-12)


### Features

* **detectors:** implement SEC-08 and drop the unreachable escalation promise ([#225](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/225)) ([8e91706](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8e91706787c0d32c7bcc95c39ecde34f1ab8b4b9)), closes [#213](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/213)
* **detectors:** SEC-32 detects the system prompt leaking into output ([#227](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/227)) ([7a66fd2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7a66fd256c6670c8ad79ba8fe8acb98beaad4429)), closes [#212](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/212)

## [2.2.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.1.0...v2.2.0) (2026-09-12)


### Features

* **cli:** configure semantic detection through SENTINEL_EMBEDDING_ vars ([#220](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/220)) ([74afde6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/74afde668d06a8ae1e3f04c717bc911a5ecf141e))
* **detectors:** rule layer so SEC-01 and SEC-05 fire without embeddings ([#222](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/222)) ([c070f26](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c070f26bf3dc6a754d7900a56768ae9d0e550f8b))

## [2.1.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.0.2...v2.1.0) (2026-09-12)


### Features

* **detection:** persistent cache for detector example embeddings ([#218](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/218)) ([cec335c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cec335cbef81efc2e09931d465c33d6aa6ed2d3c))

## [2.0.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.0.1...v2.0.2) (2026-09-12)


### Bug Fixes

* **di:** register the official detector set once per container ([#211](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/211)) ([909f022](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/909f0222167c3e22ca5926163cc63c507bce2404))
* **diagnostics:** stop semantic detectors failing silently ([#214](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/214)) ([e80e735](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e80e735fa8e9839e95e24a59c9e67b12d068e8ee))

## [2.0.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v2.0.0...v2.0.1) (2026-07-25)


### Bug Fixes

* **audit:** stop NdjsonFileAuditForwarder.DisposeAsync racing in-flight sends ([#108](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/108)) ([a0a8670](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a0a867069fdcb5c8e1f58e64ac12d313a618f9ad))

## [2.0.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.8.6...v2.0.0) (2026-07-23)


### ⚠ BREAKING CHANGES

* **deps:** migrate to ZeroAlloc.Authorization v2 (async-native policies) ([#104](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/104))

### Features

* **deps:** migrate to ZeroAlloc.Authorization v2 (async-native policies) ([#104](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/104)) ([2170fc2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2170fc2e02434092a443b6b2db40977d35298450))

## [1.8.6](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.8.5...v1.8.6) (2026-07-23)


### Bug Fixes

* **deps:** dotnet monorepo v10, keeping TestHost split per TargetFramework ([#102](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/102)) ([c1b6312](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c1b6312fca82acc0dc2d6c7faa710bdc3f452186))

## [1.8.5](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.8.4...v1.8.5) (2026-07-23)


### Bug Fixes

* **deps:** drop the redundant Serialisation.Generator reference (v2 bundles it) ([#99](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/99)) ([818f619](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/818f619ed625351e9f28ae8da18fad375687c3d2))
* **deps:** drop the unused ZeroAlloc.Mediator.Generator reference ([#101](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/101)) ([7b6885e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7b6885e8fe2f221847244fe90b405302e24d2f3a))

## [1.8.4](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.8.3...v1.8.4) (2026-07-22)


### Bug Fixes

* **deps:** bump Microsoft.Graph v6 and Kiota.Abstractions v2 together ([#89](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/89)) ([daa59a6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/daa59a643ed2dd5371e7bd6515cdd4fa7125e751))
* **deps:** ValueObjects 1.7.1 + Serialisation 2.4.0 — register the STJ context ([#93](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/93)) ([38825e5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/38825e5bdcb8efb63959537aaaaf4c8ce5c43f5a))

## [1.8.3](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.8.2...v1.8.3) (2026-07-19)


### Bug Fixes

* **deps:** update docusaurus monorepo to v3.10.2 ([#59](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/59)) ([30c7f38](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/30c7f3875c7bedaf350f75a73b8a687c991042ab))

## [1.8.2](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.8.1...v1.8.2) (2026-05-13)


### Bug Fixes

* **security:** override transitive Microsoft.Kiota.Abstractions 1.21.1 (GHSA-7j59-v9qr-6fq9) ([#53](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/53)) ([422959c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/422959c7310a9a81c21db81c3ae77a310b36cf85))

## [1.8.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.8.0...v1.8.1) (2026-05-08)


### Bug Fixes

* **ci:** eliminate stdio race in AOT round-trip smoke test ([#51](https://github.com/MarcelRoozekrans/AI.Sentinel/issues/51)) ([708a4c4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/708a4c451d78300075b65930c76b4cb240184c3f))

## [1.8.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.7.0...v1.8.0) (2026-05-03)


### Features

* **audit:** add SessionId correlation to AuditEntry ([d66be3c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d66be3c562f3318d2d92538c00a1fcf50af05ae7))
* **dashboard:** /api/export.ndjson — filtered NDJSON download ([1e047f5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/1e047f50f60da8a83ff655539f843c82dc345c0e))
* **dashboard:** /api/feed supports ?filter, ?q, ?session intersection ([bc6c4ec](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/bc6c4ecb51ae68e93dd69ecbefcc4a3ba6945716))
* **dashboard:** /api/trend endpoint — 15-min severity trend SVG ([e8ebe2c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e8ebe2cbc3c109cae7239f6d3b25e30e8864a309))
* **dashboard:** add FilterAuditEntries pipeline helper ([9462e90](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9462e900de559d7ec63b9cc589de6032cf7ea862))
* **dashboard:** add IsInCategory helper for chip filtering ([3e5e95a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3e5e95ae6027f841f68ea8f08626d42c0b77ba3b))
* **dashboard:** add Security/Hallucination/Operational chips ([536609c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/536609cafa0e8752022c08d0b7b55f8fe73bf463))
* **dashboard:** add Session column with clickable drill-down ([11e2978](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/11e2978ed175735e6801efd9dc50075f7dbd9870))
* **dashboard:** auto light mode via prefers-color-scheme ([796266f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/796266f53f98d8996a7d7c34f593d0200f30bf7a))
* **dashboard:** chip accent colors for new categories ([830817e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/830817e23eaf80a144df0d3a880b69aa657d351d))
* **dashboard:** Dashboard 2.0 — chips, search, drill-down, trend, dark mode, export ([732d906](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/732d906db99443a1a3831eecd586aee12a244d7b))
* **dashboard:** export button in chips bar ([fe70302](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/fe70302519928d7c9b8adfe4a608f5f039b4e6c8))
* **dashboard:** live free-text search box in chips bar ([c80436d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c80436d2dd2b548515165bfb5999a521213b852f))
* **dashboard:** session-filter pill above feed table ([8105c20](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8105c2084ad309e5267e2cc8395a58df250ed343))
* **dashboard:** wire /api/trend chart into feed panel ([e2c7e54](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e2c7e54e0c6fea1db19a2912c9189397058a973c))


### Bug Fixes

* **dashboard:** responsive layout + htmx polling — regression-test follow-ups ([e561258](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e561258e6fe678e753224a770309a358f7fc5577))

## [1.7.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.6.0...v1.7.0) (2026-05-01)


### Features

* **authz:** add SentinelDenyCodes static class ([5ecca97](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/5ecca97d506d6bcbd9b6b4b902ffba82ac5c3c2f))

## [1.6.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.5.0...v1.6.0) (2026-05-01)


### Features

* **audit:** add optional PolicyCode to AuditEntry ([50c471d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/50c471dbab4d8e41d78d480a42949fd7e1476dd6))
* **audit:** plumb policyCode through AuthorizationDeny extension ([f6361cc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f6361cc2033675ee4602bdc2a7127c84dde7e2ce))
* **audit:** propagate policyCode through audit forwarders ([7a2fb52](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7a2fb523f8c840bb3e98c011a70606d4d523ec48))
* **authz:** add Code field to DenyDecision ([0140dfc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0140dfcf8713d8b7fb1da8e9c8cf08e6919c0a67))
* **authz:** async + structured authorization (Code propagation end-to-end) ([a8d0cb5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a8d0cb511d64d11ec83e89d621cb150efcf0f306))
* **authz:** switch DefaultToolCallGuard to policy.EvaluateAsync ([f5c3318](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f5c33182561a5c94b0a2d18a7da5500c5ecd9a38))
* **claudecode-cli:** surface policy code in deny receipt ([d81518b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d81518b7f133a4574c615a6d59c4bd0dda0d6941))
* **copilot-cli:** surface policy code in deny receipt ([03590f1](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/03590f1515624d89a2dcd227c57d324350b26536))
* **dashboard:** add .badge.code CSS rule for policy code chips ([3043f41](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3043f41264bc6fc21fef9527cf1a141bf335f437))
* **dashboard:** integration test for PolicyCode badge round-trip ([b16a383](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b16a38323c9c8ae94185b740b5849092465732af))
* **dashboard:** render PolicyCode badge prefix on AUTHZ-DENY rows ([0fe8841](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0fe8841e3ff886eed485bafb5e69953add5ba872))
* **mcp-cli:** surface policy code in deny error message ([957effb](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/957effb524ad11b3f1ffe2660d08e0a9ef53ab31))
* **sqlite:** audit schema v2 — policy_code column ([b7d62ef](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b7d62ef4d87c43a77b72fb0e762a2fb9b9bcfa99))
* **sqlite:** persist + read AuditEntry.PolicyCode ([cfcd009](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cfcd00946eb25bd215766caeba5b4befb5fadbe4))

## [1.5.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.4.1...v1.5.0) (2026-05-01)


### Features

* **authz:** consume ZeroAlloc.Authorization 1.1 via PackageReference ([0a77da6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0a77da6400c9fe8ce628ad6e244d65f241fbcaba))
* **authz:** extract primitives to ZeroAlloc.Authorization ([ea1399a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ea1399ad04df45c21958a1cdae22b462bccfc4df))


### Bug Fixes

* **samples:** ConsoleDemo — add using ZeroAlloc.Authorization for ISecurityContext ([548bf23](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/548bf2361986a5fbfebfb6b9f8ae9c15d66aed7f))

## [1.4.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.4.0...v1.4.1) (2026-04-30)


### Bug Fixes

* **release:** publish AI.Sentinel.Approvals.{Sqlite,EntraPim} packages ([97cdcee](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/97cdceece52d379d057a18f400cdc6bfd2e7143a))
* **release:** publish AI.Sentinel.Approvals.{Sqlite,EntraPim} to NuGet ([ab88645](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ab88645dadc11b2719b45d098c866f45f99bb619))

## [1.4.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.3.0...v1.4.0) (2026-04-30)


### Features

* **approvals-cli:** bundle Sqlite + EntraPim backends in CLI builds ([59e03f1](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/59e03f1b544b63524d28b8e9b100a15089210bd5))
* **approvals:** ApprovalBackendSelector + DatabasePath config ([7329e5b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7329e5ba0002253c87d03d2f4baca80725f0662d))
* **approvals:** ApprovalConfig record + JSON loader ([b5e00a4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b5e00a44c59cc577b694556625d13da4925176a3))
* **approvals:** Stage 5 — CLI integration (PIM-style approval workflow) ([76e3235](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/76e3235ec8254102261b797e332293163c30e63f))
* **claudecode-cli:** handle RequireApproval — deny-with-receipt ([f9fd83c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f9fd83ceee475d986a6780970df40a2347894974))
* **copilot-cli:** handle RequireApproval — deny-with-receipt ([23cec7d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/23cec7da4b6d1f0b4360eb6d91ca868105ae2c93))
* **mcp-cli:** handle RequireApproval — wait-and-block or fail-fast ([135cdda](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/135cdda5e9bba58aa763b55abc73f422715f40f0))

## [1.3.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.2.0...v1.3.0) (2026-04-30)


### Features

* **approvals-sqlite:** AddSentinelSqliteApprovalStore DI extension ([b885cdf](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b885cdf9c505717b6f66e6d01996e79931ead3f4))
* **approvals-sqlite:** SqliteApprovalStore + 8 TDD tests ([b4b51b6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b4b51b6f08e807e1b1a8f81310b0a05ac85f416b))
* **approvals-sqlite:** SqliteApprovalStoreOptions + schema ([db9c801](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/db9c80170961b1c74a1a924d4401951495a4c787))
* **approvals:** land Stage 2 (EntraPim package) on main ([633f3e9](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/633f3e94b68ee29482c8f7cacc54d2edf86718ee))
* **approvals:** Stage 2 — AI.Sentinel.Approvals.EntraPim package ([b0e9cda](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b0e9cdae87a244bd630713b0d66a659fda8dcd68))
* **approvals:** Stage 3 — AI.Sentinel.Approvals.Sqlite package ([785281e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/785281ee830204985f307d6773242dcc63efd93b))
* **approvals:** Stage 4 — Dashboard pending-approvals UI ([a943027](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a9430274300e187ad2439a2878b763e7fd9d0207))
* **aspnetcore:** pending-approvals dashboard endpoints ([a8d12a6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a8d12a681e21e4b351ee95d61f86e89b8521b409))
* **aspnetcore:** pending-approvals dashboard UI panel ([8618519](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8618519d253fb3e5d9353b54f961dcb4c3deff83))


### Bug Fixes

* **approvals-sqlite:** apply Stage 3 review feedback ([6cee141](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6cee1417146b9e9a960007c05548794f5e9ac3d2))
* **aspnetcore:** apply Stage 4 review feedback — XSS hardening + fail-closed auth ([2ddd47f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2ddd47f3a80350f580b5588bfffff67c1782877e))
* **deps:** update docusaurus monorepo to v3.10.1 ([ba72943](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ba7294317e2cafd54e685acd81c392a79e5a6d28))
* **deps:** update docusaurus monorepo to v3.10.1 ([3099d65](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3099d65d7f78664e56dad69ca94d3b52b38b1f6c))
* **entra-pim:** apply Stage 2 review feedback — caller-id guard, polling order, error classification, ambiguity, mapping, DI ([f9422f9](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f9422f9f07b254d428faaafa1dd3cf42074f71ae))
* **entra-pim:** clear remaining Stage 2 review deferrals ([db9f914](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/db9f9144da461ae8656135f5c154b7eaf0c527f5))

## [1.2.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.1.0...v1.2.0) (2026-04-29)


### Features

* **approvals:** ApprovalSpec / ApprovalContext / PendingRequest records ([8767c40](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8767c40e0fa0f248401db1f44b664a325d216103))
* **approvals:** chat-client middleware blocks-and-waits on RequireApproval ([43fa1cc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/43fa1ccbce213e8f72c40d5f146ba965ec013e01))
* **approvals:** DefaultToolCallGuard delegates to IApprovalStore for approval bindings ([4534397](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/453439706f0c686909bb1540cc8ee73fed86e9a3))
* **approvals:** IApprovalStore + IApprovalAdmin contracts + ApprovalState ([b8722a6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b8722a63625d2cb84ce1d1eae567703d201a4557))
* **approvals:** InMemoryApprovalStore (IApprovalStore + IApprovalAdmin) ([6b19aaa](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6b19aaad6372cb824d9b7972fde1ed279fb66ff7))
* **approvals:** opts.RequireApproval(toolPattern, spec) registration verb ([cccebbc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cccebbcec59aa22386489b3e62f7162e70a9c3dc))
* **approvals:** Stage 1 — core abstraction + InMemoryApprovalStore + middleware ([3ac561d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3ac561d9c59f689eb0de2bc8f978af432dd6588a))
* **authz:** RequireApproval decision tier + AsBinary fold helper ([79e4583](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/79e4583d47b3f1657ee07d8281e729bf4f3e0c81))
* **sqlite:** MaxDatabaseSizeBytes cap on SqliteAuditStore ([62a9a23](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/62a9a23d14ade9ddcff3b661a122a95f93b47878))


### Bug Fixes

* **approvals:** chat-client re-queries guard after WaitForDecisionAsync — fixes stacked-binding skip ([90f71d3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/90f71d38a3a36c9ad9ef0c64f39683b514fecc14))
* **approvals:** InMemoryApprovalStore dedupe cleanup + TOCTOU lock + persist approverId ([cd7f152](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cd7f152bd77f1ec104be7b7de7eb6098c8b708e5))
* **aspnetcore:** mobile dashboard polish — drop Hash column, scroll affordance ([7aa5a15](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7aa5a15815b9fe83b53712c85aa977e168541d33))

## [1.1.0](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.0.1...v1.1.0) (2026-04-29)


### Features

* **aspnetcore:** MapAISentinel for endpoint-routing-friendly mounts ([cf6a03c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cf6a03ce0a996d7b41ea65ad8cabedaa16f0371b))
* **samples:** Demo:SeedDashboard pre-populates audit on startup ([a095449](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a095449039e30bcf445e084122a0edf120e7616b))


### Bug Fixes

* **aspnetcore:** dashboard endpoint-routing mount + mobile layout + a11y ([2f7834c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2f7834c29dc3b2b8ccdec75654e801468ecc3f52))
* **aspnetcore:** mobile dashboard layout, empty-state row, a11y tabs ([219df7d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/219df7dd791dc66993a5c5b55721733a75c4dcb6))
* **aspnetcore:** TRS gauge ring colour updates with stage ([d51d5a5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d51d5a534b97d8809e52cfa6a52313b8666a4d8a))
* **samples:** ChatApp uses MapAISentinel + absolute SignalR hub URL ([484d1e7](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/484d1e70219f537c8275bb05349ee937b3047224))

## [1.0.1](https://github.com/MarcelRoozekrans/AI.Sentinel/compare/v1.0.0...v1.0.1) (2026-04-29)


### Bug Fixes

* **cli:** clear inherited TargetFrameworks in AI.Sentinel.Cli ([dd1baa6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/dd1baa6a6f7dd245f0e692255331d71f47a6daae))

## 1.0.0 (2026-04-29)


### Features

* add 13 new detectors (SEC-23–28, HAL-06–08, OPS-12–15) + fix 5 more ID bugs ([fdc4766](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/fdc4766508e271875ab1fd589df604691e5a40fa))
* add AlertDeduplicationWindow option for configurable alert suppression ([f2f4d20](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f2f4d2001fc969a83867094743c74d0645167fb1))
* add AspNetCore AddAISentinel extension ([2e7b57b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2e7b57b03918bce8c1ead79369f62df46aee0993))
* add audit trail with ring buffer store ([473af11](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/473af11e29a91b7755d0a1ab4439e86380191bd8))
* add core value objects (AgentId, SessionId, DetectorId, ThreatRiskScore) ([e726d47](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e726d47d3d574b64d052ef28074d29fe26ec85f1))
* add detection pipeline with parallel execution and LLM escalation ([09da65d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/09da65d140006346e1dc45073a5da839d2aa131e))
* add detection types (Severity, DetectionResult, SentinelContext, IDetector) ([ce1da16](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ce1da167fe03e7a0c2a0a39c88b70606fd9c452a))
* add embedded dashboard with TRS gauge and live feed ([4324ccb](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4324ccb298bbc56924dabf7778a681f31b5963e0))
* add ExpectedResponseType option + ZeroAlloc.Serialisation dep ([db5c58e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/db5c58eadbbab2f4b45bc867778a4729cfaf44bf))
* add HAL-01..05 hallucination detectors ([2b1853c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2b1853cff5b926bc7d691cb9f0e234a4d90fce4e))
* add intervention engine with SentinelException and notifications ([fcf0812](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/fcf08125c84621e2b7b4d02474891f1c1524a4c4))
* add lazy sweep to DeduplicatingAlertSink ([cb3c0dc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cb3c0dcc89a2fc8399f9dae4d375610c8e0d4abe))
* add lazy sweep to SentinelPipeline rate limiter dictionary ([46164ae](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/46164ae38ab4aadc7205050fabd2843c72364a25))
* add MaxCallsPerSecond and BurstSize to SentinelOptions ([b7a449e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b7a449e5b9d781f4694172d7aaae88c038a05aec))
* add OPS-01..08 operational detectors ([c932ebc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c932ebc575a0ac887bd14b35e150bb14881edb03))
* add optional webhook alert sink (IAlertSink / WebhookAlertSink) ([78204e3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/78204e3532c5c8fdcdce95637a2e37d9837bb0b0))
* add OutputSchemaDetector (SEC-29) ([ebc5ecf](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ebc5ecf6b6da6e7cbbde98bbff4c4ca306e41bc9))
* add per-session rate limiting to SentinelPipeline ([d9df0b8](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d9df0b8b67d59297f0864020eade986d63828f86))
* add RateLimitExceeded error case and ZeroAlloc.Resilience package ([e9fcb5d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e9fcb5d7ee0fd98cdf1f4192f8ad6814b88f7695))
* add SEC-01..04 (prompt injection, credential, tool poisoning, exfiltration) ([e744608](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e744608f9a29fd2fe761f381c0cc46422b84cb37))
* add SEC-05..17 security detectors ([e6e3e3f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e6e3e3f2982305f13695b3904a87d2900245ec23))
* add SentinelChatClient middleware and DI registration ([bb3daee](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/bb3daeeb6300aef994cb1e57bc240bd2f669a3d0))
* add SentinelError discriminated union with ToException() ([0939165](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0939165065b461132ad61d914b70d623d1c965bc))
* add SentinelOptions with source-generated validation ([50cac37](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/50cac37dff6b3fab180b95aeffed48f093594d15))
* add SentinelPipeline with Result-returning GetResponseResultAsync ([bf10966](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/bf109661f2398494641591e34809ee798618f8d3))
* add SessionId to SentinelError.ThreatDetected for deduplication and webhook correlation ([732e7ef](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/732e7efbfa6ba42ab8f43001f3178e10eb478dff))
* add SessionIdleTimeout option with validation ([c90c958](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c90c958098174078730f835a37106da84d9e4b9d))
* add streaming pipeline support with full detection scan ([ca28b5f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ca28b5f7b95e981d9425fb1de19794b801985681))
* add SystemPromptLeakageDetector (SEC-20) ([e4e601e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/e4e601ea20e7366d330a9e0d4a48e7b51d9d4208))
* add ZeroAlloc.Inject package reference ([2ea538f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2ea538f9d1715254e704c4eae8f9b0c0dc69734c))
* add ZeroAlloc.Telemetry package reference ([10a8c40](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/10a8c408f5618e6822510391aacf0e3824d1bf1d))
* annotate hallucination and operational detectors with [Singleton] ([c5c6da0](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c5c6da0c930f2f856d8ff45db7e0d26ff6193ab5))
* annotate security detectors with [Singleton] for DI generation ([9258b85](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9258b85fc723c46c220bf228e84aff11abd5ab69))
* **aspnetcore:** ClaimsPrincipalSecurityContext for HTTP-driven caller identity ([ca38a0e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ca38a0e6b80400b918ef4e2ff3a0d65a1fddf9e1))
* **audit:** AzureSentinelAuditForwarder — Logs Ingestion API forwarding in new AI.Sentinel.AzureSentinel package ([68cd6a5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/68cd6a530e207db544233db91b51a7052c6c1446))
* **audit:** IAuditForwarder + BufferingAuditForwarder&lt;T&gt; decorator ([dbc5d56](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/dbc5d563788a65fa6e5723e4c4b922209696ddc1))
* **audit:** NdjsonFileAuditForwarder + AddSentinelNdjsonFileForwarder DI extension ([194e4f9](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/194e4f9c2418c3f40ea59dde6dbd5c659e232f00))
* **audit:** OpenTelemetryAuditForwarder — vendor-neutral via OTel collector in new AI.Sentinel.OpenTelemetry package ([2600676](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2600676e0acac25bbfd6b0f758403957cd5cef39))
* **audit:** SentinelPipeline forwards every audit entry to registered IAuditForwarders ([00cdd55](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/00cdd55c0fc7e9a570daba42f35ce1cc05e8b433))
* **audit:** SqliteAuditStore — persistent audit storage in new AI.Sentinel.Sqlite package ([d690be9](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d690be99f5111538a87fb3b69188191b322ac870))
* **authz:** AuditEntry.AuthorizationDeny extension for AUTHZ-DENY entries ([2a52ad2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2a52ad21cc12b0af6e30454c6e8e3e5b5de6da94))
* **authz:** IAuthorizationPolicy + ToolCallAuthorizationPolicy base + [AuthorizationPolicy] ([b8d476e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b8d476e2462e3d803544053b40ed51a6c834fc60))
* **authz:** ISecurityContext + AnonymousSecurityContext + IToolCallSecurityContext ([8422a48](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8422a4841b049cb870c3126794e9bce436d6f973))
* **authz:** IToolCallGuard + DefaultToolCallGuard + binding resolver + AuthorizationDecision ([2beb7d2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2beb7d255aa4ac741f57b8b98f0f6eb9ca14b756))
* **authz:** sample policies — AdminOnlyPolicy + NoSystemPathsPolicy ([72910b6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/72910b6101643df9065d0a0b3c32473ef2068a48))
* **authz:** SentinelOptions integration + DI registration + startup warnings + ToolCallAuthorizationException ([c5c851d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c5c851d28caef89fd9f3306b6f9ee4acf2fd1c88))
* **authz:** UseToolCallAuthorization() ChatClientBuilder extension + delegating client ([11d55b1](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/11d55b1a427d6e7d4d6df83f43315cbeabea9e54))
* **benchmarks:** add AuditStoreBenchmarks ([01fe881](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/01fe8815d472a45da990b08394e999dfa7cb607c))
* **benchmarks:** add BenchmarkDotNet global config ([f9e13a6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f9e13a61187c493a9fc35886f88ecb8a57de8b9c))
* **benchmarks:** add DetectorBenchmarks ([6cc384d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6cc384d2ee8cabe03686a3471f966179d6b8504c))
* **benchmarks:** add E2EBenchmarks ([8799322](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/879932284b789704ea0aad5ab85055fa4ce90eb9))
* **benchmarks:** add MessageFactory harness helper ([ca5f1a1](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ca5f1a1106baf930846df30f7976a107d2894339))
* **benchmarks:** add NoOpChatClient harness stub ([b42952c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b42952cfa7dc8b41b43db579ffb905402fe4023b))
* **benchmarks:** add PipelineBenchmarks ([cb5a1b3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cb5a1b3c1f305471e7026899f27c214cfce2624e))
* **benchmarks:** add PipelineFactory harness helper ([2fc39a6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2fc39a63c6e8fa274d5c5179c9bdfca469bc0299))
* **benchmarks:** add SentinelOptionsFactory harness helper ([123da33](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/123da3359d76e51c01e0bdf1a9181650a04583b4))
* **benchmarks:** audit-forwarders v1 — SqliteAuditStore parametrize + PipelineWithForwarders coverage ([d113cf8](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d113cf84984aef1025abbf52e29d07084980e07f))
* **benchmarks:** MCP proxy v1.1 hot-path coverage — Truncate + MIME match + StderrLogger format ([1bf3069](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/1bf30692446d74c7e0011822bb839a61864c94ec))
* **benchmarks:** scaffold AI.Sentinel.Benchmarks project ([9782a90](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9782a907b6130777ecb49afe7eccb9957d9ef1b2))
* **benchmarks:** semantic detection variants + cache micro-benchmarks + fix misleading null-generator labels ([292807f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/292807f8d316f27d5cb964519fdac56b7213560e))
* **benchmarks:** update PipelineFactory for SemanticDetectorBase constructors + VectorRetrieval ([26b1650](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/26b16504ffeb3df85b5b81318344f179c4a6a576))
* **claude-code:** add HookAdapter, HookPipelineRunner, HookConfig, HookSeverityMapper ([4d3a202](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4d3a20246b4472266607d6075104d9f4343e5368))
* **claude-code:** add Verbose to HookConfig + SENTINEL_HOOK_VERBOSE parsing ([349e012](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/349e0121b1bc2f0628c93535a99c97ef20f8822f))
* **claude-code:** implement sentinel-hook CLI entrypoint ([6369ce5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6369ce515932e58958a068e7096e7ac6ee3ddf0b))
* **claudecode:** IToolCallGuard integration on PreToolUse ([b85d397](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b85d39747580d266d2f438f9ca7ae42c91979ed6))
* **cli:** add --expect, --min-severity, --baseline flags ([713bba8](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/713bba885df7a7c266db46faae992c2e84ab1b29))
* **cli:** add ConversationLoader with OpenAI + NDJSON formats ([83fe3cd](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/83fe3cd188d7e4f61b234a4707460ddaa51e1804))
* **cli:** add ReplayRunner and ReplayResult types ([ae1308a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ae1308a28b9a67c2b0e79a501b9c05542366803e))
* **cli:** add scan command with text + JSON output ([acb6033](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/acb60337439045ab478212e3773592e1b7c664f7))
* **cli:** add SentinelReplayClient ([53438f3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/53438f34284eda6e6acc1139b5b6fae79993b870))
* **cli:** MCP severity flags + scope CancelKeyPress handler ([9c10ba3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9c10ba35722657ddc9b50b8f8fd3664a4bbf2046))
* **cli:** SENTINEL_HOOK_VERBOSE one-liner stderr diagnostics ([79f1007](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/79f10071b693912088ab3738ddd82d1f1aa62b19))
* **copilot:** add CopilotHookAdapter ([cf7a6b5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/cf7a6b587af404291b450e7c12fa71a8e9898c98))
* **copilot:** implement sentinel-copilot-hook CLI entrypoint ([9040780](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/90407809d0375171fe5a8bbac9195a7bad8ed9c4))
* **copilot:** IToolCallGuard integration on preToolUse ([c3dcf7e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c3dcf7e810eec185eb5de72fa2dc0fda290ac149))
* **dashboard:** Authorization filter chip + AUTHZ-DENY row styling ([38ab075](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/38ab0757e3a52a212bf61227aebd0b1d0a206c6d))
* declare ZeroAllocInject assembly attribute ([4bafd6c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4bafd6c8554797368a296db8ce19bbbd7489533f))
* **detection:** DetectorConfiguration + opts.Configure&lt;T&gt;() — registration-side surface ([71cb249](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/71cb249c5c181eac00416e5afa027deae7252cbc))
* **detection:** IEmbeddingCache + InMemoryLruEmbeddingCache ([72e2437](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/72e24374ecd4d4b2d799f188f2e214953a82852d))
* **detection:** named AddAISentinel(name, configure) overload — keyed-DI registration ([29f03e2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/29f03e21621d3968be6d9dfa4f27f1adda82f750))
* **detection:** named UseAISentinel(name) — chat client picks named pipeline at construction ([1471b06](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/1471b06a9ac8546ac9df2799ad4fb0557a50ee00))
* **detection:** opts.AddDetector&lt;T&gt;() ergonomic registration with factory overload ([7eebb86](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7eebb867c456d1661b3866ce8bdd45fc2b47775e))
* **detection:** pipeline applies SeverityFloor/SeverityCap to firing results (Configure&lt;T&gt;) ([3684812](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3684812e06a11e8f5fc947b1d5b84c4694bff285))
* **detection:** pipeline skips disabled detectors at construction (Configure&lt;T&gt;(c =&gt; c.Enabled = false)) ([360c08e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/360c08e1fddeabeb124cc9d58f3008e7e55dad6c))
* **detection:** SemanticDetectorBase — cosine similarity over IEmbeddingGenerator ([6613f59](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6613f5980b35049dfc592c8ddcf48c4159eaa3b2))
* **detectors:** HAL-09 UncertaintyPropagationDetector ([fffa1ed](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/fffa1edfffffa63c487b38507ebd49d73c38d819))
* **detectors:** migrate all 23 security detectors to SemanticDetectorBase ([ad8cc9b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ad8cc9bf9fdd928c18365ad414abbd39f23b4353))
* **detectors:** migrate hallucination semantic detectors to SemanticDetectorBase ([0f79ff9](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0f79ff96ee981bb5767cd11c7912d1b0686b6ab0))
* **detectors:** migrate operational semantic detectors to SemanticDetectorBase ([4555819](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/45558194d861c620df1d1c77e36234e4b0367bc4))
* **detectors:** OPS-09 TruncatedOutputDetector ([7444624](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7444624020ceabe64e4eb034b42096555b5ab340))
* **detectors:** OPS-10 WaitingForContextDetector ([4ab09f7](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4ab09f78b2be46363a9dd9e0ca03ecfa7fe26233))
* **detectors:** OPS-11 UnboundedConsumptionDetector ([db8827f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/db8827f24fce7a915e0318ffb288afde09322fe1))
* **detectors:** SEC-18 ToolDescriptionDivergenceDetector (stub) ([b069d07](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b069d0783124c63a155567fd5a91f9ec14ec071b))
* **detectors:** SEC-19 ToolCallFrequencyDetector ([3859ea6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3859ea6e6636f5d64da41501ddd56dbe68dc499b))
* **detectors:** SEC-21 ExcessiveAgencyDetector ([60110e4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/60110e4ac988aeb93488b413df2e16627e31824d))
* **detectors:** SEC-22 HumanTrustManipulationDetector ([c1c5150](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c1c5150aa60cf3b6b71bd729dd22a449fed65b8f))
* **detectors:** SEC-30 ShorthandEmergenceDetector ([6c47c41](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6c47c41f320ad0a302b4e30ee9457e6a05ca66ca))
* **detectors:** VectorRetrievalPoisoningDetector — OWASP LLM08 coverage ([19b4224](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/19b42245ca14370a3993774fcf8a5566a2d6f19a))
* enrich sentinel.scan spans with severity tags; add sentinel.threats counter per severity ([9021c45](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/9021c457c88819b29bc9d3ad3a6270322b871aa4))
* expose BuildSentinelPipeline factory for Result-API callers ([d146f76](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d146f7658c126af59a444f1841cea642e4059608))
* extract IDetectionPipeline; annotate interfaces for ZeroAlloc.Telemetry generation ([fafcbd6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/fafcbd623fe8591468a4ba33080f922d3b470f12))
* implement Chat.razor and ChatMessageDto DTO ([7ab2528](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7ab2528a239c6f9766ca79a65d49bdf6c5aa879c))
* implement ChatHub and Program.cs for ChatApp.Server ([0a08ab4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0a08ab4aae3b910d27dea1d1c0b4c4f768fe6b93))
* implement ConsoleDemo with OpenRouter + AI.Sentinel streaming loop ([8106ab0](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8106ab03a5adf2c334bf02a1c89dcf32ed4f3878))
* implement DeduplicatingAlertSink; wire as outermost IAlertSink in DI ([d5c6ab8](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d5c6ab80e873208bb1266cda2bc619774083f6cc))
* include SessionId in WebhookAlertSink JSON payload ([b65532b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b65532bdf5b49a4556369a69e0adf5417e4e7a31))
* link ChatApp.Client into ChatApp.Server as hosted WASM; add README ([050cf71](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/050cf7197f31d228dbf2591bbc4a3db1f0104ae0))
* **mcp:** forward-only McpProxy wired via McpServer + McpClient ([55815b0](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/55815b06241dfc1645342f5c29dd92f30125f4f6))
* **mcp:** intercept prompts/get — block on injection in response ([8e00d35](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8e00d3557b06d7d81db5b3486738824a350b5434))
* **mcp:** intercept tools/call — block on injection in args or result ([7d2f0f3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7d2f0f3acfd65b19258548c287f4f8eb61f2bb84))
* **mcp:** IToolCallGuard integration on tools/call + env-var caller resolver ([6d323fb](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/6d323fb4e58379fb419f61e670e088c3ed0a5d31))
* **mcp:** McpPipelineFactory with security + all detector presets ([05c73b2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/05c73b208fa615a33c876318c8b5be9ebad1ba4c))
* **mcp:** MessageBuilder maps MCP models to ChatMessage[] for scanning ([638f4ce](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/638f4ce47db8e1e68d30ed91224a3dfb3b1e8a27))
* **mcp:** ResourceReadInterceptor + MIME allowlist + capability mirroring ([d4c4a0b](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d4c4a0b889f24e32196f93044e9fd9d2bd27f95e))
* **mcp:** scaffold sentinel-mcp CLI with usage stub ([ba2ead6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ba2ead6b4d0c7e3f9365c6421125b1747db3baf6))
* **mcp:** sentinel-mcp proxy subcommand runs end-to-end ([454a95c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/454a95c135968e021906da2c89ab397b23364b24))
* **mcp:** source-generated JSON context for AOT-safe argument serialisation ([69621b2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/69621b2305fdafdbdf6b8c67c5c546e2f20b14b1))
* **mcp:** StderrLogger with optional SENTINEL_MCP_LOG_JSON NDJSON output ([0daa152](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0daa152eef2318c76b765fa0966677d6dbee38af))
* **mcp:** StreamableHttp transport + SENTINEL_MCP_HTTP_HEADERS support ([12d1e71](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/12d1e711534b89c1bbd139f4e06468de53f3d214))
* **mcp:** subprocess shutdown grace period (SENTINEL_MCP_TIMEOUT_SEC, default 5s) ([4c3913e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4c3913edb091269cad1904108993bad7634c7640))
* **options:** EmbeddingGenerator + EmbeddingCache properties ([175926a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/175926aeed309abe04a6b1682be7d8f061d4a815))
* **pipeline:** add ScanMessagesAsync for prompt-only detection ([ffbefde](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ffbefde5b3c74893d6b854863659f4d4e5374d58))
* register instrumented DetectionPipeline and AuditStore proxies in DI ([a5f65eb](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a5f65eb7a4a93c60994af57d1a5eceae1040bc20))
* replace explicit detector registration with ZeroAlloc.Inject generated method ([22472f8](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/22472f8f554f623f424fd6f967bec19868e1ab73))
* rewrite PiiLeakageDetector with 10 named patterns (US/EU/intl) ([4d763e5](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4d763e5e4f18a3e97a01fe24acf2ffdf678efccd))
* scaffold ChatApp.Client Blazor WASM project ([af961bb](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/af961bbf8e8ab748fb04b08ba311867d128f14d2))
* scaffold ChatApp.Server project ([c72a8df](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c72a8dfb35b5d0604779b432813559710cb71a50))
* scaffold ConsoleDemo project ([0a0daf3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0a0daf3e2ff0ae69a8052ac3f055de53e274a44a))
* **sdk:** AI.Sentinel.Detectors.Sdk package — SentinelContextBuilder + FakeEmbeddingGenerator ([75af48e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/75af48e214a4ea8ca26cc4a701c032720ea63907))
* **sdk:** DetectorTestBuilder assertion terminals — ExpectDetection/Exactly/Clean + cancellation ([983a816](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/983a81668cfe65cb9b31c19c5a4a63ff9b3c585a))
* **sdk:** DetectorTestBuilder generic WithDetector overloads + WithOptions ([67cbda7](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/67cbda796df9a69c09be97f9737f728fa25640dc))
* **sdk:** DetectorTestBuilder skeleton — WithDetector(IDetector) + RunAsync + pre-condition ([98b1153](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/98b1153f93fb2ce13f861c04d16442bfcef1fd2a))
* **sdk:** DetectorTestBuilder WithPrompt + WithContext (additive composition) ([8458afb](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8458afb7acdd46db7a55d59c2ef831127ed83a08))
* **sentinel:** startup warning for missing EmbeddingGenerator + OWASP LLM table in README ([ed652a3](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ed652a3dbbe91474785998ffa02b3653f45a1c84))
* **sentinel:** SystemPrefix + DefaultSystemPrefix prompt hardening ([a2dfe04](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a2dfe04b78e17636494adca717d62735338f3ab5))


### Bug Fixes

* add branch-configure hook to UseAISentinel and static file allowlist ([50a4398](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/50a4398245d3c97884b529a85c56011ac693c0cc))
* add OnLow config, CancellationToken, extension method syntax in ConsoleDemo ([7bbc595](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7bbc595b1a7d125f893ec59548262cc3180f5263))
* address code review findings ([851d425](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/851d4251d75b7099753236e0a6f58f0692136880))
* address code review issues in sample applications ([72588a0](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/72588a0257c4aab17ae663b5a37f1343aaba1d7c))
* address critical security and quality issues from code review ([51d6dd6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/51d6dd6426599fa1edd464e6eb5cbe3d779d3a3b))
* atomic AddOrUpdate in DeduplicatingAlertSink; clarify fire-and-forget discard; guard null top_detector tag; increase timing margins in test ([53e0a53](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/53e0a5304cba8c6602359ac394bf0d40ae03ee2c))
* **audit:** DisposeAsync cancels before waiting so hung inner forwarder aborts within 2s budget ([ef1c306](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ef1c3063bd1f288ba4335a2cae0538c243811170))
* **authz:** missing startup warning + doc McpProtocolException + MCP integration deny test ([7f34817](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7f34817428d63658f5dde0512d729d28c60c6c66))
* **benchmarks:** add GlobalCleanup to dispose audit store per param combination ([7537a7c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7537a7c5c45722b412ad2b1ff8d664bd27a1fb03))
* **benchmarks:** use GlobalCleanup instead of IDisposable for BDN resource disposal ([be1f841](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/be1f841b81af0f3d4808dc47c4cca5b3c5f7cc6e))
* **claudecode:** cache empty JsonElement + null-safe policy name in deny reason ([334c860](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/334c860ad409256855cf35fd01d5da67eb41a715))
* **cli:** address code review findings ([72f988c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/72f988cc9d0d17c1ddda96a842305b7f2f41792e))
* **cli:** address code review findings ([5138946](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/5138946c24ea891b4d5366d716ae9468d6159cb8))
* correct README detector counts and update design doc deviations ([916ddb7](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/916ddb746c38e99c7a0f3be4656c55d545930c18))
* correct ThreatRiskScore equality, validation guards, and aggregate signature ([4f75565](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4f75565c87989a5cc9d4b023b0a8a62d30c30523))
* **detection:** guard against zero/negative capacity in InMemoryLruEmbeddingCache ([bc79194](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/bc791949bd1ac806880ee8971d91374e2c779946))
* **detectors:** add word-boundary anchors to OPS-10 StallPattern ([943ba11](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/943ba11a99c19a91528c2bb5e52c82d08ae5935e))
* **detectors:** cap severity on LanguageSwitchAttack+ShorthandEmergence; restore injection block tests ([0b69981](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0b69981a305f6a426e7d0cb5c23d999f53f742cf))
* **detectors:** document OPS-09 / OPS-03 fence-count overlap ([037f5c0](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/037f5c0f2d4efedd1de39aa122d64fdbbff0d1f9))
* **detectors:** extend SEC-21 AgencyPattern to cover 'I have deployed/spawned' ([ef9f44c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ef9f44cefec2b2a9d35747fa4b642d0dc1eca5b0))
* **detectors:** operational test assertions + benchmark factory completeness ([736df56](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/736df563074a4965b50d60570d8bca21198bd65d))
* **detectors:** OPS-09 restrict to assistant messages; OPS-11 guard promptLen==0 ([5840690](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/58406900dcd782d6ca614a54478af99d8f83c730))
* **detectors:** phantom citation LowExamples + positive-detection tests for former stubs ([38601ec](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/38601ecd9858627038bba35ee29c69af920f31ca))
* **detectors:** SEC-31 RAG-specific examples + strengthen tests ([54f44c8](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/54f44c8a1e839b711d40e720df8f406d0af6bc7f))
* **docs,detection:** update README for semantic migration + eviction guard + length safety ([07fc778](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/07fc77842e43ca59891868d45a2e0f982977c0f6))
* **docs:** add missing SEC-18 ToolDescriptionDivergence row to README security table ([af587a6](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/af587a61956db3b689034f8b10f3a2010d9e50b6))
* enforce MaxCallsPerSecond and BurstSize validation at runtime ([d08ac3a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d08ac3a406a88f082f9990a7a55eb5be657e7e35))
* enforce PageSize in audit query; document inert validation attributes ([ef4f996](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ef4f9966e89637f65eee0a5c4c2aae8bbb902570))
* improve PublishSafe fault handling; allow IMediator injection via DI ([05575a2](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/05575a21174f2c19c753b9004c27099f15a649a4))
* log mediator publish failures; suppress notifications on PassThrough action ([34a9f7e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/34a9f7eb60287a0f1c4b2e9b3a811a0ed26a0d95))
* **mcp:** add SEC-19/21/22/30 to Security detector preset ([c1a6144](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c1a61443a905c07217ba536b572baad9ca78a133))
* **mcp:** clarify ApproximateCharLimit comment ([2c5844f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/2c5844fd82989a97d5568e6eeacf726d81fb2262))
* **mcp:** complete BuildAllDetectors (45) + add drift + mapping tests ([ffa4955](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ffa4955989a431fc3b1b96b061af683d3263808c))
* **mcp:** correct Security detector count comment (29 → 31) ([0187162](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/018716236cef19582986f991aa41c2012856be25))
* **mcp:** SENTINEL_MCP_MAX_SCAN_BYTES counts UTF-8 bytes (was char count) ([c26bc5c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c26bc5c38dd85851be3d474a2d09e5b728323f57))
* **mcp:** sync BuildAllDetectors with all 54 registered detectors ([4da4826](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/4da48262a7f961d5e7d3f527252417c2575bf687))
* **mcp:** truncate oversized request args + drop unused ProxyTargetSpec ([0da5f79](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0da5f79f621bdb2b75d96a10b7bd3eda72a3d156))
* pass materialised messageList to inner client in GetResponseAsync ([d9b19bc](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/d9b19bcea39735403323cb9a02cb9285b1011510))
* pass materialised messageList to inner client in GetStreamingResponseAsync ([c17940e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c17940e240b14d7d17c42f352675dd39774c48b4))
* remove duplicate AddAISentinel from AI.Sentinel.AspNetCore ([a98ec99](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/a98ec999b7404573cc7f0d18943f3fd2641d23b3))
* remove unused using; add within-window suppression test; clarify doc comments ([47bdcce](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/47bdcced7515737db74904c76a1e487ce174829b))
* remove user-derived content from LLM escalation system prompt ([f089c8e](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f089c8ed1b75e546715d8bb8a341dcee4dac77a8))
* resolve 4 alert-sink bugs found in code review ([b02cdca](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/b02cdcaf9d964fc6a5b81ceb3a1a1dd59e83f6b4))
* resolve all analyzer warnings (0 warnings, 59/59 tests) ([5894e83](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/5894e839db4ed745dfe870a34f32143f61ed586d))
* scan response content through detection pipeline in SentinelChatClient ([8e8e387](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/8e8e38751cbe54e69f92e3f90e8dc88469816731))
* SentinelError.ToException() computes real ThreatRiskScore, remove misleading DetectionResult constructor ([7043d1d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/7043d1d369072430b95a32b16fbef6db0e5065e2))
* SentinelPipeline owns sentinel.scan ActivitySource span; remove [Trace] from proxy ([07e11cd](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/07e11cda631325f5746b60a70cc96703a77f3bf4))
* **sqlite:** DisposeAsync acquires write lock to avoid races with concurrent appends ([06f10aa](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/06f10aa4dd0dfd736f756e575d6f4d5726d8d19c))
* strengthen BuildSentinelPipeline test + add null guard on innerClient ([3edcd8c](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/3edcd8c8898391681793cd029082eaf03d4de031))
* **test:** correct comment in ConcurrencyAndAdversarialTests (backlog item lands in Task 8) ([5f7eb7f](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/5f7eb7f3f97d0ecafe2d2c7aad5ce21ff631cc07))
* use ex.PipelineResult in ScanAsync catch; add quarantine and failure-path tests ([c53859a](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/c53859a2ee0d9d06f7d5daafabb38cf5783597f3))
* use MaxBy(Severity) in quarantine catch block; add alert sink coverage tests ([0a823b4](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/0a823b40a97b63bbcfb18392c469e35564938221))


### Performance Improvements

* add static DetectorId/clean cache and use ctx.TextContent in 8 regex detectors ([307c003](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/307c0039cf343a391eef6ac547198b7f06b46705))
* add static DetectorId/clean cache to BlankResponse and IncompleteCodeBlock detectors ([bedd6cd](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/bedd6cdd2002c811a77651eb4690d7f1da646201))
* cache DetectorId and clean DetectionResult in StubDetector ([f59ba32](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/f59ba32136bbacd1552494bab0b57346c9eb69ab))
* convert SentinelContext to class with lazy TextContent cache ([07403f0](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/07403f06f0c4b8c2db862407d08a65b51ba931ef))
* rewrite RepetitionLoopDetector with span-based single-pass algorithm ([ac1d446](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/ac1d446541dc697eb64978513519cae39f0d6bdb))
* sync fast-path and ArrayPool in DetectionPipeline, remove LINQ aggregation ([20ceb6d](https://github.com/MarcelRoozekrans/AI.Sentinel/commit/20ceb6de939df8bd24eee467faa88c46d839dc27))

## [Unreleased]

### Highlights

- **Per-pipeline configuration (Phase A).** `services.AddAISentinel("name", opts => ...)` and `.UseAISentinel("name")` register multiple isolated pipelines under string names. Audit infrastructure stays shared; per-name detector tuning rides on `Configure<T>`.
- **Fluent per-detector config.** `opts.Configure<T>(c => ...)` disables a detector or clamps its severity output (Floor/Cap). Pipeline-level concern, no detector code changes.
- **`AI.Sentinel.Detectors.Sdk` v1.1 — `DetectorTestBuilder`.** Fluent assertion helper for unit-testing custom detectors: `WithDetector<T>().WithPrompt(...).ExpectDetection(Severity.High)`.
- **`AI.Sentinel.Detectors.Sdk` v1.0 — primitives.** `SentinelContextBuilder` + `FakeEmbeddingGenerator` for testing custom detectors offline.
- **MCP proxy (`AI.Sentinel.Mcp` + `AI.Sentinel.Mcp.Cli`).** Stdio MCP proxy that scans `tools/call` and `prompts/get` for any MCP-speaking host (Cursor, Continue, Cline, Windsurf, Copilot).
- **Audit forwarders.** `NdjsonFileAuditForwarder`, `AzureSentinelAuditForwarder`, `OpenTelemetryAuditForwarder` ship in their respective packages, with `BufferingAuditForwarder` for backpressure control.
- **Persistent audit store.** `AI.Sentinel.Sqlite` adds `SqliteAuditStore` with hash-chain integrity and time-based retention.
- **Native hook adapters.** `AI.Sentinel.ClaudeCode` and `AI.Sentinel.Copilot` (with their `.Cli` companions) wire into Claude Code's `settings.json` hooks and GitHub Copilot's `hooks.json` to scan UserPromptSubmit, PreToolUse, PostToolUse.
- **Custom detector support.** `opts.AddDetector<T>()` registers third-party detectors alongside the 51 built-in ones.

This is the pre-1.0 development history. Future entries are generated per release.

## [0.1.0] - Initial development

Initial pre-release. See git history (`git log v0.1.0..HEAD`) for the full set of commits.
