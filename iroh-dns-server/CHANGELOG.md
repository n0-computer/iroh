# Changelog

All notable changes to iroh-dns-server will be documented in this file.

<!-- git-cliff: end of header -->
## [1.7.0](https://github.com/n0-computer/iroh/compare/v1.6.0..1.7.0) - 2026-12-10

### ⛰️  Features

- *(iroh-dns-server)* Prefer X25519MLKEM768 ([#4765](https://github.com/n0-computer/iroh/issues/4765)) - ([576bff1](https://github.com/n0-computer/iroh/commit/576bff115f6f3622c33499187c07b035b82a238d))


## [1.6.0](https://github.com/n0-computer/iroh/compare/v1.5.0..v1.6.0) - 2026-12-02

### 🐛 Bug Fixes

- *(iroh-dns-server)* Bound the size and time of request bodies - ([57ff9b3](https://github.com/n0-computer/iroh/commit/57ff9b377151da2fe866043cb417f259c5f7089c))
- *(iroh-dns-server)* Rate limit IPv6 pkarr publishers per /64 network - ([cc3fee5](https://github.com/n0-computer/iroh/commit/cc3fee5abfc329ebb294a7a5fd7d6436e4948bce))
- *(iroh-dns-server)* Read the DHT cache size without walking the cache - ([8d8e97d](https://github.com/n0-computer/iroh/commit/8d8e97d0e31f1091f27c76468454327185b216a6))
- *(iroh-dns-server)* Answer NODATA for a type missing at an existing name - ([32ca032](https://github.com/n0-computer/iroh/commit/32ca0325f99196a0e1ab4aa04f08962d88afa38a))
- *(iroh-dns-server)* Evict future-dated packets by receive time - ([7aaf005](https://github.com/n0-computer/iroh/commit/7aaf0051bbfed3c200b3244d3ce42073d5c37dfb))
- *(iroh-dns-server)* Key the smart rate limit on the forwarded client IP - ([b414541](https://github.com/n0-computer/iroh/commit/b4145413d5dbd5d836f0e0562f27fc3425012afd))
- *(iroh-dns-server)* Copy request body chunks as they arrive - ([a9fecda](https://github.com/n0-computer/iroh/commit/a9fecdacec74ef2ebd275e0e3c6c516975c956b7))
- *(iroh-dns-server)* Answer missing records from the cached zone - ([181e048](https://github.com/n0-computer/iroh/commit/181e048ca8045db9056ffda6a468fc04ddf6dbcb))
- *(iroh-dns-server)* Copy the cached RRset instead of re-inserting its records per query - ([87b043d](https://github.com/n0-computer/iroh/commit/87b043df57af991c2b34793cd45ecf1662d25afd))
- Make CI on next green again - ([c2fa23e](https://github.com/n0-computer/iroh/commit/c2fa23e267e35125173cf1eb36cb52bbf2d91f75))

### ⚙️ Miscellaneous Tasks

- Fix deny, semver, and hickory breakages ([#4714](https://github.com/n0-computer/iroh/issues/4714)) - ([185ccf5](https://github.com/n0-computer/iroh/commit/185ccf572691326eee2fb4ce2e11a12acc0f3aa6))

### Deps

- Bump tokio-rustls-acme and axum-server ([#4721](https://github.com/n0-computer/iroh/issues/4721)) - ([85e8070](https://github.com/n0-computer/iroh/commit/85e8070ee8163eaa0d377721d55464696c368d34))


## [1.5.0](https://github.com/n0-computer/iroh/compare/v1.4.2..1.5.0) - 2026-11-19

### ⚙️ Miscellaneous Tasks

- *(*)* Dependabot updates ([#4652](https://github.com/n0-computer/iroh/issues/4652)) - ([3e9a854](https://github.com/n0-computer/iroh/commit/3e9a854c3292d2fe5958294674b604331d8a350a))
- *(iroh-dns-server)* Update n0-mainline to 0.8.0 ([#4698](https://github.com/n0-computer/iroh/issues/4698)) - ([8797f94](https://github.com/n0-computer/iroh/commit/8797f944ecd198b4293baa46782c95c7db2755e5))

### Deps

- Upgrade noq, tokio-rustls-acme, and patchbay deps ([#4701](https://github.com/n0-computer/iroh/issues/4701)) - ([7a863f1](https://github.com/n0-computer/iroh/commit/7a863f1b917213da7c1a8e865b35f403a0fc8072))


## [1.4.2](https://github.com/n0-computer/iroh/compare/v1.4.1..1.4.2) - 2026-11-19


## [1.4.1](https://github.com/n0-computer/iroh/compare/v1.4.0..1.4.1) - 2026-10-21

### ⚙️ Miscellaneous Tasks

- Fix changelog ([#4628](https://github.com/n0-computer/iroh/issues/4628)) - ([efcb1c3](https://github.com/n0-computer/iroh/commit/efcb1c3f987127529458f2734a076acacf0254e3))



## [1.4.0](https://github.com/n0-computer/iroh/compare/v1.3.0..1.4.0) - 2026-10-20

### 🐛 Bug Fixes

- *(dns-server)* Stop leaky idle connections ([#4620](https://github.com/n0-computer/iroh/issues/4620)) - ([be65184](https://github.com/n0-computer/iroh/commit/be6518477e399dd8aa995cddc393759f8c0a0c94))
- *(iroh)* Reduce cache startup memory ([#4574](https://github.com/n0-computer/iroh/issues/4574)) - ([dce5173](https://github.com/n0-computer/iroh/commit/dce5173bc43c70441249a784012dbe7a1f5b3afe))
- Increase listen backlog on dns server ([#4619](https://github.com/n0-computer/iroh/issues/4619)) - ([97941d6](https://github.com/n0-computer/iroh/commit/97941d63002d56e35a8e7a892ea5d11c72056651))

### 🚜 Refactor

- *(iroh-dns-server)* Update clap usage to modern v4 APIs ([#4567](https://github.com/n0-computer/iroh/issues/4567)) - ([12cd62b](https://github.com/n0-computer/iroh/commit/12cd62b5d1d689d4595b3770ca14bf58c44d3fc3))

## [1.3.0](https://github.com/n0-computer/iroh/compare/v1.2.0..1.3.0) - 2026-09-28

### ⛰️  Features

- *(metrics)* Lookup/resolver stats ([#4543](https://github.com/n0-computer/iroh/issues/4543)) - ([b29c0a4](https://github.com/n0-computer/iroh/commit/b29c0a424c7bae7831ba1cb7e4a94e08ba04cfd5))

## [1.2.0](https://github.com/n0-computer/iroh/compare/v1.1.0..1.2.0) - 2026-09-09

### ⛰️  Features

- *(iroh-dns)* Deprecate old nameserver builders ([#4506](https://github.com/n0-computer/iroh/issues/4506)) - ([2b4de03](https://github.com/n0-computer/iroh/commit/2b4de030ce5e0133f272871a76f0c685c63f552a))
- Switch to n0-dns-resolver and make fallback nameservers configurable ([#4419](https://github.com/n0-computer/iroh/issues/4419)) - ([1a68838](https://github.com/n0-computer/iroh/commit/1a68838b34c6c4646ada9fafaf65b29f9577a446))

## [1.1.0](https://github.com/n0-computer/iroh/compare/v1.0.3..1.1.0) - 2026-08-25

### 🐛 Bug Fixes

- *(iroh-dns-server)* Enable TCP keepalive on HTTP listeners ([#4462](https://github.com/n0-computer/iroh/issues/4462)) - ([735958f](https://github.com/n0-computer/iroh/commit/735958f81e9aa5868a2118db6195b33179e33cd0))
- Bind iroh-dns-server to both IPv4 and IPv6 ([#4432](https://github.com/n0-computer/iroh/issues/4432)) - ([bbc82b6](https://github.com/n0-computer/iroh/commit/bbc82b65545b3bbdf0afb9282d5a01aeb89f264b))

### 🧪 Testing

- *(iroh)* Update patchbay to 0.7.0 ([#4445](https://github.com/n0-computer/iroh/issues/4445)) - ([7d8c9bf](https://github.com/n0-computer/iroh/commit/7d8c9bf05d3f77dd0ef85f5f2f028f4fd0e72f55))

### ⚙️ Miscellaneous Tasks

- *(iroh-dns-server)* Replace `mainline` with `n0-mainline` and update `lru` ([#4470](https://github.com/n0-computer/iroh/issues/4470)) - ([82eed32](https://github.com/n0-computer/iroh/commit/82eed32993f09cf3af66b82b80e12d41350d2119))

## [1.0.3](https://github.com/n0-computer/iroh/compare/v1.0.2..1.0.3) - 2026-07-20

### 🐛 Bug Fixes

- Remove vergen use from build.rs files ([#4426](https://github.com/n0-computer/iroh/issues/4426)) - ([1795b93](https://github.com/n0-computer/iroh/commit/1795b9363c68820661fd06cf679d94561ec66c0c))

### ⚙️ Miscellaneous Tasks

- Fixes for clippy from rust 1.97 ([#4404](https://github.com/n0-computer/iroh/issues/4404)) - ([8b097b2](https://github.com/n0-computer/iroh/commit/8b097b24880581bc0bd348ac9965fa05e84428c9))
- Update semver checks for 1.0 stability ([#4401](https://github.com/n0-computer/iroh/issues/4401)) - ([5817271](https://github.com/n0-computer/iroh/commit/5817271c4a5fedc3e8387ec788ed42d68ba22064))

## [1.0.2](https://github.com/n0-computer/iroh/compare/v1.0.1..1.0.2) - 2026-07-06

### 🐛 Bug Fixes

- *(iroh-dns-server)* DNS write benchmark measurement ([#4382](https://github.com/n0-computer/iroh/issues/4382)) - ([9541a6d](https://github.com/n0-computer/iroh/commit/9541a6d1357fccc33123f0c4736a71493ef9aa3b))

### ⚙️ Miscellaneous Tasks

- *(*)* Add release configuration for generating the changelog - ([ead46e5](https://github.com/n0-computer/iroh/commit/ead46e50823e7ddcc4d142ea71511ed38a37260e))


