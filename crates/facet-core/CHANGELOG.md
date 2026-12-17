# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/compare/dsdk-facet-core-v0.1.1...dsdk-facet-core-v0.2.0) - 2026-12-17

### Added

- make the JWS typ header of VaultJwtGenerator configurable ([#146](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/146))
- [**breaking**] make token renewal data optional in TokenData ([#145](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/145))
- *(jwt)* support ECDSA and RSA signing keys alongside Ed25519 ([#134](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/134))

### Other

- [**breaking**] *(deps)* bump rsa, ed25519-dalek, jsonwebtoken and pkcs8 together ([#144](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/144))

## [0.1.1](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/compare/dsdk-facet-core-v0.1.0...dsdk-facet-core-v0.1.1) - 2026-09-30

### Added

- claim mapper using cel ([#90](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/90))

### Fixed

- add check on issuer in renewal flow ([#105](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/105))

### Other

- hardening ([#115](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/115))
- update hmac and sha2
- update rand to 0.10
