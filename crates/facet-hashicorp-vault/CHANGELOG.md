# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/compare/dsdk-facet-hashicorp-vault-v0.1.1...dsdk-facet-hashicorp-vault-v0.1.2) - 2026-12-17

### Added

- *(jwt)* support ECDSA and RSA signing keys alongside Ed25519 ([#134](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/134))

### Other

- *(deps)* bump notify from 8.2.0 to 9.0.0 ([#132](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/132))

## [0.1.1](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/compare/dsdk-facet-hashicorp-vault-v0.1.0...dsdk-facet-hashicorp-vault-v0.1.1) - 2026-09-30

### Fixed

- watch the token file's parent directory for kubelet rotations ([#102](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/102))

### Other

- hardening ([#115](https://github.com/eclipse-dataplane-core/dsdk-facet-rs/pull/115))
- update rand to 0.10
