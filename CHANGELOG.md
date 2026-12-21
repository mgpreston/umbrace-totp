# Changelog

## [2.0.0](https://github.com/mgpreston/umbrace-totp/compare/v1.0.0...v2.0.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* Every TotpGenerator and HotpGenerator method that computes or validates a code now throws ArgumentException for an empty secret. A lookahead above HotpGenerator.MaxLookahead, or a ValidationWindow LookBehind/LookAhead above ValidationWindow.MaxSteps, now throws ArgumentOutOfRangeException.

### Bug Fixes

* harden OTP validation input handling ([ddbe6b7](https://github.com/mgpreston/umbrace-totp/commit/ddbe6b76b5dad7755f2f263e5f629d414946bb3c))

## [1.0.0](https://github.com/mgpreston/umbrace-totp/compare/v0.1.3...v1.0.0) (2026-03-22)


### Features

* expose Base32 as a public API ([#24](https://github.com/mgpreston/umbrace-totp/issues/24)) ([a1715ca](https://github.com/mgpreston/umbrace-totp/commit/a1715ca221197388380ef16f67ce68b19afbcda5))


### Miscellaneous Chores

* release v1.0.0 ([#26](https://github.com/mgpreston/umbrace-totp/issues/26)) ([7450302](https://github.com/mgpreston/umbrace-totp/commit/745030204e3c2291897d183b8387aa71ae65b1ba))

## [0.1.3](https://github.com/mgpreston/umbrace-totp/compare/v0.1.2...v0.1.3) (2026-03-22)


### Features

* add HKDF key derivation to TotpKeyGenerator (RFC 5869) ([#22](https://github.com/mgpreston/umbrace-totp/issues/22)) ([c28eb5e](https://github.com/mgpreston/umbrace-totp/commit/c28eb5eaed95392772e46453975db8e749bb101a))

## [0.1.2](https://github.com/mgpreston/umbrace-totp/compare/v0.1.1...v0.1.2) (2026-03-22)


### Features

* expose public HOTP API (RFC 4226) ([#14](https://github.com/mgpreston/umbrace-totp/issues/14)) ([9b05403](https://github.com/mgpreston/umbrace-totp/commit/9b05403d9b0be3f55542574bb3945e9db8475c1f))

## [0.1.1](https://github.com/mgpreston/umbrace-totp/compare/v0.1.0...v0.1.1) (2026-03-21)


### Features

* initial implementation ([b75ee63](https://github.com/mgpreston/umbrace-totp/commit/b75ee63a899cd0a256c3b0c99344619e320a1a6f))

## Changelog

All notable changes to this project will be documented in this file.

See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.
