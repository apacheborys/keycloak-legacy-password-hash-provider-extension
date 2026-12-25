# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project follows Semantic Versioning.

## [Unreleased]

### Added

- Test vectors from real PHP 8.4 and Symfony 8.2 password hashers (`tools/vectors/generate.php`, written to
  `src/test/resources/vectors.json`): every planned id and alias, plus negative, malformed and over-limit cases
  (keycloak-cluster ADR 0011, TDD-003). They are wired into the tests with the rewrite.

### Changed

- CI builds against the oldest and latest supported Keycloak (26.0.5 and 26.8.4). Run it locally with
  `make test REPO=standalone-keycloak-password-hashprovider-extension` in keycloak-cluster.

### Fixed

- The JAR no longer bundles BouncyCastle (`bcprov-jdk18on`, now `provided`): it uses the copy Keycloak ships
  (1.78.1 in 26.0, 1.86 in 26.8). The bundled 1.78.1 clashed with Keycloak 26.8, which then failed to start
  (`NISTObjectIdentifiers does not have member field ...`). Checked on Keycloak 26.0.5 and 26.8.4 with the
  argon, bcrypt and md5 scenarios of the keycloak-cluster stand.

## [0.0.1] - 2026-03-28

### Added

- Keycloak password hash provider extension for legacy `argon/argon2/argon2i/argon2id`, `bcrypt`, and `md5`.
- Argon2, BCrypt (including TYPO3 mode), and MD5 verification providers.
- Shaded runtime dependencies required for Argon2 verification.
- Test suite for provider behavior and compatibility scenarios.
- Migration-oriented documentation and installation instructions.

