# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project follows Semantic Versioning.

## [Unreleased]

## [0.2.0] - 2026-12-31

### Added

- A bound on the argon2 verifications running at once on a node (keycloak-cluster TDD-010 §4.7, TASK-092):
  - options `max-concurrent` (default: the number of CPUs) and `max-wait-ms` (default 10 000);
  - a verification over the bound waits in arrival order, and after the wait it is refused with an error, not as a
    wrong password;
  - the canonical id and its aliases share the bound;
  - Server info shows `verifications-waited` and `verifications-refused-busy`.
- No other id is bounded: bcrypt and PBKDF2 cost CPU, not heap.

### Build

- Quality gates in `./mvnw verify`:
  - Spotless (google-java-format, AOSP style; the code was reformatted, with no behavior change);
  - SpotBugs with Find Security Bugs, failing on any finding;
  - a JaCoCo coverage floor (90 % lines, 80 % branches);
  - maven-enforcer (Java 17+, Maven 3.9+, every plugin version pinned).
- Reproducible build (`project.build.outputTimestamp`): a release jar can be rebuilt from its tag and checked
  against its `.sha256`.

## [0.1.0] - 2026-12-25

Rewritten from scratch (keycloak-cluster ADR 0011, TDD-003). Maven coordinates are now
`io.github.apacheborys:keycloak-legacy-hash`, package `io.github.apacheborys.keycloak.legacyhash`.

### Breaking

- The TYPO3 bcrypt pre-hash is gone: `bcrypt` means plain PHP bcrypt. A wrong password now costs one bcrypt run,
  not two.
- `argon2` is no longer registered. Keycloak's built-in provider of that id shadowed it, so it never worked.
- The jar is now `keycloak-legacy-hash-<version>.jar`, built at the repository root (one module).

### Added

- New canonical ids: `php-argon2`, `php-bcrypt`, `symfony-message-digest`, `symfony-pbkdf2`, `md5`. `argon`, `argon2i`,
  `argon2id` and `bcrypt` stay as aliases, so credentials imported with 0.0.1 keep verifying.
- Symfony `MessageDigestPasswordHasher` and `Pbkdf2PasswordHasher` hashes, with parameters in
  `credentialData.additionalParameters` and the salt in `secretData.salt`.
- `prehash=symfony-sha512` for bcrypt hashes made by Symfony, for passwords over 72 bytes or with a NUL byte.
- Cost limits, configurable per id (for example `--spi-password-hashing-php-argon2-max-memory-kib`). A hash over a
  limit does not verify and logs one WARN without hash material. A malformed option stops Keycloak at startup.
- Admin console: Server info → Provider info → password-hashing shows each id's version, self-test result, mode,
  canonical id (for an alias) and limits. The self-test verifies a known PHP/Symfony hash per algorithm at startup
  and logs ERROR if it fails.
- Test vectors from real PHP 8.4 and Symfony 8.2 password hashers (`tools/vectors/generate.php`, written to
  `src/test/resources/vectors.json`): every id and alias, plus negative, malformed and over-limit cases. The tests run
  all of them.

### Changed

- Every comparison is constant-time. A null, blank or malformed input, or an unknown parameter, verifies as `false`.
- No third-party code in the jar: Spring Security Crypto and AutoService are gone. Argon2, bcrypt and PBKDF2 use
  the BouncyCastle that Keycloak ships.
- CI builds against the oldest and latest supported Keycloak (26.0.5 and 26.8.4). Run it locally with
  `make test REPO=standalone-keycloak-password-hashprovider-extension` in keycloak-cluster.

### Fixed

- The jar no longer bundles BouncyCastle; it uses the copy Keycloak ships (1.78.1 in 26.0, 1.86 in 26.8). The
  bundled 1.78.1 clashed with Keycloak 26.8, which then failed to start
  (`NISTObjectIdentifiers does not have member field ...`).
- MD5 hashes are compared in constant time.

## [0.0.1] - 2026-03-28

### Added

- Keycloak password hash provider extension for legacy `argon/argon2/argon2i/argon2id`, `bcrypt`, and `md5`.
- Argon2, BCrypt (including TYPO3 mode), and MD5 verification providers.
- Shaded runtime dependencies required for Argon2 verification.
- Test suite for provider behavior and compatibility scenarios.
- Migration-oriented documentation and installation instructions.

