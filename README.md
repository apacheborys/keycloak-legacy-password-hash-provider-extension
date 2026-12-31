# Keycloak legacy password hash providers

Keycloak verifies the password hashes your PHP or Symfony application already has. Users keep their passwords
when you move them to Keycloak. At each user's first login, Keycloak replaces the old hash with its own.

The providers only verify passwords; they never hash new ones. The jar contains nothing but its own classes: it
uses the BouncyCastle that Keycloak ships. Keycloak 26.0 to 26.8 and Java 17 are supported. Keycloak in FIPS mode
is not: it replaces that BouncyCastle with BouncyCastle FIPS. See the [operating rules](https://github.com/apacheborys/keycloak-cluster/blob/main/docs/stack.md).

Design and decisions: [ADR 0011](https://github.com/apacheborys/keycloak-cluster/blob/main/docs/architecture/adr/0011-verify-only-legacy-hash-providers.md),
[TDD-003](https://github.com/apacheborys/keycloak-cluster/blob/main/docs/architecture/tdd/TDD-003-legacy-hash-provider.md).

## Algorithm ids

Set `credentialData.algorithm` of the imported password credential to one of these ids:

| id | Hash | Made by |
|---|---|---|
| `php-argon2` | PHC `$argon2i$…` / `$argon2id$…` | `password_hash()`, Symfony `native`/`sodium`/`auto`/`argon2*` |
| `php-bcrypt` | `$2y$…`, `$2a$…`, `$2b$…` | `password_hash()`, Symfony `native`/`auto`/`bcrypt` |
| `symfony-message-digest` | base64 or hex digest, optional salt | Symfony `MessageDigestPasswordHasher` (`algorithm: sha512`, …) |
| `symfony-pbkdf2` | base64 or hex PBKDF2, optional salt | Symfony `Pbkdf2PasswordHasher` (`algorithm: pbkdf2`) |
| `md5` | 32 hex characters, unsalted | legacy |

The ids of version 0.0.1 still verify as aliases: `argon`, `argon2i` and `argon2id` (for `php-argon2`), and
`bcrypt` (for `php-bcrypt`).
- `argon2` is Keycloak's own provider, and it does not read PHP hashes.
- The TYPO3 bcrypt pre-hash of 0.0.1 is gone.

Parameters that the hash string does not contain go into `credentialData.additionalParameters`, one value per key.
Defaults are Symfony's.

| Parameter | Ids | Values (default) |
|---|---|---|
| `hashAlgorithm` | message digest | `md5`, `sha1`, `sha256`, `sha384`, `sha512` (`sha512`) |
| `hashAlgorithm` | pbkdf2 | `sha1`, `sha256`, `sha384`, `sha512` (`sha512`) |
| `iterations` | message digest, pbkdf2 | ≥ 1 (5000 for message digest, 1000 for pbkdf2) |
| `keyLength` | pbkdf2 | bytes, 1–512 (40) |
| `encoding` | message digest, pbkdf2 | `base64`, `hex` (`base64`) |
| `prehash` | php-bcrypt | `symfony-sha512` for hashes made by Symfony; it matters for passwords over 72 bytes or with a NUL byte |

The salt goes into `secretData.salt`, base64-encoded, as Keycloak expects. An unknown parameter, a malformed hash or
an out-of-range value never verifies.

```json
{
  "type": "password",
  "credentialData": "{\"algorithm\":\"symfony-pbkdf2\",\"hashIterations\":1000,\"additionalParameters\":{\"hashAlgorithm\":[\"sha512\"],\"iterations\":[\"1000\"],\"keyLength\":[\"40\"],\"encoding\":[\"base64\"]}}",
  "secretData": "{\"value\":\"<base64 hash>\",\"salt\":\"<base64 of the user's salt>\"}"
}
```

`apacheborys/keycloak-php-client` and `apacheborys/symfony-keycloak-bundle` build these credentials for you.

## Limits

A crafted hash must not make a login expensive. A hash over a limit does not verify. Keycloak then logs one WARN
with the credential id and the parameter, never the hash.

| Option | Default |
|---|---|
| `--spi-password-hashing-php-argon2-max-memory-kib` | 262144 (256 MiB) |
| `--spi-password-hashing-php-argon2-max-iterations` | 10 |
| `--spi-password-hashing-php-argon2-max-parallelism` | 4 |
| `--spi-password-hashing-php-argon2-max-concurrent` | the number of CPUs Keycloak sees |
| `--spi-password-hashing-php-argon2-max-wait-ms` | 10000 (10 s) |
| `--spi-password-hashing-php-bcrypt-max-cost` | 15 |
| `--spi-password-hashing-symfony-message-digest-max-iterations` | 1000000 |
| `--spi-password-hashing-symfony-pbkdf2-max-iterations` | 1000000, counted as iterations × output blocks (a 40-byte sha512 key is 1 block, a 512-byte sha1 key is 26) |

- This form works on every supported version. Keycloak 26.8 also accepts
  `--spi-password-hashing--php-argon2--max-memory-kib`; 26.0 silently ignores that form.
- An option on a canonical id also covers its aliases.
- A value that is not a positive whole number stops Keycloak at startup.
- Each argon2 verification holds its memory cost on Keycloak's heap while it runs, so at most `max-concurrent` of
  them run at once on a node. The canonical id and its aliases share that bound.
  - Others wait their turn, in arrival order, for at most `max-wait-ms`.
  - A verification still waiting after that is refused. The login fails with an error, not as a wrong password, so
    the user can try again. Keycloak logs one WARN.
  - Size the heap for `max-concurrent` × the memory cost of your hashes, on each node.
  - A first-login storm after a cut-over, without the bound, overloaded two Keycloak nodes with 20 logins of PHP's
    default argon2id (keycloak-cluster TASK-086).

## Install

1. Put `keycloak-legacy-hash-<version>.jar` into `KEYCLOAK_HOME/providers/`.
2. Run `kc.sh build`, or start Keycloak in a mode that builds automatically.
3. Import users with their hashes. Keycloak re-hashes each one into the realm's algorithm at the first successful
   login. Users who never log in keep the old hash: consider an expiry policy for them.

## Check that it works

Open the admin console of the `master` realm and go to **Server info → Provider info**. Search for
`password-hashing`, then open **Show more** on any of our ids. Each id shows:

- `version`: the extension's version;
- `self-test`: `OK`, or `FAILED: …` with the reason;
- `mode`: verify-only;
- `alias-of`: for an alias, its canonical id;
- the limits in force;
- for `php-argon2` and its aliases, `verifications-waited` and `verifications-refused-busy` since the start.

At startup each algorithm verifies a known password, made by real PHP and Symfony, and rejects a wrong one. A
failure is also logged as ERROR (`legacy-hash: self-test of … FAILED`). The self-test uses the default limits, so a
strict limit you set does not show as a broken algorithm. The same data is available from
`GET /admin/serverinfo`, under `providers.password-hashing`.

## Build and test

```bash
./mvnw verify                                 # Keycloak 26.0.5 (the oldest supported)
./mvnw verify -Dkeycloak.version=26.8.4       # the latest
```

- `verify` runs the quality gates as well. Each one fails the build:
  - **format**: Spotless with google-java-format, AOSP style. `./mvnw spotless:apply` fixes the code;
  - **static analysis**: SpotBugs with Find Security Bugs. A justified exception goes into `spotbugs-exclude.xml`
    with its reason;
  - **coverage floor**: JaCoCo, 90 % of lines and 80 % of branches. The report is in `target/site/jacoco`;
  - **compiler warnings**: `-Xlint:all -Werror`;
  - **pinned plugin versions and Java 17+**: maven-enforcer.
- The jar is written to `target/keycloak-legacy-hash-<version>.jar`.
- **The build is reproducible**: the same sources give the same jar bytes. To check a release, rebuild its tag and
  compare: `git checkout v<version> && ./mvnw -q -DskipTests package && shasum -a 256 target/*.jar`, then compare
  with the release's `.sha256`.
- From keycloak-cluster, `make test REPO=standalone-keycloak-password-hashprovider-extension` runs both versions in
  Docker.
- The tests run `src/test/resources/vectors.json`: hashes made by real PHP and Symfony. Regenerate them with
  `tools/vectors/generate.php` (instructions in the file).

## Project files

`LICENSE` (MIT), `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`. `.mvn/` is committed for
the Maven Wrapper.
