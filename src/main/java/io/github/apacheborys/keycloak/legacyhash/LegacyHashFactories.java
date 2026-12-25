package io.github.apacheborys.keycloak.legacyhash;

/** The registered ids (ADR 0011 rules 1 and 3), listed in META-INF/services. */
public final class LegacyHashFactories {

    private LegacyHashFactories() {
    }

    public static final class PhpArgon2 extends LegacyHashProviderFactory {
        public PhpArgon2() {
            super("php-argon2", PhpArgon2Verifier.INSTANCE);
        }
    }

    public static final class PhpBcrypt extends LegacyHashProviderFactory {
        public PhpBcrypt() {
            super("php-bcrypt", PhpBcryptVerifier.INSTANCE);
        }
    }

    public static final class SymfonyMessageDigest extends LegacyHashProviderFactory {
        public SymfonyMessageDigest() {
            super("symfony-message-digest", SymfonyMessageDigestVerifier.INSTANCE);
        }
    }

    public static final class SymfonyPbkdf2 extends LegacyHashProviderFactory {
        public SymfonyPbkdf2() {
            super("symfony-pbkdf2", SymfonyPbkdf2Verifier.INSTANCE);
        }
    }

    public static final class Md5 extends LegacyHashProviderFactory {
        public Md5() {
            super("md5", Md5Verifier.INSTANCE);
        }
    }

    /** Alias of php-argon2 kept for credentials imported with extension 0.0.1. */
    public static final class ArgonAlias extends LegacyHashProviderFactory {
        public ArgonAlias() {
            super("argon", PhpArgon2Verifier.INSTANCE);
        }
    }

    /** Alias of php-argon2. */
    public static final class Argon2iAlias extends LegacyHashProviderFactory {
        public Argon2iAlias() {
            super("argon2i", PhpArgon2Verifier.INSTANCE);
        }
    }

    /** Alias of php-argon2. */
    public static final class Argon2idAlias extends LegacyHashProviderFactory {
        public Argon2idAlias() {
            super("argon2id", PhpArgon2Verifier.INSTANCE);
        }
    }

    /** Alias of php-bcrypt; plain PHP bcrypt, no TYPO3 pre-hash (ADR 0011 rule 4). */
    public static final class BcryptAlias extends LegacyHashProviderFactory {
        public BcryptAlias() {
            super("bcrypt", PhpBcryptVerifier.INSTANCE);
        }
    }
}
