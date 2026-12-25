package io.github.apacheborys.keycloak.legacyhash;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.Test;

class PhcArgon2Test {

    private static final String SALT = "c29tZXNhbHRzb21lc2FsdA";          // 16 bytes
    private static final String HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 bytes

    @Test
    void parsesWhatPhpWrites() {
        final PhcArgon2 phc = PhcArgon2.parse("$argon2id$v=19$m=65536,t=4,p=1$" + SALT + "$" + HASH);

        assertEquals(Argon2Parameters.ARGON2_id, phc.type());
        assertEquals(Argon2Parameters.ARGON2_VERSION_13, phc.version());
        assertEquals(65536, phc.memoryKib());
        assertEquals(4, phc.iterations());
        assertEquals(1, phc.parallelism());
        assertEquals(16, phc.salt().length);
        assertEquals(32, phc.hash().length);
    }

    @Test
    void missingVersionMeansVersion16() {
        final PhcArgon2 phc = PhcArgon2.parse("$argon2i$m=1024,t=1,p=1$" + SALT + "$" + HASH);

        assertEquals(Argon2Parameters.ARGON2_i, phc.type());
        assertEquals(Argon2Parameters.ARGON2_VERSION_10, phc.version());
    }

    @Test
    void rejectsMalformedStrings() {
        final String[] bad = {
            "$argon2d$v=19$m=1024,t=1,p=1$" + SALT + "$" + HASH,      // argon2d: PHP never writes it
            "$argon2id$v=18$m=1024,t=1,p=1$" + SALT + "$" + HASH,     // unknown version
            "$argon2id$v=19$t=1,m=1024,p=1$" + SALT + "$" + HASH,     // wrong order
            "$argon2id$v=19$m=+1024,t=1,p=1$" + SALT + "$" + HASH,    // sign
            "$argon2id$v=19$m=99999999999,t=1,p=1$" + SALT + "$" + HASH, // overflow
            "$argon2id$v=19$m=1024,t=0,p=1$" + SALT + "$" + HASH,     // t below 1
            "$argon2id$v=19$m=7,t=1,p=1$" + SALT + "$" + HASH,        // m below 8 * p
            "$argon2id$v=19$m=1024,t=1,p=1$c2FsdA$" + HASH,           // salt below 8 bytes
            "$argon2id$v=19$m=1024,t=1,p=1$" + SALT + "$AAAA",        // hash below 16 bytes
            "$argon2id$v=19$m=1024,t=1,p=1$" + SALT + "$" + HASH + "$x",
            "$argon2id$v=19$m=1024,t=1,p=1$" + SALT + "$" + HASH.substring(1) + "!",
            "argon2id$v=19$m=1024,t=1,p=1$" + SALT + "$" + HASH,
            "",
        };
        for (final String s : bad) {
            assertThrows(IllegalArgumentException.class, () -> PhcArgon2.parse(s), s);
        }
    }
}
