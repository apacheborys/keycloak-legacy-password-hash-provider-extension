package io.github.apacheborys.keycloak.legacyhash;

import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * A PHC argon2 string as PHP's password_hash() and libsodium write it:
 * `$argon2id$v=19$m=…,t=…,p=…$salt$hash`.
 */
record PhcArgon2(
        int type,
        int version,
        int memoryKib,
        int iterations,
        int parallelism,
        byte[] salt,
        byte[] hash) {

    private static final Pattern PHC =
            Pattern.compile(
                    "\\$(argon2i|argon2id)\\$(?:v=([0-9]{1,3})\\$)?m=([0-9]{1,10}),t=([0-9]{1,10}),p=([0-9]{1,3})"
                        + "\\$([A-Za-z0-9+/]+)\\$([A-Za-z0-9+/]+)");

    static PhcArgon2 parse(final String phc) {
        final Matcher m = PHC.matcher(phc);
        if (!m.matches()) {
            throw new IllegalArgumentException("not a PHC argon2i/argon2id string");
        }
        final int type =
                "argon2id".equals(m.group(1))
                        ? Argon2Parameters.ARGON2_id
                        : Argon2Parameters.ARGON2_i;
        final int version =
                switch (m.group(2) == null ? "16" : m.group(2)) {
                    case "16" -> Argon2Parameters.ARGON2_VERSION_10;
                    case "19" -> Argon2Parameters.ARGON2_VERSION_13;
                    default -> throw new IllegalArgumentException("unknown argon2 version");
                };
        final long memory = Long.parseLong(m.group(3));
        final long iterations = Long.parseLong(m.group(4));
        final int parallelism = Integer.parseInt(m.group(5));
        if (memory > Integer.MAX_VALUE
                || iterations > Integer.MAX_VALUE
                || iterations < 1
                || parallelism < 1
                || memory < 8L * parallelism) {
            throw new IllegalArgumentException("argon2 parameters out of range");
        }
        final byte[] salt = Base64.getDecoder().decode(m.group(6));
        final byte[] hash = Base64.getDecoder().decode(m.group(7));
        if (salt.length < 8 || salt.length > 64 || hash.length < 16 || hash.length > 64) {
            throw new IllegalArgumentException("argon2 salt or hash length out of range");
        }
        return new PhcArgon2(
                type, version, (int) memory, (int) iterations, parallelism, salt, hash);
    }
}
