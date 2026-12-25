package io.github.apacheborys.keycloak.legacyhash;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.jboss.logging.Logger;

/**
 * Proves at startup that each verifier still works in this Keycloak (its BouncyCastle, its JCA): a
 * known password must verify and a wrong one must not. The hashes were made by real PHP 8.4 and
 * Symfony 8.2. The result is shown in the admin console (Server info, Provider info,
 * password-hashing). Default limits are used, so a strict operator limit does not read as a broken
 * algorithm.
 */
final class SelfTest {
    static final String OK = "OK";

    private static final Logger LOG = Logger.getLogger(SelfTest.class);
    private static final byte[] PASSWORD = "legacy-hash self-test".getBytes(StandardCharsets.UTF_8);
    private static final byte[] WRONG = "legacy-hash self-test!".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SALT = "salt".getBytes(StandardCharsets.UTF_8);
    private static final byte[] NO_SALT = new byte[0];

    private static final Map<String, Credential> CASES =
            Map.of(
                    "php-argon2",
                            new Credential(
                                    "$argon2id$v=19$m=1024,t=1,p=1$aG9pN1ZuaHVRV0F5Ynl5aQ$Q6NKkdobeqEDL4tNmtY21KfRwoTVBJbDQybIMjJNk4Q",
                                    NO_SALT,
                                    Map.of()),
                    "php-bcrypt",
                            new Credential(
                                    "$2y$04$ZtUdMRxT1MthLac6GmXoeuUxBQ1OtRMPIZlAyCkcm0NX9zyGyn7Ty",
                                    NO_SALT,
                                    Map.of()),
                    "symfony-message-digest",
                            new Credential(
                                    "tgx60/07OaqDmJgIch+hoZ9yB3epNlUuuqghD4vHqRt8Ljf/zPTd+bUzIjEyGZJlF/WLNEUUu1FT/r17FNZ8ow==",
                                    SALT,
                                    Map.of("hashAlgorithm", "sha512", "iterations", "2")),
                    "symfony-pbkdf2",
                            new Credential(
                                    "htN5er9Ni80TPYgO78vLkI/kqWnIg26liVwS/uanTao=",
                                    SALT,
                                    Map.of(
                                            "hashAlgorithm",
                                            "sha256",
                                            "iterations",
                                            "2",
                                            "keyLength",
                                            "32")),
                    "md5", new Credential("9a47c559aa3022c93944d53255e82cb2", NO_SALT, Map.of()));

    private static final Map<String, String> RESULTS = new ConcurrentHashMap<>();

    private SelfTest() {}

    /** "OK" or "FAILED: …"; runs once per canonical id. */
    static String result(final Verifier verifier) {
        return RESULTS.computeIfAbsent(
                verifier.canonicalId(),
                id -> {
                    final String result = run(verifier);
                    if (OK.equals(result)) {
                        LOG.debugf("legacy-hash: self-test of %s passed", id);
                    } else {
                        LOG.errorf(
                                "legacy-hash: self-test of %s %s; logins with this algorithm will"
                                        + " fail",
                                id, result);
                    }
                    return result;
                });
    }

    private static String run(final Verifier verifier) {
        final Credential credential = CASES.get(verifier.canonicalId());
        if (credential == null) {
            return "FAILED: no self-test case";
        }
        try {
            final Limits limits = Limits.defaults(verifier);
            if (!verifier.verify(PASSWORD, credential, limits)) {
                return "FAILED: the known password does not verify";
            }
            if (verifier.verify(WRONG, credential, limits)) {
                return "FAILED: a wrong password verifies";
            }
            return OK;
        } catch (RuntimeException | LinkageError e) {
            return "FAILED: " + e.getClass().getSimpleName() + ": " + e.getMessage();
        }
    }
}
