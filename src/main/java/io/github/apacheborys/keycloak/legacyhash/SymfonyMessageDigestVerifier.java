package io.github.apacheborys.keycloak.legacyhash;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * `symfony-message-digest`: Symfony's MessageDigestPasswordHasher. salted = password, or
 * password{salt}; d = H(salted), then d = H(d || salted) for the remaining iterations.
 */
final class SymfonyMessageDigestVerifier implements Verifier {
    static final SymfonyMessageDigestVerifier INSTANCE = new SymfonyMessageDigestVerifier();

    private static final Map<String, String> ALGORITHMS =
            Map.of(
                    "md5", "MD5", "sha1", "SHA-1", "sha256", "SHA-256", "sha384", "SHA-384",
                    "sha512", "SHA-512");
    private static final List<LimitOption> LIMITS =
            List.of(new LimitOption("max-iterations", 1_000_000, Integer.MAX_VALUE));

    private SymfonyMessageDigestVerifier() {}

    @Override
    public String canonicalId() {
        return "symfony-message-digest";
    }

    @Override
    public List<LimitOption> limitOptions() {
        return LIMITS;
    }

    @Override
    public boolean verify(final byte[] password, final Credential credential, final Limits limits) {
        credential.allowOnly(Set.of("hashAlgorithm", "iterations", "encoding"));
        final String algorithm = credential.choice("hashAlgorithm", "sha512", ALGORITHMS.keySet());
        final long iterations = credential.number("iterations", 5000, 1, Integer.MAX_VALUE);
        final String encoding = credential.choice("encoding", "base64", Set.of("base64", "hex"));
        limits.check("max-iterations", "iterations", iterations);
        final byte[] expected = credential.decodedValue(encoding);
        final byte[] salt = credential.salt();
        for (final byte b : salt) {
            if (b == '{' || b == '}') {
                throw new IllegalArgumentException("salt contains a brace");
            }
        }

        final byte[] salted;
        if (salt.length == 0) {
            salted = password.clone();
        } else {
            salted = new byte[password.length + salt.length + 2];
            System.arraycopy(password, 0, salted, 0, password.length);
            salted[password.length] = '{';
            System.arraycopy(salt, 0, salted, password.length + 1, salt.length);
            salted[salted.length - 1] = '}';
        }

        final MessageDigest digest = digest(ALGORITHMS.get(algorithm));
        byte[] d = digest.digest(salted);
        for (long i = 1; i < iterations; i++) {
            digest.update(d);
            d = digest.digest(salted);
        }
        Arrays.fill(salted, (byte) 0);
        return MessageDigest.isEqual(d, expected);
    }

    private static MessageDigest digest(final String name) {
        try {
            return MessageDigest.getInstance(name);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
