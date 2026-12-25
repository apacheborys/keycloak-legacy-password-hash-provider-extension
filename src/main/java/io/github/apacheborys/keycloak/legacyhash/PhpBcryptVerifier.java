package io.github.apacheborys.keycloak.legacyhash;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;

/**
 * `php-bcrypt`: `$2y$` from password_hash(), `$2a$`/`$2b$` from elsewhere. With
 * `prehash=symfony-sha512`, a password longer than 72 bytes or with a NUL byte is replaced by
 * base64(sha512(password)), as Symfony's native and sodium hashers do; otherwise it is cut to 72
 * bytes, as PHP does.
 */
final class PhpBcryptVerifier implements Verifier {
    static final PhpBcryptVerifier INSTANCE = new PhpBcryptVerifier();

    private static final Pattern BCRYPT =
            Pattern.compile("\\$2[aby]\\$([0-9]{2})\\$[./A-Za-z0-9]{53}");
    private static final List<LimitOption> LIMITS = List.of(new LimitOption("max-cost", 15, 31));
    private static final int MAX_BYTES = 72;

    private PhpBcryptVerifier() {}

    @Override
    public String canonicalId() {
        return "php-bcrypt";
    }

    @Override
    public List<LimitOption> limitOptions() {
        return LIMITS;
    }

    @Override
    public boolean verify(final byte[] password, final Credential credential, final Limits limits) {
        credential.allowOnly(Set.of("prehash"));
        final boolean symfonyPrehash =
                "symfony-sha512"
                        .equals(
                                credential.choice(
                                        "prehash", "none", Set.of("none", "symfony-sha512")));
        final Matcher m = BCRYPT.matcher(credential.value());
        if (!m.matches()) {
            throw new IllegalArgumentException("not a $2a$/$2b$/$2y$ bcrypt string");
        }
        final int cost = Integer.parseInt(m.group(1));
        if (cost < 4) {
            throw new IllegalArgumentException("bcrypt cost below 4");
        }
        limits.check("max-cost", "cost", cost);

        final byte[] input;
        if (symfonyPrehash && (password.length > MAX_BYTES || contains(password, (byte) 0))) {
            input = Base64.getEncoder().encode(sha512(password));
        } else {
            input =
                    password.length > MAX_BYTES
                            ? Arrays.copyOf(password, MAX_BYTES)
                            : password.clone();
        }
        try {
            return OpenBSDBCrypt.checkPassword(credential.value(), input);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    private static boolean contains(final byte[] bytes, final byte b) {
        for (final byte x : bytes) {
            if (x == b) {
                return true;
            }
        }
        return false;
    }

    private static byte[] sha512(final byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
