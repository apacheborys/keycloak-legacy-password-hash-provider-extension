package io.github.apacheborys.keycloak.legacyhash;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

/** `md5`: 32 hex characters of unsalted MD5. Compared as bytes, in constant time. */
final class Md5Verifier implements Verifier {
    static final Md5Verifier INSTANCE = new Md5Verifier();

    private Md5Verifier() {
    }

    @Override
    public String canonicalId() {
        return "md5";
    }

    @Override
    public List<LimitOption> limitOptions() {
        return List.of();
    }

    @Override
    public boolean verify(final byte[] password, final Credential credential, final Limits limits) {
        credential.allowOnly(Set.of());
        if (!credential.value().matches("[0-9a-fA-F]{32}")) {
            throw new IllegalArgumentException("not 32 hex characters");
        }
        try {
            final byte[] computed = MessageDigest.getInstance("MD5").digest(password);
            return MessageDigest.isEqual(computed, HexFormat.of().parseHex(credential.value()));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
