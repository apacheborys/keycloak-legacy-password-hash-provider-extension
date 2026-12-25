package io.github.apacheborys.keycloak.legacyhash;

import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.models.credential.dto.PasswordCredentialData;
import org.keycloak.models.credential.dto.PasswordSecretData;

/**
 * What a verifier needs from a stored credential: the hash, the salt bytes (`secretData.salt`,
 * base64 in the JSON) and the parameters (`credentialData.additionalParameters`, one value each).
 */
record Credential(String value, byte[] salt, Map<String, String> parameters) {

    static Credential of(final PasswordCredentialModel model) {
        final PasswordSecretData secret = model.getPasswordSecretData();
        final PasswordCredentialData data = model.getPasswordCredentialData();
        if (secret == null
                || data == null
                || secret.getValue() == null
                || secret.getValue().isEmpty()) {
            throw new IllegalArgumentException("credential has no hash value");
        }
        final Map<String, String> parameters = new HashMap<>();
        if (data.getAdditionalParameters() != null) {
            for (final Map.Entry<String, List<String>> e :
                    data.getAdditionalParameters().entrySet()) {
                final List<String> v = e.getValue();
                if (v == null || v.size() != 1 || v.get(0) == null) {
                    throw new IllegalArgumentException(
                            "parameter " + e.getKey() + " must have exactly one value");
                }
                parameters.put(e.getKey(), v.get(0));
            }
        }
        final byte[] salt = secret.getSalt() == null ? new byte[0] : secret.getSalt();
        return new Credential(secret.getValue(), salt, Map.copyOf(parameters));
    }

    /** A typo must not fall back to a default silently. */
    void allowOnly(final Set<String> names) {
        for (final String name : parameters.keySet()) {
            if (!names.contains(name)) {
                throw new IllegalArgumentException("unknown parameter " + name);
            }
        }
    }

    String choice(final String name, final String defaultValue, final Set<String> allowed) {
        final String value = parameters.getOrDefault(name, defaultValue);
        if (!allowed.contains(value)) {
            throw new IllegalArgumentException("unsupported " + name);
        }
        return value;
    }

    long number(final String name, final long defaultValue, final long min, final long max) {
        final String raw = parameters.get(name);
        if (raw == null) {
            return defaultValue;
        }
        if (!raw.matches("[0-9]{1,18}")) {
            throw new IllegalArgumentException(name + " is not a whole number");
        }
        final long value = Long.parseLong(raw);
        if (value < min || value > max) {
            throw new IllegalArgumentException(name + " out of range");
        }
        return value;
    }

    /** The hash value decoded as Symfony's `encode_as_base64` option says. */
    byte[] decodedValue(final String encoding) {
        return "hex".equals(encoding)
                ? HexFormat.of().parseHex(value)
                : Base64.getDecoder().decode(value);
    }
}
