package io.github.apacheborys.keycloak.legacyhash;

import java.util.List;

/**
 * Verifies one hash format. Implementations are stateless; any exception means "does not verify".
 */
interface Verifier {
    String canonicalId();

    List<LimitOption> limitOptions();

    /**
     * @throws LimitExceededException when a cost parameter is over its limit; checked before any
     *     hashing
     * @throws IllegalArgumentException when the hash or a parameter is malformed or unknown
     */
    boolean verify(byte[] password, Credential credential, Limits limits);
}
