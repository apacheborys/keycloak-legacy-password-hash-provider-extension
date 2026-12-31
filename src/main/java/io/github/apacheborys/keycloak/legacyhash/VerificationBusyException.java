package io.github.apacheborys.keycloak.legacyhash;

/**
 * Too many verifications of one id at once, and no place freed up within the wait. Unlike the other
 * exceptions of a verifier, this one is not "does not verify": the provider lets it through, so the
 * login fails with an error and the user can try again.
 */
final class VerificationBusyException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    VerificationBusyException(final String id, final int permits, final long maxWaitMs) {
        super(
                id
                        + ": "
                        + permits
                        + " verifications already running and none finished within "
                        + maxWaitMs
                        + " ms; see "
                        + ConcurrencyGate.MAX_CONCURRENT
                        + " and "
                        + ConcurrencyGate.MAX_WAIT_MS);
    }
}
