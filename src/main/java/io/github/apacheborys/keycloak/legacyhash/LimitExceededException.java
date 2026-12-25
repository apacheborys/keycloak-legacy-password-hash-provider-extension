package io.github.apacheborys.keycloak.legacyhash;

/**
 * A cost parameter of a hash is over its configured limit. The message names the parameter, never
 * hash material.
 */
final class LimitExceededException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    LimitExceededException(
            final String id, final String parameter, final long value, final long max) {
        super(id + " " + parameter + " " + value + " > max " + max);
    }
}
