package io.github.apacheborys.keycloak.legacyhash;

import java.util.HashMap;
import java.util.Map;
import org.keycloak.Config;

/** The limits of one canonical id: defaults of ADR 0011 rule 5, overridden by SPI options. */
final class Limits {
    private final String id;
    private final Map<String, Long> values;

    private Limits(final String id, final Map<String, Long> values) {
        this.id = id;
        this.values = Map.copyOf(values);
    }

    static Limits defaults(final Verifier verifier) {
        final Map<String, Long> values = new HashMap<>();
        for (final LimitOption option : verifier.limitOptions()) {
            values.put(option.name(), option.defaultValue());
        }
        return new Limits(verifier.canonicalId(), values);
    }

    /** Reads the options; a malformed value fails Keycloak's startup instead of being ignored. */
    static Limits read(final Verifier verifier, final Config.Scope scope) {
        final Map<String, Long> values = new HashMap<>();
        for (final LimitOption option : verifier.limitOptions()) {
            final String raw = scope == null ? null : scope.get(option.name());
            values.put(
                    option.name(),
                    raw == null
                            ? option.defaultValue()
                            : parse(verifier.canonicalId(), option, raw));
        }
        return new Limits(verifier.canonicalId(), values);
    }

    boolean has(final String option) {
        return values.containsKey(option);
    }

    /** The value of an option the verifier declares. */
    long value(final String option) {
        final Long value = values.get(option);
        if (value == null) {
            throw new IllegalArgumentException(id + " has no option " + option);
        }
        return value;
    }

    /** Option name to value, in the order the verifier declares them; for the admin console. */
    Map<String, Long> asMap() {
        return values;
    }

    /**
     * @throws LimitExceededException when {@code value} is over the option's limit
     */
    void check(final String option, final String parameter, final long value) {
        final long max = values.get(option);
        if (value > max) {
            throw new LimitExceededException(id, parameter, value, max);
        }
    }

    private static long parse(final String id, final LimitOption option, final String raw) {
        if (!raw.matches("[0-9]{1,18}")) {
            throw invalid(id, option, raw);
        }
        final long value = Long.parseLong(raw);
        if (value < 1 || value > option.ceiling()) {
            throw invalid(id, option, raw);
        }
        return value;
    }

    private static IllegalStateException invalid(
            final String id, final LimitOption option, final String raw) {
        return new IllegalStateException(
                String.format(
                        "password-hashing %s: option %s must be a whole number from 1 to %d, got"
                                + " '%s'",
                        id, option.name(), option.ceiling(), raw));
    }
}
