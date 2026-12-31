package io.github.apacheborys.keycloak.legacyhash;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Bounds the verifications of one canonical id running at once (keycloak-cluster TDD-010 §4.7). A
 * verification beyond the bound waits, in arrival order, for at most the configured time; then it
 * is refused with {@link VerificationBusyException}, so the login fails with an error, not with
 * "wrong password". The aliases of an id share its gate.
 */
final class ConcurrencyGate {
    static final String MAX_CONCURRENT = "max-concurrent";
    static final String MAX_WAIT_MS = "max-wait-ms";

    private static final Map<String, ConcurrencyGate> BY_ID = new ConcurrentHashMap<>();

    private final String id;
    private final int permits;
    private final long maxWaitMs;
    private final Semaphore semaphore;
    private final AtomicLong waits = new AtomicLong();
    private final AtomicLong refusals = new AtomicLong();

    private ConcurrencyGate(final String id, final int permits, final long maxWaitMs) {
        this.id = id;
        this.permits = permits;
        this.maxWaitMs = maxWaitMs;
        this.semaphore = new Semaphore(permits, true);
    }

    /**
     * The gate of a canonical id, or null when its verifier declares no bound. A changed bound (a
     * new configuration) gives a new gate.
     */
    static ConcurrencyGate of(final String canonicalId, final Limits limits) {
        if (!limits.has(MAX_CONCURRENT)) {
            return null;
        }
        final int permits = (int) limits.value(MAX_CONCURRENT);
        final long maxWaitMs = limits.value(MAX_WAIT_MS);
        return BY_ID.compute(
                canonicalId,
                (key, gate) ->
                        gate != null && gate.permits == permits && gate.maxWaitMs == maxWaitMs
                                ? gate
                                : new ConcurrencyGate(key, permits, maxWaitMs));
    }

    /**
     * Takes a place, waiting if all are taken.
     *
     * @throws VerificationBusyException when no place frees up within the wait
     */
    void enter() {
        if (semaphore.tryAcquire()) {
            return;
        }
        waits.incrementAndGet();
        try {
            if (semaphore.tryAcquire(maxWaitMs, TimeUnit.MILLISECONDS)) {
                return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        refusals.incrementAndGet();
        throw new VerificationBusyException(id, permits, maxWaitMs);
    }

    void leave() {
        semaphore.release();
    }

    /** Verifications that had to wait, since the start. */
    long waits() {
        return waits.get();
    }

    /** Verifications refused after their wait, since the start. */
    long refusals() {
        return refusals.get();
    }
}
