package io.github.apacheborys.keycloak.legacyhash;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.provider.ServerInfoAwareProviderFactory;

/** TDD-010 §4.7: argon2 verifications running at once are bounded; beyond the wait, refused. */
class ConcurrencyGateTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @AfterEach
    void reset() {
        TestSupport.configure(Map.of());
    }

    @Test
    void argon2IsBoundedByDefaultAndOtherIdsAreNot() {
        TestSupport.configure(Map.of());
        final Map<String, String> argon2 = info("php-argon2");

        assertEquals(
                String.valueOf(Runtime.getRuntime().availableProcessors()),
                argon2.get("max-concurrent"));
        assertEquals("10000", argon2.get("max-wait-ms"));
        assertEquals("0", argon2.get("verifications-refused-busy"));
        assertNull(info("php-bcrypt").get("max-concurrent"));
    }

    @Test
    void theAliasesShareTheGateOfTheirCanonicalId() {
        TestSupport.configure(Map.of("php-argon2", Map.of("max-concurrent", "2")));
        final Limits limits =
                Limits.read(
                        PhpArgon2Verifier.INSTANCE, Config.scope("password-hashing", "php-argon2"));

        assertSame(
                ConcurrencyGate.of("php-argon2", limits), ConcurrencyGate.of("php-argon2", limits));
    }

    @Test
    void everyIdOfArgon2EndsUpWithTheSameGateAfterKeycloaksStart() throws IOException {
        // Keycloak makes every factory, then inits each: the canonical id and its aliases must
        // share.
        final ConcurrencyGate gate = gate("1", "50");
        final PasswordCredentialModel credential = argon2Credential();
        gate.enter();
        try {
            for (final String id : new String[] {"php-argon2", "argon", "argon2i", "argon2id"}) {
                assertThrows(
                        VerificationBusyException.class,
                        () -> TestSupport.provider(id).verify("password", credential),
                        id);
            }
        } finally {
            gate.leave();
        }
    }

    @Test
    void aVerificationBeyondTheBoundWaitsForAPlace() throws Exception {
        final ConcurrencyGate gate = gate("1", "5000");
        gate.enter();
        final CountDownLatch entered = new CountDownLatch(1);
        final Thread second =
                new Thread(
                        () -> {
                            gate.enter();
                            entered.countDown();
                            gate.leave();
                        });
        second.start();

        assertTrue(waitUntil(() -> gate.waits() == 1), "the second verification waits");
        gate.leave();

        assertTrue(entered.await(5, TimeUnit.SECONDS), "it runs once a place is free");
        second.join();
        assertEquals(0, gate.refusals());
    }

    @Test
    void aVerificationStillWaitingAfterTheWaitIsRefused() {
        final ConcurrencyGate gate = gate("1", "50");
        gate.enter();
        try {
            assertThrows(VerificationBusyException.class, gate::enter);
            assertEquals(1, gate.waits());
            assertEquals(1, gate.refusals());
        } finally {
            gate.leave();
        }
    }

    @Test
    void theProviderLetsABusyRefusalThroughInsteadOfAnsweringWrongPassword() throws IOException {
        final ConcurrencyGate gate = gate("1", "50");
        final PasswordCredentialModel credential = argon2Credential();
        gate.enter();
        try {
            assertThrows(
                    VerificationBusyException.class,
                    () -> TestSupport.provider("argon2id").verify("password", credential));
        } finally {
            gate.leave();
        }
    }

    @Test
    void aFreePlaceLetsTheVerificationRunAndGivesThePlaceBack() throws IOException {
        final ConcurrencyGate gate = gate("1", "50");
        final String password = vector().get("password").asText();

        assertTrue(TestSupport.provider("php-argon2").verify(password, argon2Credential()));
        // The place came back: the next one does not wait.
        gate.enter();
        gate.leave();
        assertEquals(0, gate.waits());
    }

    private static ConcurrencyGate gate(final String permits, final String waitMs) {
        TestSupport.configure(
                Map.of("php-argon2", Map.of("max-concurrent", permits, "max-wait-ms", waitMs)));
        TestSupport.factories(); // the factories create the gate, as Keycloak's start does
        return ConcurrencyGate.of(
                "php-argon2",
                Limits.read(
                        PhpArgon2Verifier.INSTANCE,
                        Config.scope("password-hashing", "php-argon2")));
    }

    private static Map<String, String> info(final String id) {
        return ((ServerInfoAwareProviderFactory) TestSupport.factories().get(id))
                .getOperationalInfo();
    }

    private static JsonNode vector() throws IOException {
        for (final JsonNode v : VectorsTest.load().get("vectors")) {
            if (v.get("name").asText().equals("php-argon2 argon2id low cost")) {
                return v;
            }
        }
        throw new IllegalArgumentException("no argon2 vector");
    }

    private static PasswordCredentialModel argon2Credential() throws IOException {
        final JsonNode v = vector();
        return TestSupport.credential(
                JSON.writeValueAsString(v.get("credentialData")),
                JSON.writeValueAsString(v.get("secretData")));
    }

    private static boolean waitUntil(final java.util.function.BooleanSupplier condition)
            throws InterruptedException {
        for (int i = 0; i < 500; i++) {
            if (condition.getAsBoolean()) {
                return true;
            }
            Thread.sleep(10);
        }
        return false;
    }
}
