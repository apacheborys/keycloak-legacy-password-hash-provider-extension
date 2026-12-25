package io.github.apacheborys.keycloak.legacyhash;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.credential.hash.PasswordHashProviderFactory;
import org.keycloak.provider.ServerInfoAwareProviderFactory;

/** What the admin console shows under Server info, Provider info, password-hashing (TASK-036). */
class ServerInfoTest {

    @AfterEach
    void reset() {
        TestSupport.configure(Map.of());
    }

    @Test
    void everyIdReportsVersionAndAPassingSelfTest() {
        TestSupport.configure(Map.of());
        for (final Map.Entry<String, PasswordHashProviderFactory> e :
                TestSupport.factories().entrySet()) {
            final Map<String, String> info =
                    ((ServerInfoAwareProviderFactory) e.getValue()).getOperationalInfo();

            assertEquals(SelfTest.OK, info.get("self-test"), e.getKey());
            assertTrue(
                    info.get("version").matches("\\d+\\.\\d+\\.\\d+.*"),
                    e.getKey() + " version " + info.get("version"));
            assertTrue(info.get("mode").startsWith("verify-only"), e.getKey());
        }
    }

    @Test
    void aliasNamesItsCanonicalIdAndShowsItsLimits() {
        TestSupport.configure(Map.of("php-argon2", Map.of("max-memory-kib", "65536")));
        final Map<String, String> alias =
                ((ServerInfoAwareProviderFactory) TestSupport.factories().get("argon"))
                        .getOperationalInfo();
        final Map<String, String> canonical =
                ((ServerInfoAwareProviderFactory) TestSupport.factories().get("php-argon2"))
                        .getOperationalInfo();

        assertEquals("php-argon2", alias.get("alias-of"));
        assertEquals("65536", alias.get("max-memory-kib"));
        assertEquals("10", alias.get("max-iterations"));
        assertFalse(canonical.containsKey("alias-of"));
    }

    @Test
    void selfTestPassesEvenWithLimitsBelowItsHashes() {
        // The self-test checks the algorithm, not the operator's configuration.
        TestSupport.configure(Map.of("php-argon2", Map.of("max-memory-kib", "8")));
        final Map<String, String> info =
                ((ServerInfoAwareProviderFactory) TestSupport.factories().get("php-argon2"))
                        .getOperationalInfo();

        assertEquals(SelfTest.OK, info.get("self-test"));
    }
}
