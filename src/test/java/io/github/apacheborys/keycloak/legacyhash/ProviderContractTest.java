package io.github.apacheborys.keycloak.legacyhash;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.credential.hash.PasswordHashProvider;

/** ADR 0011 rules 1–3 and 6: ids, verify-only, fail closed. */
class ProviderContractTest {

    private static final Set<String> IDS =
            Set.of(
                    "php-argon2",
                    "php-bcrypt",
                    "symfony-message-digest",
                    "symfony-pbkdf2",
                    "md5",
                    "argon",
                    "argon2i",
                    "argon2id",
                    "bcrypt");

    /** Keycloak's own providers; registering one of these ids would shadow it or be shadowed. */
    private static final Set<String> BUILT_IN =
            Set.of("argon2", "pbkdf2", "pbkdf2-sha256", "pbkdf2-sha512");

    @BeforeAll
    static void defaults() {
        TestSupport.configure(Map.of());
    }

    @Test
    void registersExactlyTheCanonicalIdsAndTheAliases() {
        assertEquals(IDS, TestSupport.factories().keySet());
    }

    @Test
    void noIdClashesWithABuiltInProvider() {
        for (final String id : TestSupport.factories().keySet()) {
            assertFalse(BUILT_IN.contains(id), id);
        }
    }

    @Test
    @SuppressWarnings(
            "deprecation") // encode(String, int) is deprecated in Keycloak, but still callable
    void neverEncodes() {
        for (final String id : IDS) {
            final PasswordHashProvider provider = TestSupport.provider(id);

            final UnsupportedOperationException encode =
                    assertThrows(
                            UnsupportedOperationException.class,
                            () -> provider.encode("secret", 1));
            assertTrue(encode.getMessage().contains(id), encode.getMessage());
            assertThrows(
                    UnsupportedOperationException.class,
                    () -> provider.encodedCredential("secret", 1));
        }
    }

    @Test
    void policyIsNeverSatisfiedSoKeycloakRehashes() {
        final var credential =
                TestSupport.credential(
                        "{\"algorithm\":\"md5\",\"hashIterations\":1}",
                        "{\"value\":\"5f4dcc3b5aa765d61d8327deb882cf99\"}");

        for (final String id : IDS) {
            assertFalse(TestSupport.provider(id).policyCheck(null, credential), id);
        }
    }

    @Test
    void nullPasswordOrCredentialIsFalse() {
        final var credential =
                TestSupport.credential(
                        "{\"algorithm\":\"md5\",\"hashIterations\":1}",
                        "{\"value\":\"5f4dcc3b5aa765d61d8327deb882cf99\"}");

        for (final String id : IDS) {
            final PasswordHashProvider provider = TestSupport.provider(id);
            assertFalse(provider.verify(null, credential), id);
            assertFalse(
                    provider.verify(
                            "password",
                            (org.keycloak.models.credential.PasswordCredentialModel) null),
                    id);
        }
    }

    @Test
    void missingValueIsFalse() {
        final var credential =
                TestSupport.credential("{\"algorithm\":\"md5\",\"hashIterations\":1}", "{}");

        assertFalse(TestSupport.provider("md5").verify("password", credential));
    }
}
