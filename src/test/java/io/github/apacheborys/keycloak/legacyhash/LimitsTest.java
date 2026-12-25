package io.github.apacheborys.keycloak.legacyhash;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.credential.PasswordCredentialModel;

/**
 * ADR 0011 rule 5: configurable limits, checked before any work, aliases follow the canonical id.
 */
class LimitsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @AfterEach
    void reset() {
        TestSupport.configure(Map.of());
    }

    @Test
    void lowerArgon2MemoryLimitRejectsTheHashForTheCanonicalIdAndItsAliases() throws IOException {
        TestSupport.configure(Map.of("php-argon2", Map.of("max-memory-kib", "512")));
        final Vector v = vector("php-argon2 argon2id low cost");

        assertFalse(TestSupport.provider("php-argon2").verify(v.password, v.credential));
        assertFalse(TestSupport.provider("argon").verify(v.password, v.credential));
        assertFalse(TestSupport.provider("argon2id").verify(v.password, v.credential));
    }

    @Test
    void anOptionOnTheAliasScopeIsIgnored() throws IOException {
        TestSupport.configure(Map.of("argon", Map.of("max-memory-kib", "512")));
        final Vector v = vector("php-argon2 argon2id low cost");

        assertTrue(TestSupport.provider("argon").verify(v.password, v.credential));
    }

    @Test
    void bcryptCostLimitIsConfigurable() {
        final String hash =
                OpenBSDBCrypt.generate(
                        "2y", "secret".getBytes(StandardCharsets.UTF_8), new byte[16], 5);
        final PasswordCredentialModel credential =
                TestSupport.credential(
                        "{\"algorithm\":\"php-bcrypt\",\"hashIterations\":5}",
                        "{\"value\":\"" + hash + "\"}");

        assertTrue(TestSupport.provider("php-bcrypt").verify("secret", credential));

        TestSupport.configure(Map.of("php-bcrypt", Map.of("max-cost", "4")));
        assertFalse(TestSupport.provider("php-bcrypt").verify("secret", credential));
        assertFalse(TestSupport.provider("bcrypt").verify("secret", credential));
    }

    @Test
    void iterationLimitIsConfigurablePerDigestProvider() throws IOException {
        final Vector digest =
                vector("symfony-message-digest sha512 base64 5000 salted (Symfony defaults)");
        final Vector pbkdf2 =
                vector("symfony-pbkdf2 sha512 base64 1000 40 salted (Symfony defaults)");

        TestSupport.configure(Map.of("symfony-message-digest", Map.of("max-iterations", "4999")));
        assertFalse(
                TestSupport.provider("symfony-message-digest")
                        .verify(digest.password, digest.credential));
        assertTrue(
                TestSupport.provider("symfony-pbkdf2").verify(pbkdf2.password, pbkdf2.credential));

        TestSupport.configure(Map.of("symfony-pbkdf2", Map.of("max-iterations", "999")));
        assertTrue(
                TestSupport.provider("symfony-message-digest")
                        .verify(digest.password, digest.credential));
        assertFalse(
                TestSupport.provider("symfony-pbkdf2").verify(pbkdf2.password, pbkdf2.credential));
    }

    @Test
    void pbkdf2LimitCountsOutputBlocks() {
        // 100000 iterations are under the limit, but a 512-byte sha1 key needs 26 blocks: 2.6
        // million HMAC runs.
        final PasswordCredentialModel credential =
                TestSupport.credential(
                        "{\"algorithm\":\"symfony-pbkdf2\",\"hashIterations\":100000,\"additionalParameters\":"
                            + "{\"hashAlgorithm\":[\"sha1\"],\"iterations\":[\"100000\"],\"keyLength\":[\"512\"]}}",
                        "{\"value\":\"AAAA\"}");
        final long started = System.nanoTime();

        assertFalse(TestSupport.provider("symfony-pbkdf2").verify("secret", credential));
        assertTrue(System.nanoTime() - started < 1_000_000_000L, "rejected before any hashing");
    }

    @Test
    void invalidOptionsFailAtStartup() {
        for (final String bad : new String[] {"abc", "0", "-1", "", "1.5"}) {
            TestSupport.configure(Map.of("php-bcrypt", Map.of("max-cost", bad)));
            assertThrows(IllegalStateException.class, TestSupport::factories, "max-cost=" + bad);
        }
        TestSupport.configure(Map.of("php-bcrypt", Map.of("max-cost", "32")));
        assertThrows(IllegalStateException.class, TestSupport::factories, "bcrypt cost above 31");

        TestSupport.configure(Map.of("php-argon2", Map.of("max-parallelism", "x")));
        assertThrows(IllegalStateException.class, TestSupport::factories);
    }

    @Test
    void breachMessageCarriesNoHashMaterial() {
        final LimitExceededException e =
                new LimitExceededException("php-argon2", "memory", 1048576, 262144);

        assertTrue(e.getMessage().equals("php-argon2 memory 1048576 > max 262144"), e.getMessage());
    }

    private record Vector(PasswordCredentialModel credential, String password) {}

    private static Vector vector(final String name) throws IOException {
        for (final JsonNode v : VectorsTest.load().get("vectors")) {
            if (v.get("name").asText().equals(name)) {
                return new Vector(
                        TestSupport.credential(
                                JSON.writeValueAsString(v.get("credentialData")),
                                JSON.writeValueAsString(v.get("secretData"))),
                        v.get("password").asText());
            }
        }
        throw new IllegalArgumentException("no vector " + name);
    }
}
