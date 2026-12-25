package io.github.apacheborys.keycloak.legacyhash;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Runs src/test/resources/vectors.json: hashes made by real PHP and Symfony
 * (tools/vectors/generate.php), with the default limits of ADR 0011.
 */
class VectorsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @BeforeAll
    static void defaults() {
        TestSupport.configure(Map.of());
    }

    static Stream<Arguments> vectors() throws IOException {
        final List<Arguments> arguments = new ArrayList<>();
        for (final JsonNode v : load().get("vectors")) {
            arguments.add(
                    Arguments.of(
                            v.get("name").asText(),
                            v.get("id").asText(),
                            JSON.writeValueAsString(v.get("credentialData")),
                            JSON.writeValueAsString(v.get("secretData")),
                            v.get("password").asText(),
                            v.get("expected").asBoolean()));
        }
        return arguments.stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("vectors")
    void verifiesLikePhp(
            final String name,
            final String id,
            final String credentialData,
            final String secretData,
            final String password,
            final boolean expected) {
        final boolean actual =
                TestSupport.provider(id)
                        .verify(password, TestSupport.credential(credentialData, secretData));

        assertEquals(expected, actual, name);
    }

    @Test
    void coversEveryRegisteredId() throws IOException {
        final List<String> ids = new ArrayList<>();
        load().get("vectors").forEach(v -> ids.add(v.get("id").asText()));

        for (final String registered : TestSupport.factories().keySet()) {
            assertTrue(ids.contains(registered), "no vector for " + registered);
        }
    }

    static JsonNode load() throws IOException {
        try (InputStream in = VectorsTest.class.getResourceAsStream("/vectors.json")) {
            return JSON.readTree(in);
        }
    }
}
