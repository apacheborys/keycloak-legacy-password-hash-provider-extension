package io.github.apacheborys.keycloak.legacyhash;

import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import org.keycloak.Config;
import org.keycloak.credential.hash.PasswordHashProvider;
import org.keycloak.credential.hash.PasswordHashProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ServerInfoAwareProviderFactory;

/**
 * One registered id. An alias reads its limits from the canonical id's scope, so one option covers
 * both. The admin console shows each id's version, limits and self-test result (Server info,
 * Provider info, password-hashing).
 */
public abstract class LegacyHashProviderFactory
        implements PasswordHashProviderFactory, ServerInfoAwareProviderFactory {
    private static final String VERSION = readVersion();

    private final String id;
    private final Verifier verifier;
    private Limits limits;
    private ConcurrencyGate gate;

    LegacyHashProviderFactory(final String id, final Verifier verifier) {
        this.id = id;
        this.verifier = verifier;
        this.limits = Limits.defaults(verifier);
        // The gate comes in init(): made here from the defaults, it would replace the gate an alias
        // already set up from the operator's options, and the aliases would no longer share one.
    }

    @Override
    public final PasswordHashProvider create(final KeycloakSession session) {
        return new LegacyHashProvider(id, verifier, limits, gate);
    }

    @Override
    public final void init(final Config.Scope scope) {
        final Config.Scope canonical =
                id.equals(verifier.canonicalId())
                        ? scope
                        : Config.scope("password-hashing", verifier.canonicalId());
        this.limits = Limits.read(verifier, canonical);
        this.gate = ConcurrencyGate.of(verifier.canonicalId(), limits);
    }

    @Override
    public final void postInit(final KeycloakSessionFactory factory) {
        SelfTest.result(verifier);
    }

    @Override
    public final Map<String, String> getOperationalInfo() {
        final Map<String, String> info = new LinkedHashMap<>();
        info.put("version", VERSION);
        info.put("self-test", SelfTest.result(verifier));
        info.put(
                "mode",
                "verify-only; Keycloak re-hashes into the realm's algorithm at the first login");
        if (!id.equals(verifier.canonicalId())) {
            info.put("alias-of", verifier.canonicalId());
        }
        new TreeMap<>(limits.asMap())
                .forEach((option, value) -> info.put(option, String.valueOf(value)));
        if (gate != null) {
            info.put("verifications-waited", String.valueOf(gate.waits()));
            info.put("verifications-refused-busy", String.valueOf(gate.refusals()));
        }
        return info;
    }

    @Override
    public final void close() {}

    @Override
    public final String getId() {
        return id;
    }

    private static String readVersion() {
        try (InputStream in =
                LegacyHashProviderFactory.class.getResourceAsStream("version.properties")) {
            final Properties properties = new Properties();
            if (in != null) {
                properties.load(in);
            }
            return properties.getProperty("version", "unknown");
        } catch (IOException e) {
            return "unknown";
        }
    }
}
