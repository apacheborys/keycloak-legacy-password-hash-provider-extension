package io.github.apacheborys.keycloak.legacyhash;

import java.util.HashMap;
import java.util.Map;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.TreeMap;
import org.keycloak.Config;
import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.hash.PasswordHashProvider;
import org.keycloak.credential.hash.PasswordHashProviderFactory;
import org.keycloak.models.credential.PasswordCredentialModel;

final class TestSupport {

    private TestSupport() {}

    /**
     * SPI options per provider id, as Keycloak would pass them
     * (`--spi-password-hashing--<id>--<key>`).
     */
    static void configure(final Map<String, Map<String, String>> optionsById) {
        Config.init(
                new Config.ConfigProvider() {
                    @Override
                    public String getProvider(final String spi) {
                        return null;
                    }

                    @Override
                    public String getDefaultProvider(final String spi) {
                        return null;
                    }

                    @Override
                    public Config.Scope scope(final String... path) {
                        final String id = path.length > 1 ? path[1] : "";
                        return new MapScope(optionsById.getOrDefault(id, Map.of()));
                    }
                });
    }

    /**
     * Every factory registered in META-INF/services, initialised with the options set by {@link
     * #configure}.
     */
    static Map<String, PasswordHashProviderFactory> factories() {
        final Map<String, PasswordHashProviderFactory> byId = new TreeMap<>();
        for (final PasswordHashProviderFactory factory :
                ServiceLoader.load(PasswordHashProviderFactory.class)) {
            factory.init(Config.scope("password-hashing", factory.getId()));
            byId.put(factory.getId(), factory);
        }
        return byId;
    }

    static PasswordHashProvider provider(final String id) {
        final PasswordHashProviderFactory factory = factories().get(id);
        if (factory == null) {
            throw new IllegalArgumentException("no provider registered for " + id);
        }
        return factory.create(null);
    }

    /** A credential built the way Keycloak builds it from the stored JSON. */
    static PasswordCredentialModel credential(
            final String credentialData, final String secretData) {
        final CredentialModel model = new CredentialModel();
        model.setId("test-credential");
        model.setType(PasswordCredentialModel.TYPE);
        model.setCredentialData(credentialData);
        model.setSecretData(secretData);
        return PasswordCredentialModel.createFromCredentialModel(model);
    }

    /**
     * Compiles against Keycloak 26.0 and 26.8 (26.8 adds root() and deprecates getPropertyNames()).
     */
    @SuppressWarnings("deprecation")
    static final class MapScope implements Config.Scope {
        private final Map<String, String> values;

        MapScope(final Map<String, String> values) {
            this.values = new HashMap<>(values);
        }

        @Override
        public String get(final String key) {
            return values.get(key);
        }

        @Override
        public String get(final String key, final String defaultValue) {
            return values.getOrDefault(key, defaultValue);
        }

        @Override
        public String[] getArray(final String key) {
            final String value = values.get(key);
            return value == null ? null : value.split(",");
        }

        @Override
        public Integer getInt(final String key) {
            return getInt(key, null);
        }

        @Override
        public Integer getInt(final String key, final Integer defaultValue) {
            final String value = values.get(key);
            return value == null ? defaultValue : Integer.valueOf(value);
        }

        @Override
        public Long getLong(final String key) {
            return getLong(key, null);
        }

        @Override
        public Long getLong(final String key, final Long defaultValue) {
            final String value = values.get(key);
            return value == null ? defaultValue : Long.valueOf(value);
        }

        @Override
        public Boolean getBoolean(final String key) {
            return getBoolean(key, null);
        }

        @Override
        public Boolean getBoolean(final String key, final Boolean defaultValue) {
            final String value = values.get(key);
            return value == null ? defaultValue : Boolean.valueOf(value);
        }

        @Override
        public Config.Scope scope(final String... path) {
            return new MapScope(Map.of());
        }

        public Config.Scope root() {
            return this;
        }

        @Override
        public Set<String> getPropertyNames() {
            return values.keySet();
        }
    }
}
