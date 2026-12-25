package io.github.apacheborys.keycloak.legacyhash;

import org.keycloak.Config;
import org.keycloak.credential.hash.PasswordHashProvider;
import org.keycloak.credential.hash.PasswordHashProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * One registered id. An alias reads its limits from the canonical id's scope, so one option covers both.
 */
public abstract class LegacyHashProviderFactory implements PasswordHashProviderFactory {
    private final String id;
    private final Verifier verifier;
    private Limits limits;

    LegacyHashProviderFactory(final String id, final Verifier verifier) {
        this.id = id;
        this.verifier = verifier;
        this.limits = Limits.defaults(verifier);
    }

    @Override
    public final PasswordHashProvider create(final KeycloakSession session) {
        return new LegacyHashProvider(id, verifier, limits);
    }

    @Override
    public final void init(final Config.Scope scope) {
        final Config.Scope canonical = id.equals(verifier.canonicalId())
            ? scope
            : Config.scope("password-hashing", verifier.canonicalId());
        this.limits = Limits.read(verifier, canonical);
    }

    @Override
    public final void postInit(final KeycloakSessionFactory factory) {
    }

    @Override
    public final void close() {
    }

    @Override
    public final String getId() {
        return id;
    }
}
