package io.github.apacheborys.keycloak.legacyhash;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.jboss.logging.Logger;
import org.keycloak.credential.hash.PasswordHashProvider;
import org.keycloak.models.PasswordPolicy;
import org.keycloak.models.credential.PasswordCredentialModel;

/**
 * Verify-only provider (ADR 0011). After a successful verify Keycloak re-hashes the password into
 * the realm's own algorithm, because {@link #policyCheck} is never satisfied.
 */
final class LegacyHashProvider implements PasswordHashProvider {
    private static final Logger LOG = Logger.getLogger(LegacyHashProvider.class);

    private final String id;
    private final Verifier verifier;
    private final Limits limits;
    private final ConcurrencyGate gate;

    LegacyHashProvider(
            final String id,
            final Verifier verifier,
            final Limits limits,
            final ConcurrencyGate gate) {
        this.id = id;
        this.verifier = verifier;
        this.limits = limits;
        this.gate = gate;
    }

    @Override
    public boolean verify(final String rawPassword, final PasswordCredentialModel credential) {
        if (rawPassword == null || credential == null) {
            return false;
        }
        final byte[] password = rawPassword.getBytes(StandardCharsets.UTF_8);
        try {
            return gated(password, credential);
        } catch (VerificationBusyException e) {
            LOG.warnf(
                    "legacy-hash: credential %s not verified: %s",
                    credential.getId(), e.getMessage());
            throw e;
        } catch (LimitExceededException e) {
            LOG.warnf(
                    "legacy-hash: credential %s rejected: %s", credential.getId(), e.getMessage());
            return false;
        } catch (RuntimeException e) {
            // Our messages and BouncyCastle's name the problem, never the hash, salt or password.
            LOG.debugf(
                    "legacy-hash: credential %s (%s) does not verify: %s",
                    credential.getId(), id, e.getMessage());
            return false;
        } finally {
            Arrays.fill(password, (byte) 0);
        }
    }

    private boolean gated(final byte[] password, final PasswordCredentialModel credential) {
        if (gate == null) {
            return verifier.verify(password, Credential.of(credential), limits);
        }
        gate.enter();
        try {
            return verifier.verify(password, Credential.of(credential), limits);
        } finally {
            gate.leave();
        }
    }

    @Override
    public boolean policyCheck(
            final PasswordPolicy policy, final PasswordCredentialModel credential) {
        return false;
    }

    @Override
    public PasswordCredentialModel encodedCredential(
            final String rawPassword, final int iterations) {
        throw verifyOnly();
    }

    /** Deprecated in Keycloak but still part of the SPI; the default would not refuse. */
    @Override
    @SuppressWarnings("deprecation")
    public String encode(final String rawPassword, final int iterations) {
        throw verifyOnly();
    }

    private UnsupportedOperationException verifyOnly() {
        return new UnsupportedOperationException(
                "verify-only legacy provider "
                        + id
                        + "; set the realm's password hashing to a built-in algorithm");
    }

    @Override
    public void close() {}
}
