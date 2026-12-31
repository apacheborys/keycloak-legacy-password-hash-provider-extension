package io.github.apacheborys.keycloak.legacyhash;

import java.security.MessageDigest;
import java.util.List;
import java.util.Set;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * `php-argon2`: PHC argon2i/argon2id from password_hash() and Symfony's native and sodium hashers.
 */
final class PhpArgon2Verifier implements Verifier {
    static final PhpArgon2Verifier INSTANCE = new PhpArgon2Verifier();

    private static final List<LimitOption> LIMITS =
            List.of(
                    new LimitOption("max-memory-kib", 262_144, Integer.MAX_VALUE),
                    new LimitOption("max-iterations", 10, Integer.MAX_VALUE),
                    new LimitOption("max-parallelism", 4, 255),
                    // Each verification holds its memory cost on Keycloak's heap: bound how many
                    // run at
                    // once (TDD-010 §4.7; the spike TASK-086 overloaded two nodes with 20 at 64
                    // MiB).
                    new LimitOption(
                            ConcurrencyGate.MAX_CONCURRENT,
                            Runtime.getRuntime().availableProcessors(),
                            1_024),
                    new LimitOption(ConcurrencyGate.MAX_WAIT_MS, 10_000, 600_000));

    private PhpArgon2Verifier() {}

    @Override
    public String canonicalId() {
        return "php-argon2";
    }

    @Override
    public List<LimitOption> limitOptions() {
        return LIMITS;
    }

    @Override
    public boolean verify(final byte[] password, final Credential credential, final Limits limits) {
        credential.allowOnly(Set.of());
        final PhcArgon2 phc = PhcArgon2.parse(credential.value());
        limits.check("max-memory-kib", "memory (KiB)", phc.memoryKib());
        limits.check("max-iterations", "time cost", phc.iterations());
        limits.check("max-parallelism", "parallelism", phc.parallelism());

        final Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(
                new Argon2Parameters.Builder(phc.type())
                        .withVersion(phc.version())
                        .withMemoryAsKB(phc.memoryKib())
                        .withIterations(phc.iterations())
                        .withParallelism(phc.parallelism())
                        .withSalt(phc.salt())
                        .build());
        final byte[] computed = new byte[phc.hash().length];
        generator.generateBytes(password, computed);
        return MessageDigest.isEqual(computed, phc.hash());
    }
}
