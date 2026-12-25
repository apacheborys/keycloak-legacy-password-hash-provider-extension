package io.github.apacheborys.keycloak.legacyhash;

import java.security.MessageDigest;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * `symfony-pbkdf2`: Symfony's Pbkdf2PasswordHasher. BouncyCastle's generator, because JCA's
 * PBEKeySpec rejects the empty salt Symfony allows.
 */
final class SymfonyPbkdf2Verifier implements Verifier {
    static final SymfonyPbkdf2Verifier INSTANCE = new SymfonyPbkdf2Verifier();

    private static final Map<String, Supplier<Digest>> ALGORITHMS =
            Map.of(
                    "sha1",
                    SHA1Digest::new,
                    "sha256",
                    SHA256Digest::new,
                    "sha384",
                    SHA384Digest::new,
                    "sha512",
                    SHA512Digest::new);
    private static final List<LimitOption> LIMITS =
            List.of(new LimitOption("max-iterations", 1_000_000, Integer.MAX_VALUE));

    private SymfonyPbkdf2Verifier() {}

    @Override
    public String canonicalId() {
        return "symfony-pbkdf2";
    }

    @Override
    public List<LimitOption> limitOptions() {
        return LIMITS;
    }

    @Override
    public boolean verify(final byte[] password, final Credential credential, final Limits limits) {
        credential.allowOnly(Set.of("hashAlgorithm", "iterations", "keyLength", "encoding"));
        final String algorithm = credential.choice("hashAlgorithm", "sha512", ALGORITHMS.keySet());
        final long iterations = credential.number("iterations", 1000, 1, Integer.MAX_VALUE);
        final int keyLength = (int) credential.number("keyLength", 40, 1, 512);
        final String encoding = credential.choice("encoding", "base64", Set.of("base64", "hex"));
        final Digest digest = ALGORITHMS.get(algorithm).get();
        // The cost is iterations per output block: a 512-byte key from sha1 is 26 blocks, 26 times
        // the work.
        final long blocks = (keyLength + digest.getDigestSize() - 1) / digest.getDigestSize();
        limits.check("max-iterations", "iterations x output blocks", iterations * blocks);
        final byte[] expected = credential.decodedValue(encoding);

        final PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(digest);
        generator.init(password, credential.salt(), (int) iterations);
        final byte[] key =
                ((KeyParameter) generator.generateDerivedMacParameters(keyLength * 8)).getKey();
        return MessageDigest.isEqual(key, expected);
    }
}
