package pay.util;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.nio.charset.StandardCharsets;
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class CryptoUtilsCharacterizationTest {

    @BeforeAll
    static void setUpProvider() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    void hashingProducesConsistentSha256Digest() {
        String input = "test-payload-for-settlement-characterization";
        String hash1 = CryptoUtils.sha256Hex(input);
        String hash2 = CryptoUtils.sha256Hex(input);
        assertNotNull(hash1);
        assertEquals(64, hash1.length());
        assertEquals(hash1, hash2);
    }

    @Test
    void base64EncodingRoundTripsCorrectly() {
        byte[] original = "sample-binary-data-for-kems".getBytes(StandardCharsets.UTF_8);
        String encoded = CryptoUtils.b64(original);
        byte[] decoded = CryptoUtils.unb64(encoded);
        assertArrayEquals(original, decoded);
    }

    @Test
    void bouncyCastleProviderIsRegisteredAndActive() {
        assertNotNull(Security.getProvider(BouncyCastleProvider.PROVIDER_NAME));
    }
}
