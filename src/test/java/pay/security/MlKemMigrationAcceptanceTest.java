package pay.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import pay.partner.AcquirerClient;

@SpringBootTest
class MlKemMigrationAcceptanceTest {

    @Autowired
    private CryptoService crypto;

    @Autowired
    private PartnerKeyProvider partnerKeys;

    @Autowired
    private AcquirerClient acquirer;

    @Test
    void negotiatedKeyEstablishmentAlgorithmIsMlKem768() {
        assertEquals("ML-KEM-768", crypto.negotiatedKeyEstablishment());
    }

    @Test
    void partnerKeyProviderPresentsMlKem768KeyType() {
        assertEquals("ML-KEM-768", partnerKeys.keyType());
    }

    @Test
    void acquirerClientPresentsMlKem768KeyType() {
        assertEquals("ML-KEM-768", acquirer.presentedKeyType());
    }

    @Test
    void roundTripsSessionKeyWithMlKem768() throws Exception {
        SecretKey original = crypto.newSessionKey();
        byte[] wrapped = crypto.wrapSessionKey(original, partnerKeys.acquirerPublicKey());
        assertNotNull(wrapped);
        assertTrue(wrapped.length > 0, "wrapped payload must be non-empty");

        SecretKey unwrapped = crypto.unwrapSessionKey(wrapped, partnerKeys.acquirerPrivateKey());
        assertNotNull(unwrapped);
        assertEquals("AES", unwrapped.getAlgorithm());
        assertArrayEquals(original.getEncoded(), unwrapped.getEncoded());
    }

    @Test
    void tamperedCiphertextDoesNotRecoverOriginalSecret() throws Exception {
        SecretKey original = crypto.newSessionKey();
        byte[] wrapped = crypto.wrapSessionKey(original, partnerKeys.acquirerPublicKey());
        byte[] tampered = Arrays.copyOf(wrapped, wrapped.length);
        tampered[tampered.length / 2] ^= 0x5c;

        SecretKey recovered = crypto.unwrapSessionKey(tampered, partnerKeys.acquirerPrivateKey());
        if (recovered != null && recovered.getEncoded() != null) {
            assertFalse(Arrays.equals(original.getEncoded(), recovered.getEncoded()),
                    "Tampered ciphertext must not unwrap to original session key");
        }
    }
}
