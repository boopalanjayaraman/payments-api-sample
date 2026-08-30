package pay.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import pay.partner.AcquirerClient;

/**
 * Migration acceptance test asserting post-quantum ML-KEM-768 key encapsulation
 * parameters according to FIPS 203. This test must fail on the unmigrated RSA baseline.
 */
@SpringBootTest
class MlKemMigrationAcceptanceTest {

    @Autowired
    private CryptoService crypto;

    @Autowired
    private PartnerKeyProvider partnerKeys;

    @Autowired
    private AcquirerClient acquirer;

    @Test
    void cryptoServiceNegotiatesMlKem768() {
        assertEquals("ML-KEM-768", crypto.negotiatedKeyEstablishment());
    }

    @Test
    void partnerKeyProviderPresentsMlKem768() {
        assertEquals("ML-KEM-768", partnerKeys.keyType());
    }

    @Test
    void acquirerPresentsMlKem768KeyType() {
        assertEquals("ML-KEM-768", acquirer.presentedKeyType());
    }

    @Test
    void sessionEstablishmentProducesMlKem768CiphertextLength() throws Exception {
        SecretKey sessionKey = crypto.newSessionKey();
        byte[] wrapped = acquirer.establishSession(sessionKey);
        assertNotNull(wrapped);
        // FIPS 203 Table 3 defines ML-KEM-768 ciphertext length as 1088 bytes
        assertEquals(1088, wrapped.length, "ML-KEM-768 ciphertext size must be 1088 bytes");
    }
}
