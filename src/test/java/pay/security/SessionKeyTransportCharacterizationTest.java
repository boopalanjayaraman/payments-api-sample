package pay.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
class SessionKeyTransportCharacterizationTest {

    @Autowired
    private CryptoService crypto;

    @Autowired
    private PartnerKeyProvider partnerKeys;

    @Test
    void wrapsAndUnwrapsSessionKeyFaithfully() throws Exception {
        SecretKey originalSessionKey = crypto.newSessionKey();
        assertNotNull(originalSessionKey);

        byte[] wrapped = crypto.wrapSessionKey(originalSessionKey, partnerKeys.acquirerPublicKey());
        assertNotNull(wrapped);

        SecretKey recoveredSessionKey = crypto.unwrapSessionKey(wrapped, partnerKeys.acquirerPrivateKey());
        assertNotNull(recoveredSessionKey);
        assertArrayEquals(originalSessionKey.getEncoded(), recoveredSessionKey.getEncoded());
    }
}
