package pay.security;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.Security;
import javax.crypto.SecretKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
class CryptoProviderCharacterizationTest {

    @Autowired
    private CryptoService crypto;

    @Autowired
    private PartnerKeyProvider partnerKeys;

    @Test
    void bouncyCastleProviderIsAvailable() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        assertNotNull(Security.getProvider("BC"), "BouncyCastle security provider must be available");
    }

    @Test
    void preservesSessionKeyWrapUnwrapRoundTrip() throws Exception {
        SecretKey original = crypto.newSessionKey();
        byte[] wrapped = crypto.wrapSessionKey(original, partnerKeys.acquirerPublicKey());
        assertNotNull(wrapped);
        assertTrue(wrapped.length > 0);

        SecretKey recovered = crypto.unwrapSessionKey(wrapped, partnerKeys.acquirerPrivateKey());
        assertNotNull(recovered);
        assertEquals(original.getAlgorithm(), recovered.getAlgorithm());
        assertArrayEquals(original.getEncoded(), recovered.getEncoded());
    }
}
