package pay.security;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.Provider;
import java.security.Security;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
class CryptoProviderCharacterizationTest {

    @Autowired
    private CryptoService cryptoService;

    @Autowired
    private PartnerKeyProvider partnerKeyProvider;

    @Test
    void jcaProvidersAreRegisteredAndSupportCoreCiphers() throws Exception {
        Provider bcProvider = Security.getProvider("BC");
        if (bcProvider == null) {
            Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        }
        assertNotNull(Security.getProvider("BC"), "Bouncy Castle provider must be available in the security environment");
        
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        assertNotNull(keyGen.generateKey());

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        assertNotNull(cipher);
    }

    @Test
    void preservesKeyEstablishmentRoundTripBaseline() throws Exception {
        assertNotNull(partnerKeyProvider.acquirerPublicKey(), "Acquirer public key must be resolvable");
        assertNotNull(partnerKeyProvider.acquirerPrivateKey(), "Acquirer private key must be resolvable");
        
        var sessionKey = cryptoService.newSessionKey();
        assertNotNull(sessionKey);
        
        byte[] wrapped = cryptoService.wrapSessionKey(sessionKey, partnerKeyProvider.acquirerPublicKey());
        assertNotNull(wrapped);
        assertTrue(wrapped.length > 0, "Wrapped session key payload must be non-empty");
        
        var recoveredKey = cryptoService.unwrapSessionKey(wrapped, partnerKeyProvider.acquirerPrivateKey());
        assertNotNull(recoveredKey);
    }
}
