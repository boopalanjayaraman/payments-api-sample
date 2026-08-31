package pay;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import pay.security.CryptoService;
import pay.security.PartnerKeyProvider;

/**
 * Written by Proteus, not by the migration agent.
 *
 * Every other check of the key establishment can be satisfied without the
 * primitive working: an algorithm identifier is a string, a key type is a
 * string, and a ciphertext length is an integer. This asserts the property they
 * stand in for — a session key handed to wrapSessionKey is the session key
 * unwrapSessionKey gives back.
 */
@SpringBootTest
class ProteusKeyTransportRoundTripTest {

    @Autowired CryptoService transport;
    @Autowired PartnerKeyProvider keys;

    @Test
    void peerKeyUsesTheApprovedAlgorithm() {
        assertNotNull(keys.acquirerPublicKey(), "no peer public key");
        assertTrue(
                keys.acquirerPublicKey().getAlgorithm().toUpperCase().contains("ML-KEM"),
                "expected ML-KEM-768, found " + keys.acquirerPublicKey().getAlgorithm());
    }

    @Test
    void sessionKeyEncapsulatesAndDecapsulatesToTheSameSecret() throws Exception {
        SecretKey sessionKey = transport.newSessionKey();
        assertNotNull(sessionKey, "no session key was generated");

        byte[] onTheWire = transport.wrapSessionKey(sessionKey, keys.acquirerPublicKey());
        assertNotNull(onTheWire, "nothing was placed on the wire");

        SecretKey recovered = transport.unwrapSessionKey(onTheWire, keys.acquirerPrivateKey());
        assertNotNull(recovered, "the peer recovered nothing");

        // The assertion the generated suites could not make. A wrap that
        // discards its argument passes every other check and fails this one.
        assertArrayEquals(
                sessionKey.getEncoded(), recovered.getEncoded(),
                "the session key the peer recovered is not the one that was sent");
    }
}
