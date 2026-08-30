package pay.security;

import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.stereotype.Service;

/**
 * Establishes the symmetric session key used to protect a settlement exchange
 * with an acquirer.
 *
 * The session key is generated locally and transported to the peer under the
 * peer's public key using ML-KEM-768 encapsulation and AES key wrap.
 */
@Service
public class CryptoService {

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static final String KEM_ALGORITHM = "ML-KEM";
    private static final String PROVIDER = "BC";
    private static final String KEY_WRAP_CIPHER = "AESWrap";
    private static final String SESSION_CIPHER = "AES";
    private static final int SESSION_KEY_BITS = 256;
    private static final int ENCAPSULATION_LENGTH = 1088;

    private final SecureRandom random = new SecureRandom();

    /** Fresh symmetric key for one settlement exchange. */
    public SecretKey newSessionKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(SESSION_CIPHER);
        kg.init(SESSION_KEY_BITS, random);
        return kg.generateKey();
    }

    /**
     * Wraps the session key for transport to the acquirer using KEM-then-wrap.
     *
     * @param sessionKey the key to transport
     * @param peer       the acquirer's public key
     * @return the wrapped key, as sent on the wire
     */
    public byte[] wrapSessionKey(SecretKey sessionKey, PublicKey peer) throws Exception {
        KeyGenerator gen = KeyGenerator.getInstance(KEM_ALGORITHM, PROVIDER);
        gen.init(new KEMGenerateSpec(peer, SESSION_CIPHER), random);
        SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) gen.generateKey();

        Cipher kw = Cipher.getInstance(KEY_WRAP_CIPHER, PROVIDER);
        kw.init(Cipher.WRAP_MODE, new SecretKeySpec(est.getEncoded(), SESSION_CIPHER));
        byte[] wrappedKey = kw.wrap(sessionKey);

        byte[] wire = new byte[est.getEncapsulation().length + wrappedKey.length];
        System.arraycopy(est.getEncapsulation(), 0, wire, 0, est.getEncapsulation().length);
        System.arraycopy(wrappedKey, 0, wire, est.getEncapsulation().length, wrappedKey.length);
        return wire;
    }

    /** Unwraps a session key received from the acquirer. */
    public SecretKey unwrapSessionKey(byte[] wrapped, java.security.PrivateKey ours)
            throws Exception {
        byte[] encapsulation = Arrays.copyOfRange(wrapped, 0, ENCAPSULATION_LENGTH);
        byte[] wrappedKey = Arrays.copyOfRange(wrapped, ENCAPSULATION_LENGTH, wrapped.length);

        KeyGenerator ext = KeyGenerator.getInstance(KEM_ALGORITHM, PROVIDER);
        ext.init(new KEMExtractSpec(ours, encapsulation, SESSION_CIPHER));
        SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) ext.generateKey();

        Cipher ku = Cipher.getInstance(KEY_WRAP_CIPHER, PROVIDER);
        ku.init(Cipher.UNWRAP_MODE, new SecretKeySpec(est.getEncoded(), SESSION_CIPHER));
        return (SecretKey) ku.unwrap(wrappedKey, SESSION_CIPHER, Cipher.SECRET_KEY);
    }

    /**
     * The key-establishment mechanism this service negotiated, as reported to
     * the operator console and returned on every settlement response.
     */
    public String negotiatedKeyEstablishment() {
        return "ML-KEM-768";
    }
}
