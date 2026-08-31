package pay.security;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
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

@Service
public class CryptoService {

    private static final String KEM_ALGORITHM = "ML-KEM";
    private static final String PROVIDER = "BC";
    private static final String SYMMETRIC_CIPHER = "AESWrap";
    private static final String KEY_ALGORITHM = "AES";
    private static final int AES_KEY_SIZE = 256;
    private static final int ML_KEM_768_ENCAPSULATION_LENGTH = 1088;

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final SecureRandom secureRandom = new SecureRandom();

    public SecretKey newSessionKey() {
        try {
            KeyGenerator kg = KeyGenerator.getInstance(KEY_ALGORITHM);
            kg.init(AES_KEY_SIZE, secureRandom);
            return kg.generateKey();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Failed to generate AES session key", e);
        }
    }

    public byte[] wrapSessionKey(SecretKey sessionKey, PublicKey peer) {
        try {
            KeyGenerator gen = KeyGenerator.getInstance(KEM_ALGORITHM, PROVIDER);
            gen.init(new KEMGenerateSpec(peer, KEY_ALGORITHM), secureRandom);
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) gen.generateKey();

            Cipher kw = Cipher.getInstance(SYMMETRIC_CIPHER, PROVIDER);
            kw.init(Cipher.WRAP_MODE, new SecretKeySpec(est.getEncoded(), KEY_ALGORITHM));
            byte[] wrappedKey = kw.wrap(sessionKey);

            byte[] enc = est.getEncapsulation();
            byte[] wire = new byte[enc.length + wrappedKey.length];
            System.arraycopy(enc, 0, wire, 0, enc.length);
            System.arraycopy(wrappedKey, 0, wire, enc.length, wrappedKey.length);
            return wire;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to wrap session key with ML-KEM-768", e);
        }
    }

    public SecretKey unwrapSessionKey(byte[] wrapped, PrivateKey ours) {
        try {
            if (wrapped == null || wrapped.length <= ML_KEM_768_ENCAPSULATION_LENGTH) {
                throw new IllegalArgumentException("Invalid encapsulated ciphertext length");
            }
            byte[] encapsulation = Arrays.copyOfRange(wrapped, 0, ML_KEM_768_ENCAPSULATION_LENGTH);
            byte[] wrappedKey = Arrays.copyOfRange(wrapped, ML_KEM_768_ENCAPSULATION_LENGTH, wrapped.length);

            KeyGenerator ext = KeyGenerator.getInstance(KEM_ALGORITHM, PROVIDER);
            ext.init(new KEMExtractSpec(ours, encapsulation, KEY_ALGORITHM));
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) ext.generateKey();

            Cipher ku = Cipher.getInstance(SYMMETRIC_CIPHER, PROVIDER);
            ku.init(Cipher.UNWRAP_MODE, new SecretKeySpec(est.getEncoded(), KEY_ALGORITHM));
            return (SecretKey) ku.unwrap(wrappedKey, KEY_ALGORITHM, Cipher.SECRET_KEY);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to unwrap session key with ML-KEM-768", e);
        }
    }

    public String negotiatedKeyEstablishment() {
        return "ML-KEM-768";
    }
}
