package pay.security;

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

    private static final String KEY_ESTABLISHMENT_ALGORITHM = "ML-KEM-768";
    private static final int ML_KEM_768_ENCAPSULATION_LENGTH = 1088;

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public SecretKey newSessionKey() {
        try {
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(256, new SecureRandom());
            return kg.generateKey();
        } catch (Exception e) {
            throw new RuntimeException("Failed to generate AES session key", e);
        }
    }

    public byte[] wrapSessionKey(SecretKey sessionKey, PublicKey peer) {
        try {
            KeyGenerator gen = KeyGenerator.getInstance("ML-KEM", "BC");
            gen.init(new KEMGenerateSpec(peer, "AES"), new SecureRandom());
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) gen.generateKey();

            Cipher kw = Cipher.getInstance("AESWrap", "BC");
            kw.init(Cipher.WRAP_MODE, new SecretKeySpec(est.getEncoded(), "AES"));
            byte[] wrappedKey = kw.wrap(sessionKey);

            byte[] wire = new byte[est.getEncapsulation().length + wrappedKey.length];
            System.arraycopy(est.getEncapsulation(), 0, wire, 0, est.getEncapsulation().length);
            System.arraycopy(wrappedKey, 0, wire, est.getEncapsulation().length, wrappedKey.length);
            return wire;
        } catch (Exception e) {
            throw new RuntimeException("Failed to wrap session key with ML-KEM", e);
        }
    }

    public SecretKey unwrapSessionKey(byte[] wrapped, PrivateKey ours) {
        try {
            if (wrapped == null || wrapped.length <= ML_KEM_768_ENCAPSULATION_LENGTH) {
                throw new IllegalArgumentException("Invalid wrapped key length");
            }
            byte[] encapsulation = Arrays.copyOfRange(wrapped, 0, ML_KEM_768_ENCAPSULATION_LENGTH);
            byte[] wrappedKey = Arrays.copyOfRange(wrapped, ML_KEM_768_ENCAPSULATION_LENGTH, wrapped.length);

            KeyGenerator ext = KeyGenerator.getInstance("ML-KEM", "BC");
            ext.init(new KEMExtractSpec(ours, encapsulation, "AES"));
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) ext.generateKey();

            Cipher ku = Cipher.getInstance("AESWrap", "BC");
            ku.init(Cipher.UNWRAP_MODE, new SecretKeySpec(est.getEncoded(), "AES"));
            return (SecretKey) ku.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
        } catch (Exception e) {
            throw new RuntimeException("Failed to unwrap session key with ML-KEM", e);
        }
    }

    public String negotiatedKeyEstablishment() {
        return KEY_ESTABLISHMENT_ALGORITHM;
    }
}
