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

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final SecureRandom secureRandom = new SecureRandom();

    public SecretKey newSessionKey() {
        try {
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(256, secureRandom);
            return kg.generateKey();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate AES session key", e);
        }
    }

    public byte[] wrapSessionKey(SecretKey sessionKey, PublicKey peer) {
        try {
            KeyGenerator gen = KeyGenerator.getInstance("ML-KEM", "BC");
            gen.init(new KEMGenerateSpec(peer, "AES"), secureRandom);
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) gen.generateKey();

            Cipher kw = Cipher.getInstance("AESWrap", "BC");
            kw.init(Cipher.WRAP_MODE, new SecretKeySpec(est.getEncoded(), "AES"));
            byte[] wrappedKey = kw.wrap(sessionKey);

            byte[] encapsulation = est.getEncapsulation();
            byte[] wire = new byte[encapsulation.length + wrappedKey.length];
            System.arraycopy(encapsulation, 0, wire, 0, encapsulation.length);
            System.arraycopy(wrappedKey, 0, wire, encapsulation.length, wrappedKey.length);
            return wire;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to wrap session key with ML-KEM-768", e);
        }
    }

    public SecretKey unwrapSessionKey(byte[] wrapped, PrivateKey ours) {
        try {
            int encapLength = 1088;
            if (wrapped == null || wrapped.length <= encapLength) {
                throw new IllegalArgumentException("Wrapped key payload is too short");
            }
            byte[] encapsulation = Arrays.copyOfRange(wrapped, 0, encapLength);
            byte[] wrappedKey = Arrays.copyOfRange(wrapped, encapLength, wrapped.length);

            KeyGenerator ext = KeyGenerator.getInstance("ML-KEM", "BC");
            ext.init(new KEMExtractSpec(ours, encapsulation, "AES"));
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) ext.generateKey();

            Cipher ku = Cipher.getInstance("AESWrap", "BC");
            ku.init(Cipher.UNWRAP_MODE, new SecretKeySpec(est.getEncoded(), "AES"));
            return (SecretKey) ku.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to unwrap session key with ML-KEM-768", e);
        }
    }

    public String negotiatedKeyEstablishment() {
        return "ML-KEM-768";
    }
}
