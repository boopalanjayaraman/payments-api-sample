package pay.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Shared helpers.
 */
public final class CryptoUtils {

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private CryptoUtils() { }

    public static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            // Should never happen; SHA-256 is always available.
            throw new RuntimeException(e);
        }
    }

    public static String b64(byte[] raw) {
        return Base64.getEncoder().encodeToString(raw);
    }

    public static byte[] unb64(String s) {
        return Base64.getDecoder().decode(s);
    }

    /**
     * Wraps a key for the nightly export file using ML-KEM-768 encapsulation and AES key wrap.
     *
     * Kept separate from CryptoService because the export runs outside a request
     * and doesn't have the Spring context.
     */
    public static byte[] wrapKey(SecretKey key, PublicKey recipient) throws Exception {
        KeyGenerator gen = KeyGenerator.getInstance("ML-KEM", "BC");
        gen.init(new KEMGenerateSpec(recipient, "AES"), new SecureRandom());
        SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) gen.generateKey();

        Cipher kw = Cipher.getInstance("AESWrap", "BC");
        kw.init(Cipher.WRAP_MODE, new SecretKeySpec(est.getEncoded(), "AES"));
        byte[] wrappedKey = kw.wrap(key);

        byte[] wire = new byte[est.getEncapsulation().length + wrappedKey.length];
        System.arraycopy(est.getEncapsulation(), 0, wire, 0, est.getEncapsulation().length);
        System.arraycopy(wrappedKey, 0, wire, est.getEncapsulation().length, wrappedKey.length);
        return wire;
    }
}
