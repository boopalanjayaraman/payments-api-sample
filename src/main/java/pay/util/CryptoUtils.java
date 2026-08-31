package pay.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class CryptoUtils {

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private CryptoUtils() {}

    public static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    public static String b64(byte[] raw) {
        return Base64.getEncoder().encodeToString(raw);
    }

    public static byte[] unb64(String s) {
        return Base64.getDecoder().decode(s);
    }

    public static byte[] wrapKey(SecretKey key, PublicKey recipient) {
        try {
            KeyGenerator gen = KeyGenerator.getInstance("ML-KEM", "BC");
            gen.init(new KEMGenerateSpec(recipient, "AES"), new SecureRandom());
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) gen.generateKey();

            Cipher kw = Cipher.getInstance("AESWrap", "BC");
            kw.init(Cipher.WRAP_MODE, new SecretKeySpec(est.getEncoded(), "AES"));
            byte[] wrappedKey = kw.wrap(key);

            byte[] encap = est.getEncapsulation();
            byte[] wire = new byte[encap.length + wrappedKey.length];
            System.arraycopy(encap, 0, wire, 0, encap.length);
            System.arraycopy(wrappedKey, 0, wire, encap.length, wrappedKey.length);
            return wire;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to wrap key using ML-KEM-768", e);
        }
    }
}
