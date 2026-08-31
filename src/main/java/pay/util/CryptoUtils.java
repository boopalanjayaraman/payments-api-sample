package pay.util;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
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

    private static final String KEM_ALGORITHM = "ML-KEM";
    private static final String PROVIDER = "BC";
    private static final String SYMMETRIC_CIPHER = "AESWrap";
    private static final String KEY_ALGORITHM = "AES";

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CryptoUtils() {
    }

    public static String sha256Hex(String input) {
        if (input == null) {
            return null;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    public static String b64(byte[] raw) {
        if (raw == null) {
            return null;
        }
        return Base64.getEncoder().encodeToString(raw);
    }

    public static byte[] unb64(String s) {
        if (s == null) {
            return null;
        }
        return Base64.getDecoder().decode(s);
    }

    public static byte[] wrapKey(SecretKey key, PublicKey recipient) {
        try {
            KeyGenerator gen = KeyGenerator.getInstance(KEM_ALGORITHM, PROVIDER);
            gen.init(new KEMGenerateSpec(recipient, KEY_ALGORITHM), SECURE_RANDOM);
            SecretKeyWithEncapsulation est = (SecretKeyWithEncapsulation) gen.generateKey();

            Cipher kw = Cipher.getInstance(SYMMETRIC_CIPHER, PROVIDER);
            kw.init(Cipher.WRAP_MODE, new SecretKeySpec(est.getEncoded(), KEY_ALGORITHM));
            byte[] wrappedKey = kw.wrap(key);

            byte[] enc = est.getEncapsulation();
            byte[] wire = new byte[enc.length + wrappedKey.length];
            System.arraycopy(enc, 0, wire, 0, enc.length);
            System.arraycopy(wrappedKey, 0, wire, enc.length, wrappedKey.length);
            return wire;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to wrap key using ML-KEM-768", e);
        }
    }
}
