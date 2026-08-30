package pay.security;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.stereotype.Component;

@Component
public class PartnerKeyProvider {

    public static final String KEY_TYPE = "ML_KEM_768_PUBLIC_KEY";

    private final KeyPair acquirerKeyPair;

    public PartnerKeyProvider() {
        try {
            if (Security.getProvider("BC") == null) {
                Security.addProvider(new BouncyCastleProvider());
            }
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", "BC");
            kpg.initialize(MLKEMParameterSpec.ml_kem_768, new SecureRandom());
            this.acquirerKeyPair = kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize ML-KEM-768 key pair", e);
        }
    }

    public PublicKey acquirerPublicKey() {
        return acquirerKeyPair.getPublic();
    }

    public PrivateKey acquirerPrivateKey() {
        return acquirerKeyPair.getPrivate();
    }

    public String keyType() {
        return KEY_TYPE;
    }
}
