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

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final KeyPair keyPair;

    public PartnerKeyProvider() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", "BC");
            kpg.initialize(MLKEMParameterSpec.ml_kem_768, new SecureRandom());
            this.keyPair = kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize ML-KEM-768 key pair", e);
        }
    }

    public PublicKey acquirerPublicKey() {
        return keyPair.getPublic();
    }

    public PrivateKey acquirerPrivateKey() {
        return keyPair.getPrivate();
    }

    public String keyType() {
        return "ML-KEM-768";
    }
}
