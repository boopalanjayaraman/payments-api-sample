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
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final KeyPair acquirerKeyPair;

    public PartnerKeyProvider() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", BouncyCastleProvider.PROVIDER_NAME);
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
        return acquirerKeyPair.getPublic().getAlgorithm();
    }
}
