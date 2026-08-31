package pay;

/**
 * Stands in for the acquirer during handshake tests.
 *
 * The simulator asserts the key type the acquirer presents.
 */
public class PartnerHandshakeMock {

    public static final String EXPECTED_KEY_TYPE = "ML-KEM-768";

    private String lastSeenKeyType;

    /** Called by the handshake under test with the key type it presented. */
    public void handshake(String presentedKeyType) {
        if (!EXPECTED_KEY_TYPE.equals(presentedKeyType)) {
            throw new IllegalArgumentException(
                    "Unsupported key exchange " + presentedKeyType
                            + " (expected " + EXPECTED_KEY_TYPE + ")");
        }
        this.lastSeenKeyType = presentedKeyType;
    }

    public String respond() {
        return expectedKey();
    }

    public String lastSeenKeyType() {
        return lastSeenKeyType;
    }

    private String expectedKey() {
        return EXPECTED_KEY_TYPE;
    }
}
