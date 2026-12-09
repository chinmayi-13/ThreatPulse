import java.security.SecureRandom;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class PasswordUtil {

    private static String hash(String password, byte[] salt)
            throws Exception {

        PBEKeySpec spec = new PBEKeySpec(
            password.toCharArray(), salt, 600000, 256
        );

        SecretKeyFactory factory =
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

        byte[] result = factory.generateSecret(spec).getEncoded();

        spec.clearPassword();

        return Base64.getEncoder().encodeToString(result);
    }

    public static String hashPassword(String password)
            throws Exception {

        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);

        return Base64.getEncoder().encodeToString(salt)
            + ":" + hash(password, salt);
    }

    public static boolean verifyPassword(String password,
                                         String stored)
                                         throws Exception {

        String[] parts = stored.split(":");

        byte[] salt = Base64.getDecoder().decode(parts[0]);

        String calculated = hash(password, salt);

        return MessageDigest.isEqual(
            Base64.getDecoder().decode(calculated),
            Base64.getDecoder().decode(parts[1])
        );
    }
}