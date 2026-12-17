import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HexFormat;
import java.util.UUID;

final class IngestionUtil {
    private IngestionUtil() {}

    static String hashKey(String key) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(key.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    static boolean validKey(String key, String expectedHash) {
        return key != null && key.matches("[0-9a-f]{64}") && expectedHash != null
            && MessageDigest.isEqual(hashKey(key).getBytes(StandardCharsets.US_ASCII),
                                      expectedHash.getBytes(StandardCharsets.US_ASCII));
    }

    static String eventId(String value) {
        if (value == null || !value.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"))
            throw new IllegalArgumentException("Invalid event_id");
        return UUID.fromString(value).toString();
    }

    static String ip(String value) {
        if (value == null || value.length() > 45) throw new IllegalArgumentException("Invalid source_ip");
        if (value.contains(":")) {
            // Only numeric IPv6 literals: no hostnames, DNS lookups or zone identifiers.
            if (!value.matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException("Invalid source_ip");
            try { return InetAddress.getByName(value).getHostAddress(); }
            catch (java.net.UnknownHostException e) { throw new IllegalArgumentException("Invalid source_ip"); }
        }
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) throw new IllegalArgumentException("Invalid source_ip");
        for (String part : parts) {
            if (!part.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(part) > 255)
                throw new IllegalArgumentException("Invalid source_ip");
        }
        return value;
    }

    static String text(String value, int max, boolean required) {
        if (value == null || value.isEmpty()) {
            if (required) throw new IllegalArgumentException("Required field missing");
            return null;
        }
        if (value.length() > max || value.codePoints().anyMatch(Character::isISOControl)
                || (required && value.isBlank())) throw new IllegalArgumentException("Invalid text field");
        return value;
    }

    static Instant timestamp(String value, Instant now) {
        try {
            if (value == null || value.length() > 40 || !value.endsWith("Z")) throw new DateTimeParseException("UTC required", "", 0);
            Instant time = Instant.parse(value);
            if (time.isBefore(Instant.parse("2000-01-01T00:00:00Z")) || time.isAfter(now.plusSeconds(300)))
                throw new IllegalArgumentException("Timestamp out of range");
            return time;
        } catch (DateTimeParseException e) { throw new IllegalArgumentException("Invalid UTC timestamp"); }
    }
}
