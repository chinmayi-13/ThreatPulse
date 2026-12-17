import java.net.InetAddress;
import java.util.Arrays;

// A block request is a reviewable decision, not proof of enforcement.
final class ResponsePolicy {
    private ResponsePolicy() {}
    static boolean allowed(boolean enabled, String allowlist, int websiteId,
                           String type, int score, int duration, String ip) {
        return enabled && score >= 70 && score <= 100
            && ("brute_force".equals(type) || "dos_flood".equals(type))
            && allowedTarget(allowlist, websiteId, duration, ip);
    }

    static boolean allowedTarget(String allowlist, int websiteId, int duration, String ip) {
        if (websiteId <= 0 || allowlist == null || duration < 1 || duration > 1440) return false;
        if (Arrays.stream(allowlist.split(",")).map(String::trim)
                .noneMatch(Integer.toString(websiteId)::equals)) return false;
        try {
            // Numeric literal validation prevents hostname lookup.
            InetAddress address = InetAddress.getByName(IngestionUtil.ip(ip));
            return !address.isLoopbackAddress() && !address.isAnyLocalAddress()
                && !address.isMulticastAddress() && !address.isLinkLocalAddress()
                && !"255.255.255.255".equals(ip);
        } catch (Exception e) { return false; }
    }
}
