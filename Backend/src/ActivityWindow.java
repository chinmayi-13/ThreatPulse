import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

// A complete UTC minute for one website and source IP. Only features leave Java.
final class ActivityWindow {
    final int website;
    final String ip;
    final long minute;
    private final Set<String> paths = new HashSet<>();
    int requests, failed, errors;

    ActivityWindow(int website, String ip, long epoch) {
        this.website = website; this.ip = ip; this.minute = Math.floorDiv(epoch, 60) * 60;
        IngestionUtil.ip(ip);
        if (website <= 0) throw new IllegalArgumentException("Invalid website");
    }
    boolean matches(int site, String address, long epoch) {
        return website == site && ip.equals(address) && minute == Math.floorDiv(epoch, 60) * 60;
    }
    void add(String endpoint, int status) {
        if (endpoint == null || endpoint.isBlank() || status < 100 || status > 599)
            throw new IllegalArgumentException("Invalid stored log");
        String path = endpoint.split("\\?", 2)[0];
        if (path.isBlank()) throw new IllegalArgumentException("Invalid endpoint");
        path = path.replaceAll("/+$", "");
        requests++;
        if (status == 401 && path.endsWith("/login")) failed++;
        if (status >= 400) errors++;
        paths.add(path);
    }
    int endpoints() { return paths.size(); }
    double errorRate() { return (double) errors / requests; }
    String json() {
        return "{\"website_id\":" + website + ",\"source_ip\":\"" + ip
            + "\",\"window_start\":\"" + Instant.ofEpochSecond(minute) + "\",\"requests\":" + requests
            + ",\"failed_logins\":" + failed + ",\"unique_endpoints\":" + endpoints()
            + ",\"error_rate\":" + errorRate() + "}";
    }
}
