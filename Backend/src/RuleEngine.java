import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

// Receives records in website, IP, timestamp and log-ID order.
public class RuleEngine {
    public static final int FLOOD_THRESHOLD = 100;
    public static final int FLOOD_WINDOW_SECONDS = 60;

    private static final Pattern SQL_PATTERN = Pattern.compile(
        "\\bunion\\s+(?:all\\s+)?select\\b|\\b(?:drop|alter)\\s+table\\b",
        Pattern.CASE_INSENSITIVE);
    private static final Pattern XSS_PATTERN = Pattern.compile(
        "<\\s*script\\b|\\bjavascript\\s*:", Pattern.CASE_INSENSITIVE);

    // Inspect raw text and one URL-decoded representation. These are heuristic indicators.
    public static String payloadIndicators(String endpoint, String requestData) {
        String raw = (endpoint == null ? "" : endpoint) + "\n"
            + (requestData == null ? "" : requestData);
        String decoded = raw;
        try {
            decoded = URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            // Malformed encoding: still inspect the original text.
        }
        boolean sql = SQL_PATTERN.matcher(raw).find() || SQL_PATTERN.matcher(decoded).find();
        boolean xss = XSS_PATTERN.matcher(raw).find() || XSS_PATTERN.matcher(decoded).find();
        if (sql && xss) return "SQLi and XSS";
        if (sql) return "SQLi";
        if (xss) return "XSS";
        return "";
    }

    private final int threshold;
    private final int windowSeconds;
    private final Deque<Attempt> recent = new ArrayDeque<>();
    private Attempt previous;
    private Attempt burstStart;
    private boolean alerted;

    public RuleEngine(int threshold, int windowSeconds) {
        if (threshold < 1 || windowSeconds < 1) {
            throw new IllegalArgumentException("Invalid detection settings");
        }
        this.threshold = threshold;
        this.windowSeconds = windowSeconds;
    }

    public record Attempt(int logId, int websiteId, String ip, String username,
                          String endpoint, LocalDateTime time) {}
    public record Match(Attempt burstStart, Attempt firstInWindow, Attempt trigger,
                        int count, long seconds) {}

    public static boolean isLoginEndpoint(String endpoint) {
        if (endpoint == null) return false;
        String path = endpoint.split("[?#]", 2)[0].toLowerCase(Locale.ROOT);
        if (path.endsWith("/")) path = path.substring(0, path.length() - 1);
        return path.endsWith("/login");
    }

    // Return one match per burst (a gap greater than the window starts a new burst).
    public Match accept(Attempt next) {
        if (previous == null || previous.websiteId() != next.websiteId()
                || !previous.ip().equals(next.ip())
                || Duration.between(previous.time(), next.time()).getSeconds() > windowSeconds) {
            recent.clear();
            burstStart = next;
            alerted = false;
        }
        previous = next;
        if (alerted) return null;

        while (!recent.isEmpty() && Duration.between(recent.peekFirst().time(), next.time())
                .getSeconds() > windowSeconds) {
            recent.removeFirst();
        }
        recent.addLast(next);
        if (recent.size() < threshold) return null;

        alerted = true;
        Attempt first = recent.peekFirst();
        long seconds = Duration.between(first.time(), next.time()).getSeconds();
        Match match = new Match(burstStart, first, next, recent.size(), seconds);
        recent.clear();
        return match;
    }
}
