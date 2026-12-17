import java.util.HashMap;
import java.util.Map;

// Local, single-server protection. Count all attempts, including successful ones.
final class LoginRateLimiter {
    private final int limit;
    private final long windowMillis;
    private final int maxAddresses;
    private final Map<String, Window> windows = new HashMap<>();
    private static final class Window {
        final long started;
        int attempts;
        Window(long started) { this.started = started; }
    }

    LoginRateLimiter(int limit, long windowMillis, int maxAddresses) {
        if (limit < 1 || windowMillis < 1 || maxAddresses < 1) throw new IllegalArgumentException();
        this.limit = limit;
        this.windowMillis = windowMillis;
        this.maxAddresses = maxAddresses;
    }

    synchronized boolean allow(String address, long now) {
        Window window = windows.get(address);
        if (window == null || now - window.started >= windowMillis) {
            windows.entrySet().removeIf(e -> now - e.getValue().started >= windowMillis);
            if (windows.size() >= maxAddresses) return false;
            window = new Window(now);
            windows.put(address, window);
        }
        if (window.attempts >= limit) return false;
        window.attempts++;
        return true;
    }
}
