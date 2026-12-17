import java.util.ArrayList;
import java.util.List;

public class DetectionCycleTest {
    private static void check(boolean value) {
        if (!value) throw new AssertionError("Detection cycle check failed");
    }
    public static void main(String[] args) {
        List<String> messages = new ArrayList<>();
        DetectionCycle.run(() -> new DetectionResult(200, "rules ok"),
                           () -> new DetectionResult(200, "ml ok"), messages::add);
        check(messages.equals(List.of("Rules [200]: rules ok", "ML [200]: ml ok")));
        messages.clear();
        DetectionCycle.run(() -> new DetectionResult(200, "rules ok"),
                           () -> new DetectionResult(503, "offline"), messages::add);
        check(messages.equals(List.of("Rules [200]: rules ok", "ML [503]: offline")));
        messages.clear();
        DetectionCycle.run(() -> { throw new IllegalStateException(); },
                           () -> new DetectionResult(200, "ml ok"), messages::add);
        check(messages.equals(List.of("Rules failed: IllegalStateException", "ML [200]: ml ok")));
        System.out.println("DetectionCycle: 3 checks passed.");
    }
}
