import java.util.function.Supplier;
import java.util.function.Consumer;

final class DetectionCycle {
    private DetectionCycle() {}

    // A failure in either engine does not stop the other or future cycles.
    static void run(Supplier<DetectionResult> rules, Supplier<DetectionResult> ml,
                    Consumer<String> report) {
        runEngine("Rules", rules, report);
        if (!Thread.currentThread().isInterrupted()) runEngine("ML", ml, report);
    }

    private static void runEngine(String name, Supplier<DetectionResult> engine,
                                  Consumer<String> report) {
        try {
            DetectionResult result = engine.get();
            report.accept(name + " [" + result.status() + "]: " + result.message());
        } catch (RuntimeException e) {
            report.accept(name + " failed: " + e.getClass().getSimpleName());
        }
    }
}
