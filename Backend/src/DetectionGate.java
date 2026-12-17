import java.util.function.Supplier;

// Cache only successful scheduled runs. Manual runs are never gated.
final class DetectionGate {
    private String lastSuccessful;
    DetectionResult run(String fingerprint, Supplier<DetectionResult> engine) {
        if (fingerprint.equals(lastSuccessful)) return new DetectionResult(200, "Unchanged input; skipped.");
        DetectionResult result = engine.get();
        if (result.status() == 200) lastSuccessful = fingerprint;
        return result;
    }
}
