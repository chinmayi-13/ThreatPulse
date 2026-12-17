// ThreatPulse risk policy v2: heuristic review priority, not attack probability.
public final class RiskScoring {
    private RiskScoring() {}

    public record Result(int score, String severity, String explanation) {}

    public static Result bruteForce() {
        return result(70, "Brute-force rule matched: 70 base points.");
    }

    public static Result flooding() {
        return result(75, "Request flooding rule matched: 75 base points.");
    }

    // A particularly dense observed burst raises priority; never a probability.
    public static Result bruteForce(int count, long seconds) {
        if (count >= 10 && seconds <= 10)
            return result(90, "Brute-force rule matched: 70 base points. At least 10 failures within 10 seconds: +20.");
        return bruteForce();
    }

    public static Result flooding(int count, long seconds) {
        if (count >= 100 && seconds <= 5)
            return result(90, "Request flooding rule matched: 75 base points. At least 100 requests within 5 seconds: +15.");
        return flooding();
    }

    public static Result payload(boolean bothIndicators) {
        int score = 55 + (bothIndicators ? 10 : 0);
        return result(score, "Suspicious payload pattern: 55 base points."
            + (bothIndicators ? " Both SQLi and XSS indicators: +10." : ""));
    }

    public static Result anomaly(int failedLogins, double errorRate) {
        if (failedLogins < 0 || !Double.isFinite(errorRate) || errorRate < 0 || errorRate > 1)
            throw new IllegalArgumentException("Invalid anomaly evidence");
        int score = 40;
        String reason = "ML anomaly: 40 base points.";
        if (errorRate >= 0.5) {
            score += 10;
            reason += " Error rate at least 50%: +10.";
        }
        if (failedLogins >= 5) {
            score += 10;
            reason += " At least 5 failed logins: +10.";
        }
        return result(score, reason);
    }

    public static String severity(int score) {
        if (score < 0 || score > 100) throw new IllegalArgumentException("Invalid risk score");
        if (score >= 90) return "critical";
        if (score >= 70) return "high";
        if (score >= 40) return "medium";
        return "low";
    }

    private static Result result(int score, String reason) {
        return new Result(score, severity(score), "Risk policy v2: " + reason
            + " Total " + score + "/100 (" + severity(score) + "). Heuristic review priority, not attack probability.");
    }
}
