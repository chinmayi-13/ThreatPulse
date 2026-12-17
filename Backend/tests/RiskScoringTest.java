public class RiskScoringTest {
    private static int checks;
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError("Failed check " + (checks + 1));
        checks++;
    }
    public static void main(String[] args) {
        check(RiskScoring.bruteForce().score() == 70);
        check(RiskScoring.flooding().score() == 75);
        check(RiskScoring.payload(false).score() == 55);
        check(RiskScoring.payload(true).score() == 65);
        check(RiskScoring.anomaly(0, 0).score() == 40);
        check(RiskScoring.anomaly(4, 0.49).score() == 40);
        check(RiskScoring.anomaly(5, 0.49).score() == 50);
        check(RiskScoring.anomaly(0, 0.5).score() == 50);
        check(RiskScoring.anomaly(5, 0.5).score() == 60);
        check(RiskScoring.anomaly(100, 1).severity().equals("medium"));
        check(RiskScoring.anomaly(5, 0.5).explanation().contains("Total 60/100"));
        check(RiskScoring.severity(0).equals("low") && RiskScoring.severity(39).equals("low"));
        check(RiskScoring.severity(40).equals("medium") && RiskScoring.severity(69).equals("medium"));
        check(RiskScoring.severity(70).equals("high") && RiskScoring.severity(89).equals("high"));
        check(RiskScoring.severity(90).equals("critical") && RiskScoring.severity(100).equals("critical"));
        try { RiskScoring.anomaly(0, Double.NaN); throw new AssertionError("Expected rejection"); }
        catch (IllegalArgumentException expected) { checks++; }
        check(RiskScoring.bruteForce(10, 10).score() == 90);
        check(RiskScoring.bruteForce(9, 1).score() == 70);
        check(RiskScoring.bruteForce(10, 11).score() == 70);
        check(RiskScoring.flooding(100, 5).severity().equals("critical"));
        check(RiskScoring.flooding(100, 6).score() == 75);
        System.out.println("RiskScoring: " + checks + " checks passed.");
    }
}
