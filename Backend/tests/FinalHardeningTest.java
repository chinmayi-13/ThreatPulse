public class FinalHardeningTest {
    private static int checks;
    private static void check(boolean ok) { if (!ok) throw new AssertionError("Check " + (checks+1)); checks++; }
    public static void main(String[] args) {
        ActivityWindow w = new ActivityWindow(2, "192.0.2.100", 120);
        for (int i = 0; i < 6001; i++) w.add(i % 2 == 0 ? "/login/?x=1" : "/home", i % 2 == 0 ? 401 : 200);
        check(w.requests == 6001); check(w.failed == 3001); check(w.endpoints() == 2);
        check(Math.abs(w.errorRate() - 3001.0/6001) < 1e-9);
        check(w.matches(2,"192.0.2.100",179)); check(!w.matches(2,"192.0.2.100",180));
        check(!w.matches(3,"192.0.2.100",120)); check(!w.matches(2,"192.0.2.101",120));
        check(w.json().contains("\"requests\":6001"));
        try { w.add("",200); throw new AssertionError("invalid accepted"); } catch (IllegalArgumentException e) { checks++; }
        check(w.requests == 6001);
        DetectionGate gate = new DetectionGate(); int[] runs = {0};
        gate.run("a", () -> {runs[0]++; return new DetectionResult(500,"fail");});
        gate.run("a", () -> {runs[0]++; return new DetectionResult(200,"ok");});
        check(runs[0] == 2);
        check(gate.run("a", () -> {runs[0]++; return new DetectionResult(200,"ok");}).message().contains("skipped"));
        check(runs[0] == 2);
        gate.run("b", () -> {runs[0]++; return new DetectionResult(200,"ok");}); check(runs[0] == 3);
        System.out.println("FinalHardening: " + checks + " checks passed.");
    }
}
