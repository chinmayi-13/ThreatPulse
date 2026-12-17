import java.nio.charset.StandardCharsets;

public class HardeningTest {
    private static int checks;
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError("Failed check " + (checks + 1));
        checks++;
    }
    private static void invalid(String line) {
        try { CsvImportUtil.parseRow(line); throw new AssertionError("Accepted invalid CSV"); }
        catch (IllegalArgumentException expected) { checks++; }
    }
    public static void main(String[] args) {
        LoginRateLimiter limiter = new LoginRateLimiter(2, 60_000, 2);
        check(limiter.allow("a", 0));
        check(limiter.allow("a", 1));
        check(!limiter.allow("a", 2));
        check(limiter.allow("b", 2));
        check(!limiter.allow("c", 3));
        check(!limiter.allow("a", 59_999));
        check(limiter.allow("c", 60_000));
        check(limiter.allow("a", 60_002));
        String[] row = CsvImportUtil.parseRow("2026-12-17 12:00:00,192.0.2.1,,/home,200,");
        check(row[1].equals("192.0.2.1"));
        check(CsvImportUtil.parseRow("t,2001:db8::1,u,/home,401,agent")[1].contains(":"));
        invalid("t,999.0.0.1,u,/home,200,a");
        invalid("t,example.com,u,/home,200,a");
        invalid("t,192.0.2.1,u,,200,a");
        invalid("t,192.0.2.1,u,/home,999,a");
        invalid("t,192.0.2.1,u,/home,200,\"a\"");
        invalid("t,192.0.2.1,u,/home,200");
        byte[] a = "abc".getBytes(StandardCharsets.UTF_8);
        check(CsvImportUtil.fingerprint(a).equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        check(!CsvImportUtil.fingerprint(a).equals(CsvImportUtil.fingerprint(new byte[]{1})));
        System.out.println("Hardening: " + checks + " checks passed.");
    }
}
