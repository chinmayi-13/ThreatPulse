import java.time.Instant;

public class IngestionUtilTest {
    static int checks;
    static void check(boolean ok) { if (!ok) throw new AssertionError("Check " + (checks + 1)); checks++; }
    static void rejects(Runnable r) {
        try { r.run(); } catch (IllegalArgumentException e) { checks++; return; }
        throw new AssertionError("Expected rejection");
    }
    public static void main(String[] args) {
        String key = "ab".repeat(32), hash = IngestionUtil.hashKey(key);
        check(hash.length() == 64); check(IngestionUtil.validKey(key, hash));
        check(!IngestionUtil.validKey("cd".repeat(32), hash)); check(!IngestionUtil.validKey(key, null));
        check(!IngestionUtil.validKey("bad", hash));
        check(IngestionUtil.ip("192.0.2.150").equals("192.0.2.150"));
        check(IngestionUtil.ip("2001:db8::1").contains(":"));
        rejects(() -> IngestionUtil.ip("example.com")); rejects(() -> IngestionUtil.ip("256.1.1.1"));
        rejects(() -> IngestionUtil.ip("127.1")); rejects(() -> IngestionUtil.ip("fe80::1%en0"));
        check(IngestionUtil.eventId("550E8400-E29B-41D4-A716-446655440000").equals("550e8400-e29b-41d4-a716-446655440000"));
        rejects(() -> IngestionUtil.eventId("1-1-1-1-1"));
        Instant now = Instant.parse("2026-12-17T12:00:00Z");
        check(IngestionUtil.timestamp(now.toString(), now).equals(now));
        rejects(() -> IngestionUtil.timestamp("2026-12-17 12:00:00", now));
        rejects(() -> IngestionUtil.timestamp(now.plusSeconds(301).toString(), now));
        rejects(() -> IngestionUtil.text("a\nb", 10, false)); rejects(() -> IngestionUtil.text("abc", 2, true));
        check(IngestionUtil.text("", 10, false) == null);
        System.out.println("IngestionUtil: " + checks + " checks passed.");
    }
}
