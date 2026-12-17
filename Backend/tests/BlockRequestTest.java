public class BlockRequestTest {
    private static int checks;
    private static void check(boolean value) { if (!value) throw new AssertionError("Check " + (checks+1)); checks++; }
    public static void main(String[] args) {
        check(ResponsePolicy.allowedTarget("2,4", 2, 15, "192.0.2.151"));
        check(ResponsePolicy.allowedTarget("2", 2, 15, "2001:db8::123"));
        check(!ResponsePolicy.allowedTarget("2", 4, 15, "192.0.2.151"));
        check(!ResponsePolicy.allowedTarget(null, 2, 15, "192.0.2.151"));
        check(!ResponsePolicy.allowedTarget("2", 2, 15, "127.0.0.1"));
        check(!ResponsePolicy.allowedTarget("2", 2, 15, "::1"));
        check(!ResponsePolicy.allowedTarget("2", 2, 0, "192.0.2.151"));
        check(!ResponsePolicy.allowedTarget("2", 2, 1441, "192.0.2.151"));
        check(!ResponsePolicy.allowedTarget("2", 2, 15, "example.com"));
        check("null".equals(BlockServlet.json(null)));
        check("\"a\\\"b\\\\c\\u000a\"".equals(BlockServlet.json("a\"b\\c\n")));
        System.out.println("BlockRequest: " + checks + " checks passed.");
    }
}
