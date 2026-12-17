public class ResponsePolicyTest {
    private static int count;
    private static void check(boolean actual, boolean expected) {
        if (actual != expected) throw new AssertionError("Check " + (count + 1));
        count++;
    }
    private static boolean allowed(boolean enabled, String sites, int website, String type,
                                   int score, int duration, String ip) {
        return ResponsePolicy.allowed(enabled, sites, website, type, score, duration, ip);
    }
    public static void main(String[] args) {
        String ip = "192.0.2.170";
        check(allowed(true,"2",2,"brute_force",70,30,ip), true);
        check(allowed(true,"1, 2",2,"dos_flood",75,30,ip), true);
        check(allowed(false,"2",2,"brute_force",70,30,ip), false);
        check(allowed(true,null,2,"brute_force",70,30,ip), false);
        check(allowed(true,"12",2,"brute_force",70,30,ip), false);
        check(allowed(true,"2",2,"ml_anomaly",99,30,ip), false);
        check(allowed(true,"2",2,"payload",99,30,ip), false);
        check(allowed(true,"2",2,"brute_force",69,30,ip), false);
        check(allowed(true,"2",2,"brute_force",70,0,ip), false);
        check(allowed(true,"2",2,"brute_force",70,1441,ip), false);
        check(allowed(true,"2",2,"brute_force",70,30,"127.0.0.1"), false);
        check(allowed(true,"2",2,"brute_force",70,30,"::1"), false);
        check(allowed(true,"2",2,"brute_force",70,30,"not-an-ip"), false);
        check(allowed(true,"2",2,"brute_force",70,30,"0.0.0.0"), false);
        check(allowed(true,"2",2,"brute_force",101,30,ip), false);
        System.out.println("ResponsePolicy: " + count + " checks passed.");
    }
}
