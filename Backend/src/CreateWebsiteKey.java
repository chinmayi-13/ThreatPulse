import java.security.SecureRandom;
import java.sql.*;
import java.util.HexFormat;

// Local administrator utility. Re-running for a website rotates its ingestion key.
public class CreateWebsiteKey {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) { System.out.println("Usage: CreateWebsiteKey <website_id>"); return; }
        int site = Integer.parseInt(args[0]);
        if (site <= 0) throw new IllegalArgumentException("Invalid website ID");
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        String key = HexFormat.of().formatHex(random);
        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement("UPDATE websites SET ingestion_key_hash = ? WHERE website_id = ?")) {
            ps.setString(1, IngestionUtil.hashKey(key)); ps.setInt(2, site);
            if (ps.executeUpdate() != 1) { System.out.println("Website not found. No key created."); return; }
        }
        System.out.println("Website " + site + " API key (copy securely; shown once):");
        System.out.println(key);
        System.out.println("Never commit or share in screenshots. Previous key is now invalid.");
    }
}
