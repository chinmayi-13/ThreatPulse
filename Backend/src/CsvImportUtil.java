import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

final class CsvImportUtil {
    private CsvImportUtil() {}

    static String fingerprint(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    static String[] parseRow(String line) {
        String[] data = line.split(",", -1);
        if (data.length != 6 || line.contains("\"")) throw new IllegalArgumentException("Invalid CSV row");
        int status = Integer.parseInt(data[4]);
        if (status < 100 || status > 599) throw new IllegalArgumentException("Invalid status");
        data[1] = IngestionUtil.ip(data[1]);
        IngestionUtil.text(data[2], 100, false);
        IngestionUtil.text(data[3], 255, true);
        IngestionUtil.text(data[5], 500, false);
        return data;
    }
}
