import java.sql.*;
import java.util.function.Consumer;

final class ScheduledDetection {
    private final DetectionGate rules = new DetectionGate(), ml = new DetectionGate();
    void run(Consumer<String> report) {
        try (Connection con = DBConnection.getConnection(); PreparedStatement ps = con.prepareStatement(
            "SELECT COUNT(*) AS n, COALESCE(MAX(log_id),0) AS last_id, "
            + "COUNT(CASE WHEN log_time < FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP()/60)*60) THEN 1 END) AS completed, "
            + "COALESCE(MAX(CASE WHEN log_time < FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP()/60)*60) THEN log_id END),0) AS completed_id "
            + "FROM security_logs WHERE website_id IS NOT NULL AND log_time IS NOT NULL"); ResultSet rs = ps.executeQuery()) {
            rs.next();
            String input = rs.getLong("n") + ":" + rs.getLong("last_id");
            String completed = rs.getLong("completed") + ":" + rs.getLong("completed_id");
            String policy;
            try (PreparedStatement settings = con.prepareStatement("SELECT max_login_attempts,detection_window,block_duration,auto_block FROM settings WHERE settings_id=1");
                 ResultSet row = settings.executeQuery()) {
                if (!row.next()) throw new SQLException("Detection settings missing");
                policy = row.getInt(1) + ":" + row.getInt(2) + ":" + row.getInt(3) + ":" + row.getBoolean(4);
            }
            DetectionCycle.run(() -> rules.run(input + ":" + policy, () -> DetectionServlet.runDetection(0)),
                () -> ml.run(completed, () -> MLDetectionServlet.runDetection(0)), report);
        } catch (SQLException | RuntimeException e) {
            report.accept("Scheduled detection input check failed: " + e.getClass().getSimpleName());
        }
    }
}
