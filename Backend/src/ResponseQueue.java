import java.sql.*;
import java.util.logging.Level;
import java.util.logging.Logger;

final class ResponseQueue {
    private ResponseQueue() {}

    // Called only for a newly created rule incident, inside the detector's transaction.
    static boolean request(Connection con, boolean enabled, int duration, RuleEngine.Match match,
                           int threshold, String type, int score) throws SQLException {
        RuleEngine.Attempt trigger = match.trigger();
        if (!ResponsePolicy.allowed(enabled, System.getenv("THREATPULSE_RESPONSE_WEBSITES"),
                trigger.websiteId(), type, score, duration, trigger.ip())) return false;
        Savepoint before = con.setSavepoint();
        try {
            boolean queued = queueLiveEvidence(con, duration, match, threshold, type);
            con.releaseSavepoint(before);
            return queued;
        } catch (SQLException e) {
            // An optional response failure must not discard an otherwise valid incident.
            con.rollback(before);
            Logger.getLogger(ResponseQueue.class.getName()).log(Level.WARNING,
                "Response request failed; incident retained for review", e);
            return false;
        }
    }

    private static boolean queueLiveEvidence(Connection con, int duration, RuleEngine.Match match,
                                             int threshold, String type) throws SQLException {
        RuleEngine.Attempt trigger = match.trigger();
        // Exclude historical detections, CSV imports and future timestamps. Require the
        // triggering event itself to be authenticated live ingestion within the last 120s.
        String recent = "SELECT log_id FROM security_logs WHERE log_id = ? AND website_id = ? "
            + "AND BINARY source_ip = ? AND external_event_id IS NOT NULL "
            + "AND log_time BETWEEN CURRENT_TIMESTAMP - INTERVAL 120 SECOND AND CURRENT_TIMESTAMP";
        try (PreparedStatement ps = con.prepareStatement(recent)) {
            ps.setInt(1, trigger.logId()); ps.setInt(2, trigger.websiteId()); ps.setString(3, trigger.ip());
            try (ResultSet rs = ps.executeQuery()) { if (!rs.next()) return false; }
        }
        // The complete threshold must be backed by live events from this website/IP.
        int count = 0;
        String evidence = "SELECT endpoint, status_code FROM security_logs WHERE website_id = ? "
            + "AND BINARY source_ip = ? AND external_event_id IS NOT NULL "
            + "AND log_time BETWEEN ? AND ? AND log_time <= CURRENT_TIMESTAMP";
        try (PreparedStatement ps = con.prepareStatement(evidence)) {
            ps.setInt(1, trigger.websiteId()); ps.setString(2, trigger.ip());
            ps.setTimestamp(3, Timestamp.valueOf(match.firstInWindow().time()));
            ps.setTimestamp(4, Timestamp.valueOf(trigger.time()));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    if ("dos_flood".equals(type) || (rs.getInt("status_code") == 401
                            && RuleEngine.isLoginEndpoint(rs.getString("endpoint")))) count++;
                }
            }
        }
        if (count < threshold) return false;
        // The settings-row lock held by the rule detector serializes these decisions.
        // Keep terminal history; only unresolved requests reserve the unique slot.
        try (PreparedStatement ps = con.prepareStatement("SELECT block_id FROM blocked_ips "
                + "WHERE website_id = ? AND ip_address = ? AND open_slot = 1 LIMIT 1 FOR UPDATE")) {
            ps.setInt(1, trigger.websiteId()); ps.setString(2, trigger.ip());
            try (ResultSet rs = ps.executeQuery()) { if (rs.next()) return false; }
        }
        String reason = "Automatic request: " + type + "; live trigger log ID " + trigger.logId();
        try (PreparedStatement ps = con.prepareStatement("INSERT INTO blocked_ips "
                + "(website_id, ip_address, reason, duration_minutes, status, blocked_at, expires_at) "
                + "VALUES (?, ?, ?, ?, 'pending', NULL, NULL)")) {
            ps.setInt(1, trigger.websiteId()); ps.setString(2, trigger.ip());
            ps.setString(3, reason); ps.setInt(4, duration);
            return ps.executeUpdate() == 1;
        }
    }
}
