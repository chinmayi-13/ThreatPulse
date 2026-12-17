import java.io.IOException;
import java.sql.*;
import java.util.logging.Level;
import java.util.logging.Logger;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/detection/run")
public class DetectionServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        response.setContentType("text/plain;charset=UTF-8");
        response.setHeader("Cache-Control", "no-store");
        // The existing AuthFilter requires a signed-in user. Restrict to our same-origin UI.
        if (!"XMLHttpRequest".equals(request.getHeader("X-Requested-With"))) {
            response.sendError(403);
            return;
        }
        int websiteId;
        try {
            String value = request.getParameter("website_id");
            websiteId = value == null || value.isBlank() ? 0 : Integer.parseInt(value);
            if (websiteId < 0) throw new NumberFormatException();
        } catch (NumberFormatException e) {
            response.setStatus(400);
            response.getWriter().print("Invalid website.");
            return;
        }

        DetectionResult result = runDetection(websiteId);
        response.setStatus(result.status());
        response.getWriter().print(result.message());
    }

    // Shared by the authenticated servlet and the internal scheduler.
    static DetectionResult runDetection(int websiteId) {
        try (Connection con = DBConnection.getConnection()) {
            con.setAutoCommit(false);
            try {
                int threshold, window, blockDuration;
                boolean autoBlock;
                // Lock the singleton settings row to serialize detection runs.
                try (PreparedStatement ps = con.prepareStatement(
                        "SELECT max_login_attempts, detection_window, block_duration, auto_block FROM settings "
                        + "WHERE settings_id = 1 FOR UPDATE"); ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) throw new SQLException("Detection settings missing");
                    threshold = rs.getInt(1);
                    window = rs.getInt(2);
                    blockDuration = rs.getInt(3);
                    autoBlock = rs.getBoolean(4);
                }
                RuleEngine loginEngine = new RuleEngine(threshold, window);
                RuleEngine floodEngine = new RuleEngine(RuleEngine.FLOOD_THRESHOLD,
                    RuleEngine.FLOOD_WINDOW_SECONDS);
                int scanned = 0, failedLogins = 0, created = 0, existing = 0;
                int bruteMatches = 0, floodMatches = 0, payloadMatches = 0, queued = 0;
                String query = "SELECT log_id, website_id, source_ip, username, endpoint, "
                    + "log_time, status_code, request_data FROM security_logs "
                    + "WHERE website_id IS NOT NULL AND log_time IS NOT NULL "
                    + "AND (? = 0 OR website_id = ?) "
                    + "ORDER BY website_id, BINARY source_ip, log_time, log_id";
                try (PreparedStatement ps = con.prepareStatement(query)) {
                    ps.setInt(1, websiteId);
                    ps.setInt(2, websiteId);
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            scanned++;
                            String endpoint = rs.getString("endpoint");
                            RuleEngine.Attempt attempt = new RuleEngine.Attempt(rs.getInt("log_id"),
                                rs.getInt("website_id"), rs.getString("source_ip"),
                                rs.getString("username"), endpoint,
                                rs.getTimestamp("log_time").toLocalDateTime());

                            if (rs.getInt("status_code") == 401 && RuleEngine.isLoginEndpoint(endpoint)) {
                                failedLogins++;
                                RuleEngine.Match match = loginEngine.accept(attempt);
                                if (match != null) {
                                    bruteMatches++;
                                    if (saveIncident(con, match, threshold, window)) {
                                        created++;
                                        if (ResponseQueue.request(con, autoBlock, blockDuration, match,
                                                threshold, "brute_force", RiskScoring.bruteForce(match.count(), match.seconds()).score())) queued++;
                                    } else existing++;
                                }
                            }

                            RuleEngine.Match flood = floodEngine.accept(attempt);
                            if (flood != null) {
                                floodMatches++;
                                String description = "Suspected request flooding. First burst log ID: "
                                    + flood.burstStart().logId();
                                String explanation = flood.count() + " requests in " + flood.seconds()
                                    + " seconds from the same source IP and website. Policy: "
                                    + RuleEngine.FLOOD_THRESHOLD + " requests within "
                                    + RuleEngine.FLOOD_WINDOW_SECONDS + " seconds. Evidence time: "
                                    + flood.firstInWindow().time() + " to " + attempt.time()
                                    + ". Review required.";
                                if (saveNewIncident(con, attempt, "dos_flood", RiskScoring.flooding(flood.count(), flood.seconds()), description, explanation)) {
                                    created++;
                                    if (ResponseQueue.request(con, autoBlock, blockDuration, flood,
                                            RuleEngine.FLOOD_THRESHOLD, "dos_flood", RiskScoring.flooding(flood.count(), flood.seconds()).score())) queued++;
                                } else existing++;
                            }

                            String indicators = RuleEngine.payloadIndicators(endpoint, rs.getString("request_data"));
                            if (!indicators.isEmpty()) {
                                payloadMatches++;
                                String description = "Suspicious payload. Evidence log ID: " + attempt.logId();
                                String explanation = "Possible " + indicators + " pattern in endpoint or request data. "
                                    + "Evidence time: " + attempt.time() + ". Pattern match only; review required.";
                                if (saveNewIncident(con, attempt, "payload", RiskScoring.payload("SQLi and XSS".equals(indicators)), description, explanation)) created++;
                                else existing++;
                            }
                        }
                    }
                }
                con.commit();
                return new DetectionResult(200, "Detection complete. Logs checked: " + scanned
                    + ". Failed login logs checked: " + failedLogins
                    + ". New incidents: " + created + ". Already recorded: " + existing
                    + ". Matches — Brute-force: " + bruteMatches + ", Flooding: " + floodMatches
                    + ", Suspicious payload: " + payloadMatches
                    + ". Login rule: " + threshold + " attempts within " + window + " seconds. Pending block requests created: " + queued + ".");
            } catch (SQLException | RuntimeException e) {
                con.rollback();
                throw e;
            }
        } catch (SQLException | RuntimeException e) {
            Logger.getLogger(DetectionServlet.class.getName()).log(Level.WARNING, "Rule detection failed", e);
            return new DetectionResult(500, "Detection failed. Check server logs.");
        }
    }

    private static boolean saveIncident(Connection con, RuleEngine.Match match, int threshold, int window)
            throws SQLException {
        RuleEngine.Attempt trigger = match.trigger();
        String description = "Suspected brute-force login. First burst log ID: " + match.burstStart().logId();
        String check = "SELECT incident_id FROM incidents WHERE website_id = ? AND source_ip = ? "
            + "AND threat_type = 'brute_force' AND description = ? LIMIT 1 FOR UPDATE";
        try (PreparedStatement ps = con.prepareStatement(check)) {
            ps.setInt(1, trigger.websiteId());
            ps.setString(2, trigger.ip());
            ps.setString(3, description);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return false;
            }
        }
        String explanation = match.count() + " HTTP 401 login requests in " + match.seconds()
            + " seconds from the same source IP and website. Policy: " + threshold
            + " attempts within " + window + " seconds. Evidence time: "
            + match.firstInWindow().time() + " to " + trigger.time()
            + ". Threshold reached at log ID " + trigger.logId() + ". Review required.";
        RiskScoring.Result risk = RiskScoring.bruteForce(match.count(), match.seconds());
        String insert = "INSERT INTO incidents (website_id, threat_type, source_ip, username, "
            + "endpoint, severity, description, explanation, risk_score, status) "
            + "VALUES (?, 'brute_force', ?, ?, ?, ?, ?, ?, ?, 'open')";
        try (PreparedStatement ps = con.prepareStatement(insert)) {
            ps.setInt(1, trigger.websiteId());
            ps.setString(2, trigger.ip());
            ps.setString(3, trigger.username());
            ps.setString(4, trigger.endpoint());
            ps.setString(5, risk.severity());
            ps.setString(6, description);
            ps.setString(7, explanation + " " + risk.explanation());
            ps.setInt(8, risk.score());
            ps.executeUpdate();
        }
        return true;
    }
    // Keep existing brute-force incident keys unchanged. New rules use stable evidence keys.
    private static boolean saveNewIncident(Connection con, RuleEngine.Attempt trigger, String type,
            RiskScoring.Result risk, String description, String explanation) throws SQLException {
        String check = "SELECT incident_id FROM incidents WHERE website_id = ? AND source_ip = ? "
            + "AND threat_type = ? AND description = ? LIMIT 1 FOR UPDATE";
        try (PreparedStatement ps = con.prepareStatement(check)) {
            ps.setInt(1, trigger.websiteId());
            ps.setString(2, trigger.ip());
            ps.setString(3, type);
            ps.setString(4, description);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return false;
            }
        }
        String insert = "INSERT INTO incidents (website_id, threat_type, source_ip, username, "
            + "endpoint, severity, description, explanation, risk_score, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')";
        try (PreparedStatement ps = con.prepareStatement(insert)) {
            ps.setInt(1, trigger.websiteId());
            ps.setString(2, type);
            ps.setString(3, trigger.ip());
            ps.setString(4, trigger.username());
            ps.setString(5, trigger.endpoint());
            ps.setString(6, risk.severity());
            ps.setString(7, description);
            ps.setString(8, explanation + " " + risk.explanation());
            ps.setInt(9, risk.score());
            ps.executeUpdate();
        }
        return true;
    }

}
