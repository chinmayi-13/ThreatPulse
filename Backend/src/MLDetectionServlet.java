import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.*;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.logging.Level;
import java.util.logging.Logger;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/detection/ml")
public class MLDetectionServlet extends HttpServlet {
    private static final int MAX_LOGS = 5000;
    private static final int MIN_WINDOW_REQUESTS = 5;
    private static final HttpClient HTTP = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(3)).build();
    record Window(int website, String ip, Instant minute, int requests, int failed,
                  int endpoints, double errorRate, boolean anomalous, double score) {}

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setContentType("text/plain;charset=UTF-8");
        res.setHeader("Cache-Control", "no-store");
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("userId") == null) {
            reply(res, 401, "Sign in first."); return;
        }
        if (!"Admin".equalsIgnoreCase((String) session.getAttribute("role")) ||
                !"XMLHttpRequest".equals(req.getHeader("X-Requested-With"))) {
            reply(res, 403, "Admin access required."); return;
        }
        int website;
        try {
            String raw = req.getParameter("website_id");
            website = raw == null || raw.isBlank() ? 0 : Integer.parseInt(raw);
            if (website < 0) throw new NumberFormatException();
        } catch (NumberFormatException e) {
            reply(res, 400, "Invalid website."); return;
        }

        DetectionResult result = runDetection(website);
        reply(res, result.status(), result.message());
    }

    // Shared by manual and scheduled detection.
    static DetectionResult runDetection(int website) {
        // Take a bounded snapshot of all completed minute windows, not the latest N rows.
        // MySQL TIMESTAMP -> Unix seconds avoids guessing the server timezone.
        String sql = "SELECT website_id, source_ip, endpoint, status_code, "
            + "UNIX_TIMESTAMP(log_time) AS epoch FROM security_logs "
            + "WHERE website_id IS NOT NULL AND log_time < FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP()/60)*60) "
            + "AND (? = 0 OR website_id = ?) ORDER BY log_id LIMIT 5001";
        StringBuilder body = new StringBuilder("{\"logs\":[");
        int count = 0;
        Set<Integer> websites = new HashSet<>();
        try (Connection con = DBConnection.getConnection(); PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, website); ps.setInt(2, website);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    if (++count > MAX_LOGS) {
                        return new DetectionResult(413, "ML limit is 5000 logs. Select a website with fewer logs.");
                    }
                    int id = rs.getInt("website_id");
                    String endpoint = rs.getString("endpoint");
                    String ip = rs.getString("source_ip");
                    int status = rs.getInt("status_code");
                    if (id <= 0 || ip == null || ip.isBlank() || endpoint == null || endpoint.isBlank()
                            || status < 100 || status > 599) {
                        return new DetectionResult(422, "ML requires valid IP, endpoint and HTTP status in every selected log.");
                    }
                    websites.add(id);
                    // Do not send query strings, request bodies, usernames or credentials.
                    endpoint = endpoint.split("\\?", 2)[0];
                    if (endpoint.isBlank()) {
                        return new DetectionResult(422, "ML requires a nonempty endpoint path.");
                    }
                    if (count > 1) body.append(',');
                    body.append("{\"website_id\":").append(id)
                        .append(",\"source_ip\":").append(IncidentServlet.quote(ip))
                        .append(",\"endpoint\":").append(IncidentServlet.quote(endpoint))
                        .append(",\"status_code\":").append(status)
                        .append(",\"timestamp\":").append(IncidentServlet.quote(
                            Instant.ofEpochSecond(rs.getLong("epoch")).toString())).append('}');
                }
            }
        } catch (SQLException e) {
            Logger.getLogger(MLDetectionServlet.class.getName()).log(Level.WARNING, "ML log selection failed", e); return new DetectionResult(500, "ML could not read stored logs.");
        }
        if (count == 0) { return new DetectionResult(200, "ML: no logs in completed minute windows."); }
        body.append("]}");
        List<Window> windows;
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:5001/analyze"))
                .timeout(Duration.ofSeconds(30)).header("Content-Type", "application/json")
                .header("Accept", "text/tab-separated-values")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString())).build();
            HttpResponse<String> result = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
            if (result.statusCode() != 200 || !result.headers().firstValue("Content-Type")
                    .orElse("").startsWith("text/tab-separated-values")) {
                return new DetectionResult(502, "ML service rejected the logs or is an older version. Check Flask terminal.");
            }
            windows = parseWindows(result.body(), websites, count);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt(); return new DetectionResult(503, "ML analysis interrupted.");
        } catch (IOException | RuntimeException e) {
            Logger.getLogger(MLDetectionServlet.class.getName()).log(Level.WARNING, "ML service unavailable or invalid response", e);
            return new DetectionResult(503, "ML service unavailable or invalid response. Start the updated Flask service.");
        }
        int anomalies = 0, created = 0, existing = 0, skipped = 0;
        try (Connection con = DBConnection.getConnection()) {
            con.setAutoCommit(false);
            try {
                // Same lock as the rule detector, so repeated/concurrent runs do not duplicate incidents.
                try (PreparedStatement lock = con.prepareStatement(
                        "SELECT settings_id FROM settings WHERE settings_id = 1 FOR UPDATE");
                     ResultSet rs = lock.executeQuery()) {
                    if (!rs.next()) throw new SQLException("Detection settings missing");
                }
                for (Window window : windows) {
                    if (!window.anomalous()) continue;
                    if (window.requests() < MIN_WINDOW_REQUESTS) { skipped++; continue; }
                    anomalies++;
                    if (save(con, window)) created++; else existing++;
                }
                con.commit();
            } catch (SQLException | RuntimeException e) {
                con.rollback(); throw e;
            }
        } catch (SQLException | RuntimeException e) {
            Logger.getLogger(MLDetectionServlet.class.getName()).log(Level.WARNING, "ML incident storage failed", e); return new DetectionResult(500, "ML could not save incidents.");
        }
        return new DetectionResult(200, "ML: " + count + " logs, " + windows.size() + " windows, " + anomalies
            + " anomalies. New incidents: " + created + ". Already recorded: " + existing
            + ". Low-volume anomalous windows skipped: " + skipped
            + " (minimum " + MIN_WINDOW_REQUESTS + " requests). Synthetic baseline; review required.");
    }

    // Flask returns a small, fixed-column machine-readable table for Java.
    static List<Window> parseWindows(String text, Set<Integer> websites, int expectedLogs) {
        List<Window> windows = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        int total = 0;
        for (String line : text.lines().toList()) {
            String[] f = line.split("\t", -1);
            if (f.length != 9) throw new IllegalArgumentException("Invalid ML row");
            int site = Integer.parseInt(f[0]);
            Instant minute = Instant.parse(f[2]);
            int requests = Integer.parseInt(f[3]), failed = Integer.parseInt(f[4]);
            int endpoints = Integer.parseInt(f[5]);
            double rate = Double.parseDouble(f[6]), score = Double.parseDouble(f[8]);
            boolean anomaly = f[7].equals("1");
            if (!websites.contains(site) || f[1].isBlank() || f[1].length() > 45
                    || minute.getEpochSecond() % 60 != 0 || minute.getNano() != 0
                    || requests < 1 || requests > expectedLogs || failed < 0 || failed > requests
                    || endpoints < 1 || endpoints > requests || !Double.isFinite(rate) || rate < 0 || rate > 1
                    || !Double.isFinite(score) || !(f[7].equals("0") || anomaly) || anomaly != (score < 0)
                    || !keys.add(site + "|" + f[1] + "|" + minute)) {
                throw new IllegalArgumentException("Invalid ML result");
            }
            total += requests;
            if (total > expectedLogs) throw new IllegalArgumentException("Unexpected log count");
            windows.add(new Window(site, f[1], minute, requests, failed, endpoints, rate, anomaly, score));
        }
        if (total != expectedLogs) throw new IllegalArgumentException("Incomplete ML results");
        return windows;
    }

    private static boolean save(Connection con, Window w) throws SQLException {
        String description = "Behavioral anomaly. UTC window: " + w.minute();
        try (PreparedStatement ps = con.prepareStatement("SELECT incident_id FROM incidents WHERE website_id = ? "
                + "AND source_ip = ? AND threat_type = 'anomaly' AND description = ? LIMIT 1 FOR UPDATE")) {
            ps.setInt(1, w.website()); ps.setString(2, w.ip()); ps.setString(3, description);
            try (ResultSet rs = ps.executeQuery()) { if (rs.next()) return false; }
        }
        RiskScoring.Result risk = RiskScoring.anomaly(w.failed(), w.errorRate());
        String explanation = String.format(Locale.ROOT,
            "Isolation Forest flagged a one-minute window (UTC %s). Decision score: %.4f. "
            + "Requests: %d; failed logins: %d; unique endpoints: %d; error rate: %.1f%%. "
            + "Synthetic normal baseline. Unusual behavior, not a confirmed attack. Review the full window in logs.",
            w.minute(), w.score(), w.requests(), w.failed(), w.endpoints(), w.errorRate() * 100);
        try (PreparedStatement ps = con.prepareStatement("INSERT INTO incidents "
                + "(website_id, threat_type, source_ip, severity, description, explanation, risk_score, status) "
                + "VALUES (?, 'anomaly', ?, ?, ?, ?, ?, 'open')")) {
            ps.setInt(1, w.website()); ps.setString(2, w.ip());
            ps.setString(3, risk.severity()); ps.setString(4, description);
            ps.setString(5, explanation + " " + risk.explanation());
            ps.setInt(6, risk.score()); ps.executeUpdate();
        }
        return true;
    }

    private static void reply(HttpServletResponse res, int status, String text) throws IOException {
        res.setStatus(status); res.getWriter().print(text);
    }
}
