import java.io.IOException;
import java.sql.*;
import java.time.Instant;
import java.util.Locale;
import java.util.Set;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/logs/ingest")
public class LogIngestionServlet extends HttpServlet {
    private static final Set<String> FIELDS = Set.of("website_id", "event_id", "timestamp",
        "source_ip", "user", "endpoint", "status_code", "user_agent", "request_data");

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setContentType("text/plain;charset=UTF-8");
        res.setHeader("Cache-Control", "no-store");
        String key = req.getHeader("X-Website-Key");
        if (key == null || !key.matches("[0-9a-f]{64}")) { reply(res, 401, "Invalid website credentials."); return; }
        String type = req.getContentType();
        if (type == null || !type.split(";", 2)[0].trim().toLowerCase(Locale.ROOT).equals("application/x-www-form-urlencoded")) {
            reply(res, 415, "Use application/x-www-form-urlencoded."); return;
        }
        long length = req.getContentLengthLong();
        if (length <= 0 || length > 8192) { reply(res, 413, "Body must be 1 to 8192 bytes with Content-Length."); return; }
        if (req.getQueryString() != null) { reply(res, 400, "Use form body, not query parameters."); return; }
        req.setCharacterEncoding("UTF-8");
        int site, status;
        String event, ip, user, endpoint, agent, data;
        Instant time;
        try {
            for (var field : req.getParameterMap().entrySet()) {
                if (!FIELDS.contains(field.getKey()) || field.getValue().length != 1)
                    throw new IllegalArgumentException("Unknown or repeated field");
            }
            site = Integer.parseInt(req.getParameter("website_id"));
            status = Integer.parseInt(req.getParameter("status_code"));
            if (site <= 0 || status < 100 || status > 599) throw new IllegalArgumentException("Invalid website_id or status_code");
            event = IngestionUtil.eventId(req.getParameter("event_id"));
            ip = IngestionUtil.ip(req.getParameter("source_ip"));
            time = IngestionUtil.timestamp(req.getParameter("timestamp"), Instant.now());
            user = IngestionUtil.text(req.getParameter("user"), 100, false);
            endpoint = IngestionUtil.text(req.getParameter("endpoint"), 255, true);
            if (!endpoint.startsWith("/") || endpoint.contains("?") || endpoint.contains("#"))
                throw new IllegalArgumentException("Use endpoint path only, without query or fragment");
            agent = IngestionUtil.text(req.getParameter("user_agent"), 500, false);
            // Sender must redact credentials and private information before forwarding.
            data = IngestionUtil.text(req.getParameter("request_data"), 1000, false);
        } catch (IllegalArgumentException e) { reply(res, 400, "Invalid log fields. Check integration contract."); return; }

        try (Connection con = DBConnection.getConnection()) {
            con.setAutoCommit(false);
            try {
                String hash = null;
                try (PreparedStatement ps = con.prepareStatement("SELECT ingestion_key_hash FROM websites WHERE website_id = ? FOR UPDATE")) {
                    ps.setInt(1, site);
                    try (ResultSet rs = ps.executeQuery()) { if (rs.next()) hash = rs.getString(1); }
                }
                if (!IngestionUtil.validKey(key, hash)) { con.rollback(); reply(res, 401, "Invalid website credentials."); return; }
                // The website row lock serializes retries for this website. Unique key is a second safeguard.
                boolean duplicate;
                try (PreparedStatement ps = con.prepareStatement("SELECT log_id FROM security_logs WHERE website_id = ? AND external_event_id = ?")) {
                    ps.setInt(1, site); ps.setString(2, event);
                    try (ResultSet rs = ps.executeQuery()) { duplicate = rs.next(); }
                }
                if (!duplicate) {
                    String sql = "INSERT INTO security_logs (website_id, external_event_id, source_ip, username, endpoint, "
                        + "status_code, user_agent, request_data, log_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?, FROM_UNIXTIME(?))";
                    try (PreparedStatement ps = con.prepareStatement(sql)) {
                        ps.setInt(1, site); ps.setString(2, event); ps.setString(3, ip); ps.setString(4, user);
                        ps.setString(5, endpoint); ps.setInt(6, status); ps.setString(7, agent); ps.setString(8, data);
                        ps.setLong(9, time.getEpochSecond()); ps.executeUpdate();
                    }
                }
                con.commit();
                reply(res, duplicate ? 200 : 201, duplicate ? "Event already stored." : "Log stored.");
            } catch (SQLException | RuntimeException e) { con.rollback(); throw e; }
        } catch (SQLException | RuntimeException e) {
            log("Website log ingestion failed", e); reply(res, 500, "Could not store log. Retry later.");
        }
    }

    private static void reply(HttpServletResponse res, int status, String text) throws IOException {
        res.setStatus(status); res.getWriter().print(text);
    }
}
