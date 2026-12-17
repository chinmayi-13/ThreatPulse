import java.io.IOException;
import java.sql.*;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/incidents")
public class IncidentServlet extends HttpServlet {
    private static final Set<String> STATUSES = Set.of("open", "acknowledged", "escalated", "resolved", "false_positive");
    private static final Set<String> SEVERITIES = Set.of("low", "medium", "high", "critical");
    private static final Pattern EVIDENCE = Pattern.compile("(?:First burst log ID: |Evidence log ID: )(\\d+)$");
    private static final String SELECT = "SELECT i.*, w.website_name FROM incidents i "
            + "LEFT JOIN websites w ON i.website_id = w.website_id";

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        String rawId = req.getParameter("id");
        int id = 0;
        if (rawId != null) {
            try { id = positiveId(rawId); }
            catch (NumberFormatException e) { error(res, 400, "Invalid incident ID."); return; }
        }
        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(SELECT + (id == 0
                 ? " ORDER BY i.detected_at DESC, i.incident_id DESC" : " WHERE i.incident_id = ?"))) {
            if (id != 0) ps.setInt(1, id);
            StringBuilder json = new StringBuilder();
            try (ResultSet rs = ps.executeQuery()) {
                if (id != 0) {
                    if (!rs.next()) { error(res, 404, "Incident not found."); return; }
                    json.append(incidentJson(rs, true, con));
                } else {
                    json.append('[');
                    boolean first = true;
                    while (rs.next()) {
                        if (!first) json.append(',');
                        json.append(incidentJson(rs, false, con));
                        first = false;
                    }
                    json.append(']');
                }
            }
            res.setContentType("application/json;charset=UTF-8");
            res.getWriter().print(json);
        } catch (SQLException e) {
            log("Unable to load incidents", e);
            error(res, 500, "Unable to load incidents. Check server logs.");
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (!"XMLHttpRequest".equals(req.getHeader("X-Requested-With"))) {
            error(res, 403, "Invalid request."); return;
        }
        req.setCharacterEncoding("UTF-8");
        int id;
        try { id = positiveId(req.getParameter("id")); }
        catch (NumberFormatException e) { error(res, 400, "Invalid incident ID."); return; }
        String action = req.getParameter("action");
        String status = req.getParameter("status"), severity = req.getParameter("severity");
        String notes = req.getParameter("notes");
        String sql;
        if ("notes".equals(action)) {
            if (notes == null || notes.length() > 4000) { error(res, 400, "Notes must be at most 4000 characters."); return; }
            sql = "UPDATE incidents SET notes = ? WHERE incident_id = ?";
        } else if ("status".equals(action) || "edit".equals(action)) {
            if (status == null || !STATUSES.contains(status) || ("edit".equals(action)
                    && (severity == null || !SEVERITIES.contains(severity)))) {
                error(res, 400, "Invalid severity or status."); return;
            }
            // Keep original detection description/explanation intact for deduplication.
            sql = "UPDATE incidents SET resolved_at = CASE WHEN ? = 'resolved' "
                + "THEN COALESCE(resolved_at, CURRENT_TIMESTAMP) ELSE NULL END, status = ?"
                + ("edit".equals(action) ? ", severity = ?" : "") + " WHERE incident_id = ?";
        } else { error(res, 400, "Invalid incident action."); return; }
        try (Connection con = DBConnection.getConnection(); PreparedStatement ps = con.prepareStatement(sql)) {
            int index = 1;
            if ("notes".equals(action)) ps.setString(index++, notes);
            else {
                ps.setString(index++, status); ps.setString(index++, status);
                if ("edit".equals(action)) ps.setString(index++, severity);
            }
            ps.setInt(index, id);
            if (ps.executeUpdate() == 0) {
                try (PreparedStatement check = con.prepareStatement("SELECT incident_id FROM incidents WHERE incident_id = ?")) {
                    check.setInt(1, id);
                    try (ResultSet rs = check.executeQuery()) {
                        if (!rs.next()) { error(res, 404, "Incident not found."); return; }
                    }
                }
            }
            res.setContentType("text/plain;charset=UTF-8");
            res.getWriter().print("Incident updated.");
        } catch (SQLException e) {
            log("Unable to update incident", e);
            error(res, 500, "Unable to update incident. Check server logs.");
        }
    }

    private static int positiveId(String raw) {
        int value = Integer.parseInt(raw);
        if (value <= 0) throw new NumberFormatException();
        return value;
    }

    private String incidentJson(ResultSet rs, boolean detail, Connection con) throws SQLException {
        StringBuilder out = new StringBuilder("{\"id\":" + rs.getInt("incident_id"));
        out.append(",\"website_id\":").append(rs.getObject("website_id") == null ? "null" : rs.getInt("website_id"));
        for (String column : new String[]{"website_name", "threat_type", "source_ip", "username", "endpoint", "severity", "status"}) {
            out.append(',').append(quote(column)).append(':').append(quote(rs.getString(column)));
        }
        out.append(",\"detected_at\":").append(quote(time(rs, "detected_at")));
        out.append(",\"risk_score\":").append(rs.getBigDecimal("risk_score"));
        if (detail) {
            for (String column : new String[]{"description", "explanation", "notes"}) {
                out.append(',').append(quote(column)).append(':').append(quote(rs.getString(column)));
            }
            out.append(",\"resolved_at\":").append(quote(time(rs, "resolved_at")));
            out.append(",\"evidence\":").append(evidenceJson(con, rs));
            out.append(",\"window_evidence\":").append(windowEvidenceJson(con, rs));
        }
        return out.append('}').toString();
    }

    private String evidenceJson(Connection con, ResultSet incident) throws SQLException {
        String description = incident.getString("description");
        Matcher matcher = EVIDENCE.matcher(description == null ? "" : description);
        if (!matcher.find()) return "null";
        int logId;
        try { logId = positiveId(matcher.group(1)); }
        catch (NumberFormatException e) { return "null"; }
        // Only retrieve the exact stored log referenced by the detector, not a fabricated excerpt.
        try (PreparedStatement ps = con.prepareStatement("SELECT log_id, log_time, source_ip, username, endpoint, status_code "
                + "FROM security_logs WHERE log_id = ? AND website_id = ? AND source_ip = ?")) {
            ps.setInt(1, logId); ps.setInt(2, incident.getInt("website_id"));
            ps.setString(3, incident.getString("source_ip"));
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return "null";
                return "{\"log_id\":" + rs.getInt("log_id") + ",\"log_time\":" + quote(time(rs, "log_time"))
                    + ",\"source_ip\":" + quote(rs.getString("source_ip")) + ",\"username\":" + quote(rs.getString("username"))
                    + ",\"endpoint\":" + quote(rs.getString("endpoint")) + ",\"status_code\":"
                    + (rs.getObject("status_code") == null ? "null" : rs.getInt("status_code")) + "}";
            }
        }
    }

    // Reconstruct the ML window from current stored logs, not an immutable evidence snapshot.
    private String windowEvidenceJson(Connection con, ResultSet incident) throws SQLException {
        if (!"anomaly".equals(incident.getString("threat_type"))) return "[]";
        String prefix = "Behavioral anomaly. UTC window: ";
        String description = incident.getString("description");
        if (description == null || !description.startsWith(prefix)) return "[]";
        Instant start;
        try { start = Instant.parse(description.substring(prefix.length())); }
        catch (DateTimeParseException e) { return "[]"; }
        if (incident.getObject("website_id") == null) return "[]";
        String sql = "SELECT log_id, log_time, source_ip, username, endpoint, status_code "
            + "FROM security_logs WHERE website_id = ? AND source_ip = ? "
            + "AND log_time >= FROM_UNIXTIME(?) AND log_time < FROM_UNIXTIME(?) "
            + "ORDER BY log_time, log_id LIMIT 100";
        try (PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, incident.getInt("website_id"));
            ps.setString(2, incident.getString("source_ip"));
            ps.setLong(3, start.getEpochSecond());
            ps.setLong(4, start.getEpochSecond() + 60);
            StringBuilder json = new StringBuilder("[");
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    if (json.length() > 1) json.append(',');
                    json.append("{\"log_id\":").append(rs.getInt("log_id"))
                        .append(",\"log_time\":").append(quote(time(rs, "log_time")))
                        .append(",\"source_ip\":").append(quote(rs.getString("source_ip")))
                        .append(",\"username\":").append(quote(rs.getString("username")))
                        .append(",\"endpoint\":").append(quote(rs.getString("endpoint")))
                        .append(",\"status_code\":").append(rs.getObject("status_code") == null ? "null" : rs.getInt("status_code"))
                        .append('}');
                }
            }
            return json.append(']').toString();
        }
    }

    private static String time(ResultSet rs, String column) throws SQLException {
        Timestamp value = rs.getTimestamp(column);
        return value == null ? null : value.toInstant().toString();
    }

    static String quote(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 32 || Character.isSurrogate(c)) out.append(String.format("\\u%04x", (int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    private void error(HttpServletResponse res, int status, String message) throws IOException {
        res.setStatus(status);
        res.setContentType("text/plain;charset=UTF-8");
        res.getWriter().print(message);
    }
}
