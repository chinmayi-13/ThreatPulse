import java.io.IOException;
import java.sql.*;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.Map;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/dashboard")
public class DashboardServlet extends HttpServlet {
    private static final String ACTIVE = "status IN ('open','acknowledged','escalated')";

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setHeader("Cache-Control", "no-store");
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("userId") == null) {
            res.sendError(401); return;
        }
        if (!"Admin".equalsIgnoreCase(String.valueOf(session.getAttribute("role")))) {
            res.sendError(403); return;
        }
        try (Connection con = DBConnection.getConnection()) {
            con.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            con.setAutoCommit(false);
            String result = snapshot(con);
            con.commit();
            res.setContentType("application/json;charset=UTF-8");
            res.getWriter().print(result);
        } catch (SQLException e) {
            log("Unable to load dashboard", e);
            res.setStatus(500);
            res.setContentType("text/plain;charset=UTF-8");
            res.getWriter().print("Unable to load dashboard data.");
        }
    }

    private String snapshot(Connection con) throws SQLException {
        String sql = "SELECT (SELECT COUNT(*) FROM websites) AS websites, "
            + "(SELECT COUNT(DISTINCT website_id) FROM security_logs WHERE external_event_id IS NOT NULL) AS reporting, "
            + "(SELECT COUNT(*) FROM security_logs) AS logs, "
            + "(SELECT COUNT(*) FROM incidents) AS incidents, "
            + "(SELECT COUNT(*) FROM incidents WHERE " + ACTIVE + ") AS active_incidents, "
            + "(SELECT COUNT(*) FROM incidents WHERE " + ACTIVE + " AND severity IN ('high','critical')) AS high_active, "
            + "(SELECT COUNT(*) FROM blocked_ips WHERE status='active' AND blocked_at IS NOT NULL "
            + "AND expires_at > CURRENT_TIMESTAMP) AS active_blocks, "
            + "(SELECT COUNT(*) FROM blocked_ips WHERE status='pending') AS pending_blocks, CURRENT_DATE AS today";
        StringBuilder out = new StringBuilder("{");
        LocalDate today;
        try (PreparedStatement ps = con.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
            rs.next();
            for (String key : new String[]{"websites","reporting","logs","incidents","active_incidents","high_active","active_blocks","pending_blocks"}) {
                if (out.length() > 1) out.append(',');
                out.append(quote(key)).append(':').append(rs.getLong(key));
            }
            today = rs.getDate("today").toLocalDate();
        }
        out.append(",\"severity\":").append(grouped(con, "SELECT severity, COUNT(*) FROM incidents GROUP BY severity"));
        out.append(",\"types\":").append(grouped(con, "SELECT threat_type, COUNT(*) FROM incidents GROUP BY threat_type"));
        LocalDate start = today.minusDays(13);
        Map<LocalDate, Long> incidentDays = daily(con, "incidents", "detected_at", start, today);
        Map<LocalDate, Long> logDays = daily(con, "security_logs", "log_time", start, today);
        out.append(",\"timeline\":[");
        for (LocalDate d = start; !d.isAfter(today); d = d.plusDays(1)) {
            if (!d.equals(start)) out.append(',');
            out.append("{\"date\":").append(quote(d.toString()))
                .append(",\"incidents\":").append(incidentDays.getOrDefault(d, 0L))
                .append(",\"logs\":").append(logDays.getOrDefault(d, 0L)).append('}');
        }
        out.append("],\"recent\":[");
        sql = "SELECT incident_id, threat_type, source_ip, severity, status, detected_at "
            + "FROM incidents ORDER BY detected_at DESC, incident_id DESC LIMIT 6";
        try (PreparedStatement ps = con.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
            boolean first = true;
            while (rs.next()) {
                if (!first) out.append(',');
                first = false;
                out.append("{\"id\":").append(rs.getInt("incident_id"));
                for (String key : new String[]{"threat_type","source_ip","severity","status"}) {
                    out.append(',').append(quote(key)).append(':').append(quote(rs.getString(key)));
                }
                Timestamp time = rs.getTimestamp("detected_at");
                out.append(",\"detected_at\":").append(quote(time == null ? null : time.toInstant().toString())).append('}');
            }
        }
        return out.append("]}").toString();
    }

    private String grouped(Connection con, String sql) throws SQLException {
        StringBuilder out = new StringBuilder("{");
        try (PreparedStatement ps = con.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                if (out.length() > 1) out.append(',');
                String key = rs.getString(1);
                out.append(quote(key == null ? "unknown" : key)).append(':').append(rs.getLong(2));
            }
        }
        return out.append('}').toString();
    }

    // Table and column names are fixed internal constants at the two call sites.
    private Map<LocalDate, Long> daily(Connection con, String table, String column, LocalDate start, LocalDate today) throws SQLException {
        Map<LocalDate, Long> result = new LinkedHashMap<>();
        String sql = "SELECT DATE(" + column + "), COUNT(*) FROM " + table
            + " WHERE " + column + " >= ? AND " + column + " < ? GROUP BY DATE(" + column + ")";
        try (PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setDate(1, Date.valueOf(start)); ps.setDate(2, Date.valueOf(today.plusDays(1)));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) result.put(rs.getDate(1).toLocalDate(), rs.getLong(2));
            }
        }
        return result;
    }

    private static String quote(String value) {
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
}
