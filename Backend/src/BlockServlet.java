import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/blocks")
public class BlockServlet extends HttpServlet {
    private boolean admin(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setHeader("Cache-Control", "no-store");
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("userId") == null) {
            reply(res, 401, "Sign in to continue."); return false;
        }
        if (!"Admin".equalsIgnoreCase(String.valueOf(session.getAttribute("role")))) {
            reply(res, 403, "Administrator access required."); return false;
        }
        return true;
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (!admin(req, res)) return;
        String sql = "SELECT b.*, w.website_name FROM blocked_ips b JOIN websites w "
            + "ON b.website_id = w.website_id ORDER BY b.block_id DESC";
        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
            StringBuilder out = new StringBuilder("[");
            while (rs.next()) {
                if (out.length() > 1) out.append(',');
                out.append("{\"block_id\":").append(rs.getInt("block_id"))
                   .append(",\"website_id\":").append(rs.getInt("website_id"))
                   .append(",\"duration_minutes\":").append(rs.getInt("duration_minutes"));
                for (String field : new String[]{"website_name", "ip_address", "reason", "status"})
                    out.append(",\"").append(field).append("\":").append(json(rs.getString(field)));
                for (String field : new String[]{"blocked_at", "expires_at"}) {
                    Timestamp ts = rs.getTimestamp(field);
                    out.append(",\"").append(field).append("\":").append(json(ts == null ? null : ts.toInstant().toString()));
                }
                out.append('}');
            }
            res.setContentType("application/json;charset=UTF-8");
            res.getWriter().print(out.append(']'));
        } catch (SQLException e) { log("Cannot list block requests", e); reply(res, 500, "Unable to load block requests."); }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (!admin(req, res)) return;
        req.setCharacterEncoding("UTF-8");
        String action = req.getParameter("action");
        try (Connection con = DBConnection.getConnection()) {
            if ("cancel".equals(action)) {
                int id = positive(req.getParameter("block_id"));
                // Atomic transition: never cancel a confirmed or already processed block.
                try (PreparedStatement ps = con.prepareStatement("UPDATE blocked_ips SET status='cancelled' "
                        + "WHERE block_id=? AND status='pending' AND blocked_at IS NULL AND expires_at IS NULL")) {
                    ps.setInt(1, id);
                    if (ps.executeUpdate() == 1) reply(res, 200, "Pending request cancelled.");
                    else reply(res, 409, "Only an unprocessed pending request can be cancelled.");
                }
            } else if ("request".equals(action)) {
                int site = positive(req.getParameter("website_id"));
                int duration = positive(req.getParameter("duration_minutes"));
                String ip = IngestionUtil.ip(req.getParameter("ip_address"));
                String reason = IngestionUtil.text(req.getParameter("reason"), 150, true).trim();
                // Manual requests do not depend on the automatic-blocking switch.
                // They still require explicit authorization and a safe numeric IP.
                if (!ResponsePolicy.allowedTarget(System.getenv("THREATPULSE_RESPONSE_WEBSITES"), site, duration, ip)) {
                    reply(res, 400, "Website not authorized for response, unsafe IP, or invalid duration."); return;
                }
                String sql = "INSERT INTO blocked_ips (website_id,ip_address,reason,duration_minutes,status,blocked_at,expires_at) "
                    + "SELECT website_id,?,?,?,'pending',NULL,NULL FROM websites "
                    + "WHERE website_id=? AND ingestion_key_hash IS NOT NULL";
                try (PreparedStatement ps = con.prepareStatement(sql)) {
                    ps.setString(1, ip); ps.setString(2, reason); ps.setInt(3, duration); ps.setInt(4, site);
                    if (ps.executeUpdate() == 1) reply(res, 201, "Pending request saved. Not yet enforced.");
                    else reply(res, 400, "Register the website and configure its ingestion key first.");
                } catch (SQLIntegrityConstraintViolationException e) {
                    reply(res, 409, "An entry already exists for this website and IP. Existing records are retained.");
                }
            } else reply(res, 400, "Unknown action.");
        } catch (IllegalArgumentException e) { reply(res, 400, "Invalid request fields."); }
          catch (SQLException e) { log("Cannot update block request", e); reply(res, 500, "Unable to update block request."); }
    }

    private static int positive(String value) {
        int number = Integer.parseInt(value);
        if (number <= 0) throw new IllegalArgumentException();
        return number;
    }
    private static void reply(HttpServletResponse res, int status, String message) throws IOException {
        res.setStatus(status); res.setContentType("text/plain;charset=UTF-8"); res.getWriter().print(message);
    }
    static String json(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 32) out.append(String.format("\\u%04x", (int)c));
            else out.append(c);
        }
        return out.append('"').toString();
    }
}
