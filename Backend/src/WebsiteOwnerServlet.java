import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/website-owners")
public class WebsiteOwnerServlet extends HttpServlet {
    private boolean admin(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setHeader("Cache-Control", "no-store");
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("userId") == null) { res.sendError(401); return false; }
        if (!"Admin".equalsIgnoreCase(String.valueOf(session.getAttribute("role")))) { res.sendError(403); return false; }
        return true;
    }
    @Override protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (!admin(req, res)) return;
        res.setContentType("application/json;charset=UTF-8");
        try (Connection con = DBConnection.getConnection(); PreparedStatement ps = con.prepareStatement(
            "SELECT user_id, username, display_name FROM users WHERE role='Client' ORDER BY display_name,user_id"); ResultSet rs = ps.executeQuery()) {
            StringBuilder out = new StringBuilder("[");
            while (rs.next()) {
                if (out.length() > 1) out.append(',');
                out.append("{\"user_id\":").append(rs.getInt(1)).append(",\"username\":")
                    .append(BlockServlet.json(rs.getString(2))).append(",\"display_name\":")
                    .append(BlockServlet.json(rs.getString(3))).append('}');
            }
            res.getWriter().print(out.append(']'));
        } catch (SQLException e) { log("Cannot list clients", e); res.sendError(500); }
    }
    @Override protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (!admin(req, res)) return;
        if (!"XMLHttpRequest".equals(req.getHeader("X-Requested-With"))) { res.sendError(403); return; }
        res.setContentType("text/plain;charset=UTF-8");
        try {
            int site = Integer.parseInt(req.getParameter("website_id"));
            int owner = Integer.parseInt(req.getParameter("owner_user_id"));
            if (site <= 0 || owner < 0) throw new IllegalArgumentException();
            // Atomic compare-and-set prevents a stale UI from silently replacing another admin's change.
            int prior = Integer.parseInt(req.getParameter("previous_owner_id"));
            if (prior < 0) throw new IllegalArgumentException();
            try (Connection con = DBConnection.getConnection(); PreparedStatement ps = con.prepareStatement(
                "UPDATE websites SET owner_user_id=NULLIF(?,0) WHERE website_id=? "
                + "AND COALESCE(owner_user_id,0)=? AND (?=0 OR EXISTS (SELECT 1 FROM users WHERE user_id=? AND role='Client'))")) {
                ps.setInt(1, owner); ps.setInt(2, site); ps.setInt(3, prior); ps.setInt(4, owner); ps.setInt(5, owner);
                if (ps.executeUpdate() != 1) { res.setStatus(409); res.getWriter().print("Website or client unavailable, or ownership changed. Refresh and retry."); }
                else res.getWriter().print("Website ownership updated.");
            }
        } catch (IllegalArgumentException e) { res.setStatus(400); res.getWriter().print("Invalid website or client ID."); }
        catch (SQLException e) { log("Cannot assign website", e); res.setStatus(500); res.getWriter().print("Unable to update ownership."); }
    }
}
