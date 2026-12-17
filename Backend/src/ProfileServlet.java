import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/profile")
public class ProfileServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        response.setContentType("application/json;charset=UTF-8");
        int userId = (Integer) request.getSession(false).getAttribute("userId");
        String sql = "SELECT username, display_name, role FROM users WHERE user_id = ?";

        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    request.getSession(false).invalidate();
                    response.sendError(401);
                    return;
                }
                String role = rs.getString("role");
                String result = "{\"username\":" + jsonString(rs.getString("username"))
                    + ",\"displayName\":" + jsonString(rs.getString("display_name"))
                    + ",\"role\":" + jsonString(role);
                // Team-wide statistics are never returned to clients.
                if ("Admin".equalsIgnoreCase(role) && "Admin".equalsIgnoreCase(
                        String.valueOf(request.getSession(false).getAttribute("role")))) {
                    try (PreparedStatement stats = con.prepareStatement(
                            "SELECT COUNT(*), AVG(CASE WHEN resolved_at >= detected_at "
                            + "THEN TIMESTAMPDIFF(SECOND, detected_at, resolved_at) END) "
                            + "FROM incidents WHERE status='resolved'");
                         ResultSet totals = stats.executeQuery()) {
                        totals.next();
                        result += ",\"resolvedCount\":" + totals.getLong(1);
                        long seconds = totals.getLong(2);
                        result += ",\"averageResolutionSeconds\":" + (totals.wasNull() ? "null" : Long.toString(seconds));
                    }
                }
                response.getWriter().print(result + "}");
            }
        } catch (SQLException e) {
            log("Profile retrieval failed", e);
            response.sendError(500);
        }
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        request.setCharacterEncoding("UTF-8");
        response.setContentType("text/plain;charset=UTF-8");
        HttpSession session = request.getSession(false);
        int userId = (Integer) session.getAttribute("userId");
        String name = request.getParameter("displayName");
        if (name == null || name.isBlank() || name.trim().length() > 100) {
            response.setStatus(400);
            response.getWriter().print("Enter a display name of 1 to 100 characters.");
            return;
        }
        name = name.trim();
        String sql = "UPDATE users SET display_name = ? WHERE user_id = ?";
        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, name);
            ps.setInt(2, userId);
            ps.executeUpdate();
            session.setAttribute("displayName", name);
            response.getWriter().print("Profile updated.");
        } catch (SQLException e) {
            log("Profile update failed", e);
            response.setStatus(500);
            response.getWriter().print("Unable to save profile.");
        }
    }

    private String jsonString(String value) {
        StringBuilder result = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') result.append('\\').append(c);
            else if (c < 32) result.append(String.format("\\u%04x", (int) c));
            else result.append(c);
        }
        return result.append("\"").toString();
    }
}
