import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/client/websites")
public class ClientWebsiteServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        HttpSession session = request.getSession(false);
        if (session == null || session.getAttribute("userId") == null) {
            response.sendError(401);
            return;
        }
        if (!"Client".equalsIgnoreCase((String) session.getAttribute("role"))) {
            response.sendError(403);
            return;
        }

        // Ownership comes from the authenticated session, never the URL.
        String sql = "SELECT website_id, website_name, website_url FROM websites "
                   + "WHERE owner_user_id = ? ORDER BY website_id";
        response.setContentType("application/json;charset=UTF-8");
        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, (Integer) session.getAttribute("userId"));
            try (ResultSet rs = ps.executeQuery()) {
                StringBuilder result = new StringBuilder("[");
                boolean first = true;
                while (rs.next()) {
                    if (!first) result.append(',');
                    first = false;
                    result.append("{\"website_id\":").append(rs.getInt("website_id"))
                        .append(",\"website_name\":").append(jsonString(rs.getString("website_name")))
                        .append(",\"website_url\":").append(jsonString(rs.getString("website_url")))
                        .append('}');
                }
                response.getWriter().print(result.append(']'));
            }
        } catch (SQLException e) {
            log("Client website retrieval failed", e);
            response.sendError(500);
        }
    }

    private String jsonString(String value) {
        if (value == null) return "null";
        StringBuilder result = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') result.append('\\').append(c);
            else if (c < 32) result.append(String.format("\\u%04x", (int) c));
            else result.append(c);
        }
        return result.append('"').toString();
    }
}
