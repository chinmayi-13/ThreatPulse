import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/logs")
public class LogServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request,
                         HttpServletResponse response) throws IOException {
        response.setContentType("application/json;charset=UTF-8");
        response.setHeader("Cache-Control", "no-store");

        int websiteId;
        int statusCode;

        try {
            websiteId = readNumber(request.getParameter("website_id"));
            statusCode = readNumber(request.getParameter("status_code"));

            if (websiteId < 0 || (statusCode != 0 &&
                (statusCode < 100 || statusCode > 599))) {
                throw new NumberFormatException();
            }
        } catch (NumberFormatException e) {
            response.sendError(400, "Invalid log filter");
            return;
        }

        // A zero filter means all websites or all status codes.
        String query = "SELECT l.log_id, l.website_id, w.website_name, "
            + "l.log_time, l.source_ip, l.username, l.endpoint, l.status_code "
            + "FROM security_logs l LEFT JOIN websites w "
            + "ON l.website_id = w.website_id "
            + "WHERE (? = 0 OR l.website_id = ?) "
            + "AND (? = 0 OR l.status_code = ?) "
            + "ORDER BY l.log_time DESC, l.log_id DESC LIMIT 200";

        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(query)) {

            ps.setInt(1, websiteId);
            ps.setInt(2, websiteId);
            ps.setInt(3, statusCode);
            ps.setInt(4, statusCode);

            try (ResultSet rs = ps.executeQuery()) {
                StringBuilder json = new StringBuilder("[");

                while (rs.next()) {
                    if (json.length() > 1) json.append(",");

                    json.append("{");
                    json.append("\"log_id\":").append(rs.getInt("log_id")).append(",");
                    json.append("\"website_name\":").append(jsonString(rs.getString("website_name"))).append(",");
                    json.append("\"log_time\":").append(jsonString(rs.getString("log_time"))).append(",");
                    json.append("\"source_ip\":").append(jsonString(rs.getString("source_ip"))).append(",");
                    json.append("\"username\":").append(jsonString(rs.getString("username"))).append(",");
                    json.append("\"endpoint\":").append(jsonString(rs.getString("endpoint"))).append(",");
                    int status = rs.getInt("status_code");
                    json.append("\"status_code\":").append(rs.wasNull() ? "null" : String.valueOf(status));
                    json.append("}");
                }

                response.getWriter().print(json.append("]").toString());
            }
        } catch (SQLException e) {
            response.setStatus(500);
            response.getWriter().print("{\"error\":\"Unable to retrieve logs\"}");
            log("Log retrieval failed", e);
        }
    }

    private int readNumber(String value) {
        return value == null || value.isBlank() ? 0 : Integer.parseInt(value);
    }

    // Escape quotes, backslashes and control characters for valid JSON.
    private String jsonString(String value) {
        if (value == null) return "null";
        StringBuilder result = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') {
                result.append('\\').append(c);
            } else if (c < 32) {
                result.append(String.format("\\u%04x", (int) c));
            } else {
                result.append(c);
            }
        }
        return result.append("\"").toString();
    }
}
