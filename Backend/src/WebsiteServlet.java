import java.io.IOException;
import java.sql.*;
import java.net.URI;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/websites")
public class WebsiteServlet extends HttpServlet {

    // READ
    public void doGet(HttpServletRequest request,
                      HttpServletResponse response)
                      throws IOException {

        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");

        String query = "SELECT website_id, website_name, website_url, owner_user_id FROM websites";

        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(query);
             ResultSet rs = ps.executeQuery()) {

            StringBuilder json = new StringBuilder("[");

            while (rs.next()) {

                if (json.length() > 1) {
                    json.append(",");
                }

                json.append("{");
                json.append("\"website_id\":")
                    .append(rs.getInt("website_id")).append(",");

                json.append("\"website_name\":")
                    .append(jsonString(rs.getString("website_name")))
                    .append(",");

                json.append("\"website_url\":")
                    .append(jsonString(rs.getString("website_url")))
                    .append(",\"owner_user_id\":").append(rs.getObject("owner_user_id") == null ? "null" : Integer.toString(rs.getInt("owner_user_id")));

                json.append("}");
            }

            json.append("]");
            response.getWriter().println(json.toString());

        } catch (SQLException e) {
            response.setStatus(500);
            response.getWriter().println("{\"error\":\"Database error\"}");
            log("Retrieval failed", e);
        }
    }

    // CREATE
    public void doPost(HttpServletRequest request,
                       HttpServletResponse response)
                       throws IOException {

        saveWebsite(request, response, false);
    }

    // UPDATE
    public void doPut(HttpServletRequest request,
                      HttpServletResponse response)
                      throws IOException {

        saveWebsite(request, response, true);
    }

    // Common method for INSERT and UPDATE
    private void saveWebsite(HttpServletRequest request,
                             HttpServletResponse response,
                             boolean updating)
                             throws IOException {

        request.setCharacterEncoding("UTF-8");
        response.setContentType("text/plain;charset=UTF-8");

        String name = request.getParameter("name");
        String url = request.getParameter("url");

        if (name == null || name.isBlank() || name.length() > 100 ||
            url == null || url.isBlank() || url.length() > 255) {

            response.setStatus(400);
            response.getWriter().println("Invalid website details");
            return;
        }

        try {
            URI uri = new URI(url);

            if (!("http".equalsIgnoreCase(uri.getScheme()) ||
                  "https".equalsIgnoreCase(uri.getScheme())) ||
                uri.getHost() == null ||
                uri.getUserInfo() != null) {

                throw new IllegalArgumentException();
            }

        } catch (Exception e) {
            response.setStatus(400);
            response.getWriter().println("Invalid website URL");
            return;
        }

        String query;

        if (updating) {
            query = "UPDATE websites SET website_name = ?, website_url = ? WHERE website_id = ?";
        } else {
            query = "INSERT INTO websites (website_name, website_url) VALUES (?, ?)";
        }

        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(query)) {

            ps.setString(1, name.trim());
            ps.setString(2, url.trim());

            if (updating) {
                ps.setInt(3, Integer.parseInt(request.getParameter("id")));
            }

            int rows = ps.executeUpdate();

            if (rows == 0) {
                response.setStatus(404);
                response.getWriter().println("Website not found");
                return;
            }

            response.setStatus(updating ? 200 : 201);

            response.getWriter().println(
                updating ? "Website updated" : "Website registered"
            );

        } catch (NumberFormatException e) {
            response.setStatus(400);
            response.getWriter().println("Invalid website ID");

        } catch (SQLException e) {
            response.setStatus(500);
            response.getWriter().println("Database error");
            log("Save failed", e);
        }
    }

    // DELETE
    public void doDelete(HttpServletRequest request,
                         HttpServletResponse response)
                         throws IOException {

        response.setContentType("text/plain;charset=UTF-8");

        String query = "DELETE FROM websites WHERE website_id = ?";

        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(query)) {

            int id = Integer.parseInt(request.getParameter("id"));

            ps.setInt(1, id);

            int rows = ps.executeUpdate();

            if (rows == 0) {
                response.setStatus(404);
                response.getWriter().println("Website not found");
            } else {
                response.getWriter().println("Website removed");
            }

        } catch (NumberFormatException e) {
            response.setStatus(400);
            response.getWriter().println("Invalid website ID");

        } catch (SQLException e) {

            if (e.getErrorCode() == 1451) {
                response.setStatus(409);
                response.getWriter().println(
                    "Cannot remove a website with linked security records."
                );
            } else {
                response.setStatus(500);
                response.getWriter().println("Database error");
                log("Deletion failed", e);
            }
        }
    }

    // JSON formatting
    private String jsonString(String value) {

        if (value == null) {
            return "null";
        }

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