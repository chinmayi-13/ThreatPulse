import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/settings")
public class SettingsServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        response.setContentType("application/json;charset=UTF-8");
        String sql = "SELECT * FROM settings WHERE settings_id = 1";
        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (!rs.next()) {
                response.sendError(404, "Settings row not found");
                return;
            }
            response.getWriter().print("{\"attempts\":" + rs.getInt("max_login_attempts")
                + ",\"windowSeconds\":" + rs.getInt("detection_window")
                + ",\"blockMinutes\":" + rs.getInt("block_duration")
                + ",\"automatic\":" + rs.getBoolean("auto_block")
                + ",\"criticalEmail\":" + rs.getBoolean("critical_email")
                + ",\"weeklySummary\":" + rs.getBoolean("weekly_summary")
                + ",\"browserAlerts\":" + rs.getBoolean("browser_alerts") + "}");
        } catch (SQLException e) {
            log("Settings retrieval failed", e);
            response.sendError(500);
        }
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        request.setCharacterEncoding("UTF-8");
        response.setContentType("text/plain;charset=UTF-8");
        String section = request.getParameter("section");

        try (Connection con = DBConnection.getConnection()) {
            if ("policy".equals(section)) {
                int attempts = number(request, "attempts", 1, 1000);
                int window = number(request, "windowSeconds", 1, 3600);
                int duration = number(request, "blockMinutes", 1, 1440);
                boolean automatic = flag(request, "automatic");
                String sql = "UPDATE settings SET max_login_attempts = ?, detection_window = ?, "
                    + "block_duration = ?, auto_block = ? WHERE settings_id = 1";
                try (PreparedStatement ps = con.prepareStatement(sql)) {
                    ps.setInt(1, attempts);
                    ps.setInt(2, window);
                    ps.setInt(3, duration);
                    ps.setBoolean(4, automatic);
                    ps.executeUpdate();
                }
            } else if ("notifications".equals(section)) {
                // Update only the selected preference, not the other switches.
                String key = request.getParameter("key");
                String column;
                if ("criticalEmail".equals(key)) column = "critical_email";
                else if ("weeklySummary".equals(key)) column = "weekly_summary";
                else if ("browserAlerts".equals(key)) column = "browser_alerts";
                else throw new IllegalArgumentException("Unknown notification preference.");
                boolean enabled = flag(request, "enabled");
                try (PreparedStatement ps = con.prepareStatement(
                        "UPDATE settings SET " + column + " = ? WHERE settings_id = 1")) {
                    ps.setBoolean(1, enabled);
                    ps.executeUpdate();
                }
            } else {
                throw new IllegalArgumentException("Unknown settings section.");
            }
            // A no-op update may return zero; check that the singleton row exists.
            try (PreparedStatement ps = con.prepareStatement("SELECT settings_id FROM settings WHERE settings_id = 1");
                 ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    response.setStatus(404);
                    response.getWriter().print("Settings row not found.");
                    return;
                }
            }
            response.getWriter().print("Settings saved.");
        } catch (IllegalArgumentException e) {
            response.setStatus(400);
            response.getWriter().print("Invalid settings values.");
        } catch (SQLException e) {
            log("Settings update failed", e);
            response.setStatus(500);
            response.getWriter().print("Unable to save settings.");
        }
    }

    private int number(HttpServletRequest request, String key, int min, int max) {
        int value = Integer.parseInt(request.getParameter(key));
        if (value < min || value > max) throw new IllegalArgumentException();
        return value;
    }

    private boolean flag(HttpServletRequest request, String key) {
        String value = request.getParameter(key);
        if (!"true".equals(value) && !"false".equals(value)) throw new IllegalArgumentException();
        return Boolean.parseBoolean(value);
    }
}
