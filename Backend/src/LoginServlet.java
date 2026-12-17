import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/auth/login")
public class LoginServlet extends HttpServlet {
    private static final LoginRateLimiter LIMITER = new LoginRateLimiter(10, 60_000, 4096);

    @Override
    protected void doPost(HttpServletRequest request,
                          HttpServletResponse response) throws IOException {
        request.setCharacterEncoding("UTF-8");
        response.setContentType("text/plain;charset=UTF-8");

        String username = request.getParameter("username");
        String password = request.getParameter("password");

        if (username == null || username.isBlank() || username.length() > 50 ||
            password == null || password.isEmpty() || password.length() > 1024) {
            response.setStatus(400);
            response.getWriter().print("Enter valid login details.");
            return;
        }

        // Use the socket peer, not an untrusted X-Forwarded-For header.
        if (!LIMITER.allow(request.getRemoteAddr(), System.nanoTime() / 1_000_000L)) {
            response.setStatus(429);
            response.setHeader("Retry-After", "60");
            response.getWriter().print("Too many sign-in attempts. Try again in a minute.");
            return;
        }

        String sql = "SELECT user_id, username, display_name, password_hash, role "
                   + "FROM users WHERE username = ?";

        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, username.trim());

            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next() || !PasswordUtil.verifyPassword(password, rs.getString("password_hash"))) {
                    response.setStatus(401);
                    response.getWriter().print("Incorrect username or password.");
                    return;
                }
                String role = rs.getString("role");
                if (!"Admin".equalsIgnoreCase(role) && !"Client".equalsIgnoreCase(role)) {
                    response.setStatus(403);
                    response.getWriter().print("This account is not permitted to sign in.");
                    return;
                }

                // Start a fresh session after successful authentication.
                HttpSession oldSession = request.getSession(false);
                if (oldSession != null) oldSession.invalidate();

                HttpSession session = request.getSession(true);
                session.setAttribute("userId", rs.getInt("user_id"));
                session.setAttribute("username", rs.getString("username"));
                session.setAttribute("displayName", rs.getString("display_name"));
                session.setAttribute("role", role);
                session.setMaxInactiveInterval(30 * 60);

                response.setHeader("X-ThreatPulse-Role", "Admin".equalsIgnoreCase(role) ? "Admin" : "Client");
                response.getWriter().print(rs.getString("username"));
            }
        } catch (Exception e) {
            log("Login failed", e);
            response.setStatus(500);
            response.getWriter().print("Unable to sign in. Check the server connection.");
        }
    }
}
