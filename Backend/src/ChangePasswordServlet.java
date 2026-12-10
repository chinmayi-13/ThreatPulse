import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/auth/change-password")
public class ChangePasswordServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        request.setCharacterEncoding("UTF-8");
        response.setContentType("text/plain;charset=UTF-8");
        HttpSession session = request.getSession(false);
        int userId = (Integer) session.getAttribute("userId");
        String current = request.getParameter("currentPassword");
        String next = request.getParameter("newPassword");
        if (current == null || current.isEmpty() || current.length() > 1024 ||
            next == null || next.length() < 12 || next.length() > 1024 || next.equals(current)) {
            response.setStatus(400);
            response.getWriter().print("Choose a different password of 12 to 1024 characters.");
            return;
        }

        try (Connection con = DBConnection.getConnection()) {
            String oldHash;
            try (PreparedStatement ps = con.prepareStatement("SELECT password_hash FROM users WHERE user_id = ?")) {
                ps.setInt(1, userId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        session.invalidate();
                        response.setStatus(401);
                        return;
                    }
                    oldHash = rs.getString("password_hash");
                }
            }
            if (!PasswordUtil.verifyPassword(current, oldHash)) {
                response.setStatus(400);
                response.getWriter().print("Current password is incorrect.");
                return;
            }
            String newHash = PasswordUtil.hashPassword(next);
            // Check the old hash too, to avoid overwriting a concurrent change.
            try (PreparedStatement ps = con.prepareStatement(
                    "UPDATE users SET password_hash = ? WHERE user_id = ? AND BINARY password_hash = ?")) {
                ps.setString(1, newHash);
                ps.setInt(2, userId);
                ps.setString(3, oldHash);
                if (ps.executeUpdate() != 1) {
                    response.setStatus(409);
                    response.getWriter().print("Password changed elsewhere. Sign in again.");
                    return;
                }
            }
            session.invalidate();
            response.getWriter().print("Password changed. Sign in again.");
        } catch (Exception e) {
            log("Password change failed", e);
            response.setStatus(500);
            response.getWriter().print("Unable to change password.");
        }
    }
}
