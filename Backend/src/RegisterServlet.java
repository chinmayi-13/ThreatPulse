import java.io.IOException;
import java.sql.*;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.*;

@WebServlet("/api/auth/register")
public class RegisterServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        request.setCharacterEncoding("UTF-8");
        response.setContentType("text/plain;charset=UTF-8");
        String username = request.getParameter("username");
        String name = request.getParameter("displayName");
        String email = request.getParameter("email");
        String password = request.getParameter("password");

        if (username == null || !username.trim().matches("[A-Za-z0-9._-]{3,50}") ||
            name == null || name.isBlank() || name.trim().length() > 100 ||
            email == null || email.trim().length() > 100 ||
            !email.trim().matches("[^\\s@]+@[^\\s@]+\\.[^\\s@]+") ||
            password == null || password.length() < 12 || password.length() > 1024) {
            response.setStatus(400);
            response.getWriter().print("Enter valid details and a password of at least 12 characters.");
            return;
        }

        // Never accept the account role from the browser.
        String sql = "INSERT INTO users (username, display_name, email, password_hash, role) "
                   + "VALUES (?, ?, ?, ?, 'Client')";
        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, username.trim());
            ps.setString(2, name.trim());
            ps.setString(3, email.trim());
            ps.setString(4, PasswordUtil.hashPassword(password));
            ps.executeUpdate();
            response.setStatus(201);
            response.getWriter().print("Client account created. Sign in to continue.");
        } catch (SQLIntegrityConstraintViolationException e) {
            response.setStatus(409);
            response.getWriter().print("Unable to register with those details. Try different details.");
        } catch (Exception e) {
            log("Client registration failed", e);
            response.setStatus(500);
            response.getWriter().print("Unable to create account. Check the server connection.");
        }
    }
}
