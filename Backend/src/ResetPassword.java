import java.io.Console;
import java.sql.*;
import java.util.Arrays;

public class ResetPassword {

    public static void main(String[] args) throws Exception {
        Console console = System.console();
        if (console == null) {
            System.out.println("Run this program in a terminal.");
            return;
        }

        String username = console.readLine("Username: ");
        if (username == null || username.isBlank()) return;

        char[] password = console.readPassword("New password: ");
        char[] confirm = null;
        try {
            if (password == null || password.length < 8) {
                System.out.println("Use at least 8 characters.");
                return;
            }

            confirm = console.readPassword("Confirm password: ");
            if (!Arrays.equals(password, confirm)) {
                System.out.println("Passwords do not match.");
                return;
            }

            String hash = PasswordUtil.hashPassword(new String(password));
            String query = "UPDATE users SET password_hash = ? WHERE username = ?";

            try (Connection con = DBConnection.getConnection();
                 PreparedStatement ps = con.prepareStatement(query)) {
                ps.setString(1, hash);
                ps.setString(2, username.trim());

                if (ps.executeUpdate() > 0) {
                    System.out.println("Password reset successfully.");
                } else {
                    System.out.println("Username not found.");
                }
            }
        } finally {
            if (password != null) Arrays.fill(password, '\0');
            if (confirm != null) Arrays.fill(confirm, '\0');
        }
    }
}
