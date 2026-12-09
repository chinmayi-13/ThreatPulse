import java.sql.*;
import java.io.Console;

public class CreateAdmin {

    public static void main(String[] args) throws Exception {

        Console console = System.console();

        String username = console.readLine("Enter username: ");
        String name = console.readLine("Enter display name: ");
        String email = console.readLine("Enter email: ");

        String password = new String(
            console.readPassword("Enter password: ")
        );

        if (password.length() < 12) {
            System.out.println("Use at least 12 characters.");
            return;
        }

        String hashedPassword =
            PasswordUtil.hashPassword(password);

        String query = "INSERT INTO users "
            + "(username, display_name, email, password_hash, role) "
            + "VALUES (?, ?, ?, ?, ?)";

        try (Connection con = DBConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(query)) {

            ps.setString(1, username);
            ps.setString(2, name);
            ps.setString(3, email);
            ps.setString(4, hashedPassword);
            ps.setString(5, "Admin");

            ps.executeUpdate();

            System.out.println("Administrator created successfully.");
        }
    }
}