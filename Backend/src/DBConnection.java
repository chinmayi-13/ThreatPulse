import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class DBConnection {

    public static Connection getConnection() throws SQLException {

        String url = "jdbc:mysql://localhost:3306/threatpulse";
        String username = System.getenv("DB_USER");
        // Preserve existing local demo setup. Use a restricted DB_USER for deployment.
        if (username == null || username.isBlank()) username = "root";
        String password = System.getenv("DB_PASSWORD");

        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
        } catch (ClassNotFoundException e) {
            throw new SQLException("MySQL driver not found", e);
        }

        return DriverManager.getConnection(url, username, password);
    }
}