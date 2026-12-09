import java.util.Scanner;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class Website {

    public static void addWebsite() {

        Scanner sc = new Scanner(System.in);

        System.out.print("Enter website name: ");
        String name = sc.nextLine();

        System.out.print("Enter website URL: ");
        String url = sc.nextLine();

        String query = "INSERT INTO websites (website_name, website_url) VALUES (?, ?)";

        try {
            Connection con = DBConnection.getConnection();
            PreparedStatement ps = con.prepareStatement(query);

            ps.setString(1, name);
            ps.setString(2, url);
            ps.executeUpdate();

            System.out.println("Website added successfully!");

            ps.close();
            con.close();

        } catch (SQLException e) {
            System.out.println(e.getMessage());
        }
    }

    public static void updateWebsite() {

    Scanner sc = new Scanner(System.in);

    System.out.print("Enter website ID: ");
    int id = sc.nextInt();
    sc.nextLine();

    System.out.print("Enter new website name: ");
    String name = sc.nextLine();

    System.out.print("Enter new website URL: ");
    String url = sc.nextLine();
    String query = "UPDATE websites SET website_name = ?, website_url = ? WHERE website_id = ?";
    try {
    Connection con = DBConnection.getConnection();
    PreparedStatement ps = con.prepareStatement(query);

    ps.setString(1, name);
    ps.setString(2, url);
    ps.setInt(3, id);

    int rows = ps.executeUpdate();

    if (rows > 0) {
        System.out.println("Website updated successfully!");
    } else {
        System.out.println("Website ID not found.");
    }

    ps.close();
    con.close();

} catch (SQLException e) {
    System.out.println(e.getMessage());
}
}

public static void deleteWebsite() {

    Scanner sc = new Scanner(System.in);

    System.out.print("Enter website ID to delete: ");
    int id = sc.nextInt();

    String query = "DELETE FROM websites WHERE website_id = ?";

    try {
        Connection con = DBConnection.getConnection();
        PreparedStatement ps = con.prepareStatement(query);

        ps.setInt(1, id);

        int rows = ps.executeUpdate();

        if (rows > 0) {
            System.out.println("Website deleted successfully!");
        } else {
            System.out.println("Website ID not found.");
        }

        ps.close();
        con.close();

    } catch (SQLException e) {
        System.out.println(e.getMessage());
    }
}

    public static void main(String[] args) {

        deleteWebsite();

        String query = "SELECT * FROM websites";

        try {
            Connection con = DBConnection.getConnection();
            PreparedStatement ps = con.prepareStatement(query);
            ResultSet rs = ps.executeQuery();

            while (rs.next()) {
                System.out.println(rs.getInt("website_id"));
                System.out.println(rs.getString("website_name"));
                System.out.println(rs.getString("website_url"));
            }

            rs.close();
            ps.close();
            con.close();

        } catch (SQLException e) {
            System.out.println(e.getMessage());
        }
    }
}