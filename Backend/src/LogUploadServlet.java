import java.io.*;
import java.sql.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import java.nio.charset.StandardCharsets;
import jakarta.servlet.*;
import jakarta.servlet.annotation.*;
import jakarta.servlet.http.*;

@WebServlet("/api/logs/upload")
@MultipartConfig(maxFileSize = 2097152,
                 maxRequestSize = 2200000)

public class LogUploadServlet extends HttpServlet {

    protected void doPost(HttpServletRequest request,
                          HttpServletResponse response)
                          throws IOException, ServletException {

        response.setContentType("text/plain;charset=UTF-8");

        String query = "INSERT INTO security_logs "
            + "(website_id, log_time, source_ip, username, "
            + "endpoint, status_code, user_agent) "
            + "VALUES (?, ?, ?, ?, ?, ?, ?)";

        int count = 0;

        try {
            int websiteId = Integer.parseInt(
                request.getParameter("website_id")
            );

            Part file = request.getPart("file");

            if (websiteId <= 0 || file == null || file.getSize() == 0) {
                throw new IllegalArgumentException("Invalid website or file");
            }

            try (Connection con = DBConnection.getConnection()) {

                con.setAutoCommit(false);

                try (BufferedReader reader = new BufferedReader(
                         new InputStreamReader(
                             file.getInputStream(), StandardCharsets.UTF_8));
                     PreparedStatement ps = con.prepareStatement(query)) {

                    String header = reader.readLine();

                    if (!"timestamp,source_ip,user,endpoint,status_code,user_agent"
                            .equals(header)) {
                        throw new IllegalArgumentException("Invalid CSV header");
                    }

                    String line;

                    while ((line = reader.readLine()) != null) {

                        if (line.isBlank()) continue;

                        String[] data = line.split(",", -1);

                        if (data.length != 6 || line.contains("\"")) {
                            throw new IllegalArgumentException("Invalid CSV row");
                        }

                        int status = Integer.parseInt(data[4]);

                        if (status < 100 || status > 599 ||
                            data[1].isBlank() || data[1].length() > 45 ||
                            data[2].length() > 100 ||
                            data[3].isBlank() || data[3].length() > 255 ||
                            data[5].length() > 500) {
                            throw new IllegalArgumentException("Invalid log data");
                        }

                        Timestamp time = Timestamp.valueOf(
                            LocalDateTime.parse(data[0].replace(' ', 'T'))
                        );

                        ps.setInt(1, websiteId);
                        ps.setTimestamp(2, time);
                        ps.setString(3, data[1]);
                        ps.setString(4, data[2]);
                        ps.setString(5, data[3]);
                        ps.setInt(6, status);
                        ps.setString(7, data[5]);

                        ps.executeUpdate();

                        count++;
                    }

                    if (count == 0) {
                        throw new IllegalArgumentException("No logs found");
                    }

                    con.commit();

                } catch (Exception e) {
                    con.rollback();
                    throw e;
                }
            }

            response.setStatus(201);
            response.getWriter().println(count + " logs imported successfully.");

        } catch (IllegalArgumentException | DateTimeParseException e) {

            response.setStatus(400);
            response.getWriter().println("Invalid CSV data or website ID.");

        } catch (IllegalStateException e) {

            response.setStatus(400);
            response.getWriter().println("File exceeds upload limit.");

        } catch (Exception e) {

            response.setStatus(500);
            response.getWriter().println("Unable to import logs.");
            log("Log upload failed", e);
        }
    }
}