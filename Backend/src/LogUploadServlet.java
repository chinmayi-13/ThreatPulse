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

            byte[] bytes;
            try (InputStream in = file.getInputStream()) {
                bytes = in.readNBytes(2097153);
            }
            if (bytes.length == 0 || bytes.length > 2097152) {
                throw new IllegalArgumentException("Invalid file size");
            }
            String fingerprint = CsvImportUtil.fingerprint(bytes);

            try (Connection con = DBConnection.getConnection()) {

                con.setAutoCommit(false);

                try (BufferedReader reader = new BufferedReader(
                         new InputStreamReader(
                             new ByteArrayInputStream(bytes), StandardCharsets.UTF_8.newDecoder()));
                     PreparedStatement ps = con.prepareStatement(query)) {

                    // Reserve the exact file hash in the same transaction as its logs.
                    // The unique key also prevents concurrent duplicate imports.
                    try (PreparedStatement receipt = con.prepareStatement(
                            "INSERT INTO csv_imports (website_id, file_sha256) "
                            + "SELECT website_id, ? FROM websites WHERE website_id=?")) {
                        receipt.setString(1, fingerprint);
                        receipt.setInt(2, websiteId);
                        if (receipt.executeUpdate() != 1) throw new IllegalArgumentException("Unknown website");
                    } catch (SQLIntegrityConstraintViolationException e) {
                        if (e.getErrorCode() != 1062) throw e;
                        con.rollback();
                        response.setStatus(409);
                        response.getWriter().println("This CSV file was already imported for this website.");
                        return;
                    }

                    String header = reader.readLine();

                    if (!"timestamp,source_ip,user,endpoint,status_code,user_agent"
                            .equals(header)) {
                        throw new IllegalArgumentException("Invalid CSV header");
                    }

                    String line;

                    while ((line = reader.readLine()) != null) {

                        if (line.isBlank()) continue;

                        String[] data = CsvImportUtil.parseRow(line);
                        int status = Integer.parseInt(data[4]);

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

        } catch (IllegalArgumentException | DateTimeParseException | java.nio.charset.CharacterCodingException e) {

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