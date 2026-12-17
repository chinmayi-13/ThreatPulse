import java.io.IOException;
import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.*;

@WebFilter("/*")
public class AuthFilter implements Filter {
    @Override
    public void doFilter(ServletRequest req, ServletResponse res,
                         FilterChain chain) throws IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;
        String path = request.getServletPath();
        if (request.getPathInfo() != null) path += request.getPathInfo();
        String method = request.getMethod();

        // Reject cross-origin browser writes (local, same-origin deployment).
        if (!method.equals("GET") && !method.equals("HEAD") && !method.equals("OPTIONS")) {
            String origin = request.getHeader("Origin");
            int port = request.getServerPort();
            boolean defaultPort = (request.isSecure() && port == 443) ||
                                  (!request.isSecure() && port == 80);
            String expectedOrigin = request.getScheme() + "://" + request.getServerName()
                                  + (defaultPort ? "" : ":" + port);
            if ((origin != null && !origin.equalsIgnoreCase(expectedOrigin)) ||
                "cross-site".equals(request.getHeader("Sec-Fetch-Site"))) {
                response.sendError(403);
                return;
            }
        }

        // Public files required to display the login page.
        boolean publicAsset = (method.equals("GET") || method.equals("HEAD")) &&
                              (path.startsWith("/css/") || path.startsWith("/js/"));
        if (publicAsset) {
            chain.doFilter(req, res);
            return;
        }

        response.setHeader("Cache-Control", "no-store");
        if (path.equals("/login.html") || path.equals("/api/auth/login") ||
            path.equals("/api/auth/logout") || path.equals("/client-register.html") ||
            path.equals("/api/auth/register")) {
            chain.doFilter(req, res);
            return;
        }

        // Machine-to-machine ingestion authenticates with its own website API key.
        if (path.equals("/api/logs/ingest") && method.equals("POST")) {
            chain.doFilter(req, res);
            return;
        }

        HttpSession session = request.getSession(false);
        if (session == null || session.getAttribute("userId") == null) {
            if (path.startsWith("/api/")) {
                response.setStatus(401);
                response.setContentType("text/plain;charset=UTF-8");
                response.getWriter().print("Sign in to continue.");
            } else {
                response.sendRedirect(request.getContextPath() + "/login.html");
            }
            return;
        }

        String role = (String) session.getAttribute("role");
        boolean admin = "Admin".equalsIgnoreCase(role);
        boolean client = "Client".equalsIgnoreCase(role);
        boolean read = method.equals("GET") || method.equals("HEAD");

        // A client may use only explicitly approved pages and APIs.
        // New client APIs must be ownership-scoped before being allowed here.
        if (client) {
            boolean allowed = (read && (path.equals("/client-home.html") ||
                                        path.equals("/api/client/websites"))) ||
                              ((read || method.equals("POST")) && path.equals("/api/profile")) ||
                              (method.equals("POST") && path.equals("/api/auth/change-password"));
            if (!allowed) {
                if (read && (path.equals("/dashboard.html") || path.equals("/"))) {
                    response.sendRedirect(request.getContextPath() + "/client-home.html");
                } else {
                    response.sendError(403);
                }
                return;
            }
        } else if (!admin) {
            response.sendError(403);
            return;
        } else if (path.equals("/client-home.html")) {
            response.sendRedirect(request.getContextPath() + "/dashboard.html");
            return;
        }

        chain.doFilter(req, res);
    }
}
