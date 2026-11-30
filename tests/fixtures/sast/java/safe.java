package com.example.app;

import java.io.*;
import java.nio.file.*;
import java.security.SecureRandom;
import java.sql.*;
import javax.servlet.http.*;

/**
 * st.executeQuery("SELECT * FROM users WHERE id = " + id); Runtime.getRuntime().exec(cmd + x);
 */
public class SafeServlet extends HttpServlet {
    // String password = "Sup3rS3cretValue"; e.printStackTrace();
    private static final String HELP = "Never call executeQuery(\"SELECT \" + x) or new File(request.getParameter(\"f\"))";
    private static final String DB_PASSWORD = System.getenv("DB_PASSWORD");
    private static final String PASSWORD_FIELD = "password";
    private static final String BLOCK = """
        engine.eval(request.getParameter("x")); cookie.setSecure(false);
        """;

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        ResultSet rs = ps.executeQuery();
        String sql = "SELECT * FROM " + TABLE_NAME + " WHERE id = ?";
        jdbc.queryForObject(sql, String.class, id);

        Runtime.getRuntime().exec(new String[] {"ping", "-c", "1"});
        ProcessBuilder pb = new ProcessBuilder("ls", "-la", dir);

        int page = Integer.parseInt(request.getParameter("page"));
        File f = new File(BASE_DIR, FilenameUtils.getName(request.getParameter("file")));
        Path cfg = Paths.get("/etc/app/config.yml");

        ObjectMapper mapper = new ObjectMapper();
        Order order = mapper.readValue(request.getInputStream(), Order.class);

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");

        SecureRandom rnd = new SecureRandom();
        String sessionToken = Long.toHexString(rnd.nextLong());
        int jitter = (int) (Math.random() * 100);

        response.getWriter().println("<p>" + Encode.forHtml(request.getParameter("q")) + "</p>");
        response.getWriter().println("<p>done</p>");
        response.sendRedirect("/dashboard");

        Cookie cookie = new Cookie("sid", sid);
        cookie.setSecure(true);
        cookie.setHttpOnly(true);

        response.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
        response.setHeader("Access-Control-Allow-Credentials", "true");

        try {
            work();
        } catch (Exception e) {
            log.error("request failed", e);
        }

        if (encoder.matches(password, user.getPasswordHash())) { grant(); }

        File tmp = File.createTempFile("report", ".txt");

        InputStream body = new URL("https://api.example.com/status").openStream();
    }

    @GetMapping("/find")
    public String find(@RequestParam("name") String name) {
        return jdbc.queryForObject("SELECT * FROM users WHERE name = ?", String.class, name);
    }

    private void readObject(ObjectInputStream in) throws IOException {
        throw new InvalidObjectException("not serializable");
    }
}
