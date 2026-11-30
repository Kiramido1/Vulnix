package com.example.app;

import java.io.*;
import java.sql.*;
import java.util.Random;
import javax.servlet.http.*;

public class VulnerableServlet extends HttpServlet {
    private static final String DB_PASSWORD = "Pr0duction!Pass";

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id = " + id);
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE name = '" + name + "'");
        String q = String.format("DELETE FROM users WHERE id = %s", userId);
        st.executeUpdate(q);

        Runtime.getRuntime().exec("ping -c 1 " + request.getParameter("host"));
        ProcessBuilder pb = new ProcessBuilder("sh", "-c", "ls " + dir);

        File f = new File("/srv/data/" + request.getParameter("file"));
        byte[] data = Files.readAllBytes(Paths.get(id));

        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        Object o = in.readObject();
        XMLDecoder dec = new XMLDecoder(stream);

        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        engine.eval(request.getParameter("expr"));

        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");

        Random rnd = new Random();
        String sessionToken = Long.toHexString(rnd.nextLong());
        int otp = (int) (Math.random() * 1000000);

        response.getWriter().println("<p>" + request.getParameter("q") + "</p>");
        response.sendRedirect(request.getParameter("next"));

        Cookie cookie = new Cookie("sid", sid);
        cookie.setSecure(false);
        cookie.setHttpOnly(false);

        response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin"));
        response.setHeader("Access-Control-Allow-Credentials", "true");

        try {
            work();
        } catch (Exception e) {
            e.printStackTrace(response.getWriter());
            e.printStackTrace();
        }

        if (password.equals("admin123")) { grant(); }

        File tmp = new File("/tmp/report.txt");

        InputStream body = new URL(request.getParameter("url")).openStream();
    }

    @GetMapping("/find")
    public String find(@RequestParam("name") String name, @PathVariable Long org) {
        return jdbc.queryForObject("SELECT * FROM users WHERE name = '" + name + "'", String.class);
    }

    static class TrustAll implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}
        public X509Certificate[] getAcceptedIssuers() { return null; }
    }

    static void relax(HttpsURLConnection conn) {
        conn.setHostnameVerifier((hostname, session) -> true);
        builder.setSSLHostnameVerifier(SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);
    }
}
