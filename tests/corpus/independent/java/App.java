import java.io.*;
import java.sql.*;
import javax.servlet.http.*;

public class App extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String id = request.getParameter("id");
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id = " + id); // EXPECT[SQLI]
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?"); // SAFE[SQLI]
        ps.setString(1, id);
        Runtime.getRuntime().exec("ping " + request.getParameter("host")); // EXPECT[CMDI]
        File f = new File("/srv/data/" + request.getParameter("file")); // EXPECT[PATH-TRAVERSAL]
        File g = new File("/srv/data/index.html"); // SAFE[PATH-TRAVERSAL]
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        Object o = in.readObject(); // EXPECT[DESERIALIZATION]
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding"); // EXPECT[WEAK-CRYPTO]
        javax.crypto.Cipher c2 = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding"); // SAFE[WEAK-CRYPTO]
        response.sendRedirect(request.getParameter("next")); // EXPECT[OPEN-REDIRECT]
        String password = "corpus-java-pass-55cc66dd"; // EXPECT[HARDCODED-CREDENTIAL]
        String password2 = System.getenv("DB_PASSWORD"); // SAFE[HARDCODED-CREDENTIAL]
    }
}
