import java.io.FileInputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import javax.crypto.Cipher;

// Upload-only exercise. Request and Statement are placeholder types.
class Unsafe3 {
    void inspect(Request request, Statement statement, InputStream stream) throws Exception {
        String value = request.getParameter("value");
        statement.executeQuery("SELECT * FROM users WHERE name = " + value);
        new FileInputStream(value);
        Runtime.getRuntime().exec(value);
        String password = "demo_only_not_a_real_password";
        MessageDigest.getInstance("SHA-1");
        new ObjectInputStream(stream);
        Cipher.getInstance("DES");
    }
}

// Upload this source without compiling or executing it.
