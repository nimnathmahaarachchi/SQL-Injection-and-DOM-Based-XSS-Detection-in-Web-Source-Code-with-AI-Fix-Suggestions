import java.security.MessageDigest;
import java.io.ObjectInputStream;
import javax.crypto.Cipher;

class Unsafe {
    void example(Request request, Statement statement, InputStream stream) throws Exception {
        String name = request.getParameter("name");
        statement.executeQuery("SELECT * FROM users WHERE name = " + name);
        String password = "classroom_example_only";
        MessageDigest.getInstance("MD5");
        new ObjectInputStream(stream);
        Runtime.getRuntime().exec(name);
        Cipher.getInstance("DES");
    }
}

// Upload only; placeholder types need not compile for these source-only checks.
// Stage 3: SQL, credential and command candidates.
// Stage 4: weak hash, deserialization, command and weak cipher indicators.
