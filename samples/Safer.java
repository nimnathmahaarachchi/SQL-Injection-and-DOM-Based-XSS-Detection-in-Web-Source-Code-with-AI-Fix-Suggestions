import java.security.MessageDigest;
import javax.crypto.Cipher;

class Safer {
    void example(Request request, Connection connection) throws Exception {
        String name = request.getParameter("name");
        PreparedStatement query = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        query.setString(1, name);
        query.executeQuery();
        MessageDigest.getInstance("SHA-256");
        Cipher.getInstance("AES/GCM/NoPadding");
    }
}

// Expected: no matches from the included rules. SQL parameters are bound separately.
// Algorithm selection alone does not establish safe key, nonce or password handling.
