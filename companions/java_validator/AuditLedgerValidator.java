// Companion Java 17+ integrity checker for exported audit artifacts.
import java.io.IOException;
import java.nio.file.*;
import java.security.MessageDigest;

public class AuditLedgerValidator {
    public static void main(String[] args) throws Exception {
        Path target = Path.of(args.length > 0 ? args[0] : "../reports/audit_results.sarif.json");
        byte[] bytes = Files.readAllBytes(target);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(bytes);
        StringBuilder hex = new StringBuilder();
        for (byte b : digest) hex.append(String.format("%02x", b));
        System.out.println("File: " + target + " | SHA-256: " + hex);
    }
}
