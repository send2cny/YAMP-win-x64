// PQC in Java. Two ways, both bundled:
//   JDK 25 (native ML-KEM/ML-DSA):   %JAVA25_HOME%\bin\javac PqcDemo.java && %JAVA25_HOME%\bin\java PqcDemo
//   JDK 21 + BouncyCastle:           javac -cp "%BOUNCYCASTLE_JAR%" PqcDemo.java && java -cp ".;%BOUNCYCASTLE_JAR%" PqcDemo
// This sample uses the JDK 25 KEM API (JEP 496/497) for ML-KEM.
import javax.crypto.KEM;
import java.security.KeyPairGenerator;
import java.security.KeyPair;

public class PqcDemo {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM-768");
        KeyPair kp = kpg.generateKeyPair();
        KEM kem = KEM.getInstance("ML-KEM");
        KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
        var shared = kem.newDecapsulator(kp.getPrivate()).decapsulate(enc.encapsulation());
        System.out.println("ML-KEM-768 shared secret bytes: " + shared.getEncoded().length);
        System.out.println("Encapsulation (ciphertext) bytes: " + enc.encapsulation().length);
        // On JDK 21, delete the above and use BouncyCastle's MLKEM/ MLDSA providers instead.
    }
}
