// SPDX-License-Identifier: GPL-3.0-or-later
//
// OCSP client using the JDK's own path validator — what a Java TLS stack or
// application runs when revocation checking is on.
//
//   java OcspCheck.java CA.pem CERT.pem URL
//
// Prints one line: good | revoked | unauthorized | error: <why>. SOFT_FAIL is
// off, so the validator has to reach a definite status: "unauthorized" is how
// it fails when the responder declines to answer.
import java.io.FileInputStream;
import java.net.URI;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

public class OcspCheck {
    static X509Certificate load(CertificateFactory cf, String path) throws Exception {
        try (FileInputStream in = new FileInputStream(path)) {
            return (X509Certificate) cf.generateCertificate(in);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            System.err.println("usage: java OcspCheck.java CA.pem CERT.pem URL");
            System.exit(2);
        }
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate ca = load(cf, args[0]);
        X509Certificate cert = load(cf, args[1]);

        CertPathValidator validator = CertPathValidator.getInstance("PKIX");
        PKIXRevocationChecker checker = (PKIXRevocationChecker) validator.getRevocationChecker();
        // OCSP only, no CRL fallback, no soft-fail: the answer has to come from
        // the responder under test and has to verify.
        checker.setOptions(EnumSet.of(
                PKIXRevocationChecker.Option.ONLY_END_ENTITY,
                PKIXRevocationChecker.Option.NO_FALLBACK));
        checker.setOcspResponder(new URI(args[2]));

        PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
        params.setRevocationEnabled(true);
        params.addCertPathChecker(checker);
        CertPath path = cf.generateCertPath(List.of(cert));
        try {
            validator.validate(path, params);
            System.out.println("good");
        } catch (CertPathValidatorException e) {
            if (e.getReason() == BasicReason.REVOKED) {
                System.out.println("revoked");
            } else {
                String message = String.valueOf(e.getMessage());
                System.out.println(message.contains("UNAUTHORIZED") ? "unauthorized" : "error: " + message);
            }
        }
    }
}
