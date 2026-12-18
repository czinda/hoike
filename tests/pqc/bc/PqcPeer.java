// Bouncy Castle as an ML-DSA peer for hoike (crates/hoike-sign/tests/crypto_agility.rs).
//
//   java -cp <jars> PqcPeer.java issue  DIR ML-DSA-65
//       Writes into DIR: ca.key.p8, ca.cert.der (self-signed CA),
//       responder.key.p8, responder.cert.der (issued by the CA, id-kp-OCSPSigning),
//       ee.cert.der (serial 01, issued by the CA) and ca.crl.der (revokes serial 0A).
//   java -cp <jars> PqcPeer.java verify ISSUER_CERT RESPONSE
//       Verifies an OCSP response the way a relying party would and prints one line:
//         verified alg=<oid> signer=<issuer|delegated> nonce=<hex|none> <serial>=<status>...
//       Serials are listed for SingleResponses whose SHA-256 CertID names ISSUER_CERT.
//       Anything else prints "rejected: <why>" and exits 1.
//
// The output format is shared with the Go and Python peers in this directory.

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

public class PqcPeer {
    static final String BC = "BC";

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        if (args.length == 3 && args[0].equals("issue")) {
            issue(Path.of(args[1]), args[2]);
        } else if (args.length == 3 && args[0].equals("verify")) {
            try {
                System.out.println(verify(Path.of(args[1]), Path.of(args[2])));
            } catch (Rejected e) {
                System.out.println("rejected: " + e.getMessage());
                System.exit(1);
            }
        } else {
            System.err.println("usage: PqcPeer issue DIR ML-DSA-{44,65,87} | verify ISSUER_CERT RESPONSE");
            System.exit(2);
        }
    }

    static class Rejected extends Exception {
        Rejected(String why) {
            super(why);
        }
    }

    static void issue(Path dir, String level) throws Exception {
        Files.createDirectories(dir);
        KeyPairGenerator generator = KeyPairGenerator.getInstance(level, BC);
        KeyPair ca = generator.generateKeyPair();
        KeyPair responder = generator.generateKeyPair();
        KeyPair ee = generator.generateKeyPair();

        Date notBefore = new Date(System.currentTimeMillis() - 60_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 2 * 86_400_000L);
        X500Name caName = new X500Name("CN=hoike " + level + " CA (Bouncy Castle)");
        ContentSigner caSigner = new JcaContentSignerBuilder(level).setProvider(BC).build(ca.getPrivate());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();

        X509CertificateHolder caCert = new JcaX509v3CertificateBuilder(
                caName, BigInteger.valueOf(0x1000), notBefore, notAfter, caName, ca.getPublic())
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                .addExtension(Extension.keyUsage, true,
                        new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyCertSign | KeyUsage.cRLSign))
                .addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(ca.getPublic()))
                .build(caSigner);

        X509CertificateHolder responderCert = new JcaX509v3CertificateBuilder(
                caName, BigInteger.valueOf(0x1001), notBefore, notAfter,
                new X500Name("CN=hoike " + level + " OCSP responder"), responder.getPublic())
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                .addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning))
                .addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(caCert))
                .addExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nocheck, false, org.bouncycastle.asn1.DERNull.INSTANCE)
                .build(caSigner);

        X509CertificateHolder eeCert = new JcaX509v3CertificateBuilder(
                caName, BigInteger.ONE, notBefore, notAfter,
                new X500Name("CN=hoike " + level + " subscriber"), ee.getPublic())
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                .build(caSigner);

        X509v2CRLBuilder crl = new X509v2CRLBuilder(caName, notBefore);
        crl.setNextUpdate(new Date(System.currentTimeMillis() + 86_400_000L));
        crl.addCRLEntry(BigInteger.valueOf(0x0A), notBefore, CRLReason.keyCompromise);
        crl.addExtension(Extension.cRLNumber, false, new org.bouncycastle.asn1.ASN1Integer(1));
        crl.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(caCert));

        Files.write(dir.resolve("ca.key.p8"), ca.getPrivate().getEncoded());
        Files.write(dir.resolve("ca.cert.der"), caCert.getEncoded());
        Files.write(dir.resolve("responder.key.p8"), responder.getPrivate().getEncoded());
        Files.write(dir.resolve("responder.cert.der"), responderCert.getEncoded());
        Files.write(dir.resolve("ee.cert.der"), eeCert.getEncoded());
        Files.write(dir.resolve("ca.crl.der"), crl.build(caSigner).getEncoded());
    }

    static String verify(Path issuerPath, Path responsePath) throws Exception {
        X509CertificateHolder issuer = new X509CertificateHolder(Files.readAllBytes(issuerPath));
        PublicKey issuerKey = javaCert(issuer).getPublicKey();

        OCSPResp response;
        BasicOCSPResp basic;
        try {
            response = new OCSPResp(Files.readAllBytes(responsePath));
            if (response.getStatus() != OCSPResp.SUCCESSFUL) {
                throw new Rejected("response status " + response.getStatus());
            }
            basic = (BasicOCSPResp) response.getResponseObject();
        } catch (Rejected e) {
            throw e;
        } catch (Exception e) {
            throw new Rejected("unparseable response: " + e);
        }

        String signer = "issuer";
        PublicKey signerKey = issuerKey;
        X509CertificateHolder[] certs = basic.getCerts();
        if (certs.length > 0) {
            X509CertificateHolder delegate = certs[0];
            boolean issued;
            try {
                issued = delegate.isSignatureValid(
                        new JcaContentVerifierProviderBuilder().setProvider(BC).build(issuerKey));
            } catch (Exception e) {
                throw new Rejected("responder certificate signature: " + e);
            }
            if (!issued || !delegate.getIssuer().equals(issuer.getSubject())) {
                throw new Rejected("responder certificate was not issued by the CA");
            }
            ExtendedKeyUsage eku = ExtendedKeyUsage.fromExtensions(delegate.getExtensions());
            if (eku == null || !eku.hasKeyPurposeId(KeyPurposeId.id_kp_OCSPSigning)) {
                throw new Rejected("responder certificate lacks id-kp-OCSPSigning");
            }
            if (!delegate.isValidOn(new Date())) {
                throw new Rejected("responder certificate is outside its validity");
            }
            signer = "delegated";
            signerKey = javaCert(delegate).getPublicKey();
        }

        boolean valid;
        try {
            valid = basic.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(BC).build(signerKey));
        } catch (Exception e) {
            throw new Rejected("response signature: " + e);
        }
        if (!valid) {
            throw new Rejected("response signature does not verify");
        }

        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] nameHash = sha256.digest(issuer.getSubject().getEncoded());
        byte[] keyHash = sha256.digest(issuer.getSubjectPublicKeyInfo().getPublicKeyData().getBytes());

        List<String> statuses = new ArrayList<>();
        Date now = new Date();
        for (SingleResp single : basic.getResponses()) {
            CertificateID id = single.getCertID();
            if (!id.getHashAlgOID().equals(NISTObjectIdentifiers.id_sha256)
                    || !Arrays.equals(id.getIssuerNameHash(), nameHash)
                    || !Arrays.equals(id.getIssuerKeyHash(), keyHash)) {
                continue;
            }
            if (single.getThisUpdate().after(now)
                    || (single.getNextUpdate() != null && single.getNextUpdate().before(now))) {
                throw new Rejected("response is outside its validity window");
            }
            Object status = single.getCertStatus();
            String word = status == null ? "good"
                    : status instanceof RevokedStatus ? "revoked"
                    : status instanceof UnknownStatus ? "unknown" : "other";
            statuses.add(id.getSerialNumber().toString(16) + "=" + word);
        }

        String nonce = "none";
        Extension nonceExt = basic.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
        if (nonceExt != null) {
            nonce = HexFormat.of().formatHex(ASN1OctetString.getInstance(nonceExt.getParsedValue()).getOctets());
        }
        StringBuilder line = new StringBuilder("verified alg=" + basic.getSignatureAlgOID().getId()
                + " signer=" + signer + " nonce=" + nonce);
        for (String status : statuses) {
            line.append(' ').append(status);
        }
        return line.toString();
    }

    static X509Certificate javaCert(X509CertificateHolder holder) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509", BC)
                .generateCertificate(new ByteArrayInputStream(holder.getEncoded()));
    }
}
