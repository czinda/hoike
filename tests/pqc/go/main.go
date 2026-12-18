// The Go standard library as an ML-DSA verifier for hoike
// (crates/hoike-sign/tests/crypto_agility.rs).
//
//	go run . ISSUER_CERT RESPONSE
//
// Verifies an OCSP response with crypto/mldsa (Go 1.27 or later) and prints
// the line described in ../bc/PqcPeer.java. golang.org/x/crypto/ocsp has no
// ML-DSA, so the response is parsed here with encoding/asn1.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

var (
	oidBasic       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidNonce       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidSHA256      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidOCSPSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
	oidEKU         = asn1.ObjectIdentifier{2, 5, 29, 37}
	mlDSA          = map[string]mldsa.Parameters{
		"2.16.840.1.101.3.4.3.17": mldsa.MLDSA44(),
		"2.16.840.1.101.3.4.3.18": mldsa.MLDSA65(),
		"2.16.840.1.101.3.4.3.19": mldsa.MLDSA87(),
	}
)

type ocspResponse struct {
	Status asn1.Enumerated
	Bytes  responseBytes `asn1:"explicit,tag:0,optional"`
}

type responseBytes struct {
	Type     asn1.ObjectIdentifier
	Response []byte
}

type basicResponse struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
	Certs     []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type responseData struct {
	Version     int `asn1:"optional,default:0,explicit,tag:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []singleResponse
	Extensions  []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type certID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	KeyHash       []byte
	Serial        *big.Int
}

type singleResponse struct {
	CertID     certID
	Status     asn1.RawValue
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"generalized,explicit,tag:0,optional"`
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Key       asn1.BitString
}

func unmarshal(data []byte, into any, what string) error {
	rest, err := asn1.Unmarshal(data, into)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if len(rest) != 0 {
		return fmt.Errorf("%s: trailing data", what)
	}
	return nil
}

// mlDSAVerify checks an ML-DSA signature made with the key in spki. The
// algorithm identifiers of the key and of the signature must be the same
// ML-DSA parameter set with absent parameters (RFC 9881), and the context is
// empty.
func mlDSAVerify(spki []byte, algorithm pkix.AlgorithmIdentifier, message, signature []byte) error {
	var info subjectPublicKeyInfo
	if err := unmarshal(spki, &info, "subjectPublicKeyInfo"); err != nil {
		return err
	}
	params, ok := mlDSA[algorithm.Algorithm.String()]
	if !ok {
		return fmt.Errorf("signature algorithm %s is not ML-DSA", algorithm.Algorithm)
	}
	if !info.Algorithm.Algorithm.Equal(algorithm.Algorithm) {
		return fmt.Errorf("key is %s, signature is %s", info.Algorithm.Algorithm, algorithm.Algorithm)
	}
	if len(algorithm.Parameters.FullBytes) != 0 || len(info.Algorithm.Parameters.FullBytes) != 0 {
		return errors.New("ML-DSA algorithm identifier carries parameters")
	}
	key, err := mldsa.NewPublicKey(params, info.Key.RightAlign())
	if err != nil {
		return err
	}
	return mldsa.Verify(key, message, signature, nil)
}

func verify(issuerPath, responsePath string) (string, error) {
	issuerDER, err := os.ReadFile(issuerPath)
	if err != nil {
		return "", err
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return "", fmt.Errorf("issuer certificate: %w", err)
	}
	raw, err := os.ReadFile(responsePath)
	if err != nil {
		return "", err
	}
	var outer ocspResponse
	if err := unmarshal(raw, &outer, "OCSPResponse"); err != nil {
		return "", err
	}
	if outer.Status != 0 {
		return "", fmt.Errorf("response status %d", outer.Status)
	}
	if !outer.Bytes.Type.Equal(oidBasic) {
		return "", errors.New("not a basic OCSP response")
	}
	var basic basicResponse
	if err := unmarshal(outer.Bytes.Response, &basic, "BasicOCSPResponse"); err != nil {
		return "", err
	}

	signer, signerSPKI := "issuer", issuer.RawSubjectPublicKeyInfo
	if len(basic.Certs) > 0 {
		delegate, err := x509.ParseCertificate(basic.Certs[0].FullBytes)
		if err != nil {
			return "", fmt.Errorf("responder certificate: %w", err)
		}
		if !bytes.Equal(delegate.RawIssuer, issuer.RawSubject) {
			return "", errors.New("responder certificate was not issued by the CA")
		}
		var certificate struct {
			TBS       asn1.RawValue
			Algorithm pkix.AlgorithmIdentifier
			Signature asn1.BitString
		}
		if err := unmarshal(delegate.Raw, &certificate, "responder certificate"); err != nil {
			return "", err
		}
		if err := mlDSAVerify(issuer.RawSubjectPublicKeyInfo, certificate.Algorithm,
			delegate.RawTBSCertificate, certificate.Signature.RightAlign()); err != nil {
			return "", fmt.Errorf("responder certificate signature: %w", err)
		}
		if !hasOCSPSigning(delegate) {
			return "", errors.New("responder certificate lacks id-kp-OCSPSigning")
		}
		now := time.Now()
		if now.Before(delegate.NotBefore) || now.After(delegate.NotAfter) {
			return "", errors.New("responder certificate is outside its validity")
		}
		signer, signerSPKI = "delegated", delegate.RawSubjectPublicKeyInfo
	}

	if err := mlDSAVerify(signerSPKI, basic.Algorithm, basic.TBS.FullBytes, basic.Signature.RightAlign()); err != nil {
		return "", fmt.Errorf("response signature: %w", err)
	}

	var data responseData
	if err := unmarshal(basic.TBS.FullBytes, &data, "ResponseData"); err != nil {
		return "", err
	}
	var issuerKey subjectPublicKeyInfo
	if err := unmarshal(issuer.RawSubjectPublicKeyInfo, &issuerKey, "issuer key"); err != nil {
		return "", err
	}
	nameHash := sha256.Sum256(issuer.RawSubject)
	keyHash := sha256.Sum256(issuerKey.Key.RightAlign())

	var statuses []string
	now := time.Now()
	for _, single := range data.Responses {
		id := single.CertID
		if !id.HashAlgorithm.Algorithm.Equal(oidSHA256) ||
			!bytes.Equal(id.NameHash, nameHash[:]) || !bytes.Equal(id.KeyHash, keyHash[:]) {
			continue
		}
		if single.ThisUpdate.After(now) || (!single.NextUpdate.IsZero() && single.NextUpdate.Before(now)) {
			return "", errors.New("response is outside its validity window")
		}
		word := "other"
		if single.Status.Class == asn1.ClassContextSpecific {
			switch single.Status.Tag {
			case 0:
				word = "good"
			case 1:
				word = "revoked"
			case 2:
				word = "unknown"
			}
		}
		statuses = append(statuses, id.Serial.Text(16)+"="+word)
	}

	nonce := "none"
	for _, extension := range data.Extensions {
		if extension.Id.Equal(oidNonce) {
			var value []byte
			if err := unmarshal(extension.Value, &value, "nonce"); err != nil {
				return "", err
			}
			nonce = hex.EncodeToString(value)
		}
	}
	line := fmt.Sprintf("verified alg=%s signer=%s nonce=%s", basic.Algorithm.Algorithm, signer, nonce)
	if len(statuses) > 0 {
		line += " " + strings.Join(statuses, " ")
	}
	return line, nil
}

func hasOCSPSigning(certificate *x509.Certificate) bool {
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(oidEKU) {
			continue
		}
		var purposes []asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(extension.Value, &purposes); err != nil {
			return false
		}
		for _, purpose := range purposes {
			if purpose.Equal(oidOCSPSigning) {
				return true
			}
		}
	}
	return false
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: mldsaverify ISSUER_CERT RESPONSE")
		os.Exit(2)
	}
	line, err := verify(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Println("rejected:", err)
		os.Exit(1)
	}
	fmt.Println(line)
}
