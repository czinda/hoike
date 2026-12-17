// SPDX-License-Identifier: GPL-3.0-or-later
//
// OCSP client using golang.org/x/crypto/ocsp, the library Go programs use.
//
//	ocspcheck [-sha256] [-get] CA.pem CERT.pem URL
//
// Prints one line: good | revoked | unknown | unauthorized | error: <why>.
// "good" and "revoked" are printed only after ParseResponseForCert has
// verified the signature — against the issuer directly, or against a
// delegated responder certificate that the issuer signed.
package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"golang.org/x/crypto/ocsp"
)

func loadCert(path string) *x509.Certificate {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		fail(fmt.Errorf("%s: not PEM", path))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fail(err)
	}
	return cert
}

func fail(err error) {
	fmt.Printf("error: %v\n", err)
	os.Exit(0)
}

func main() {
	sha256 := flag.Bool("sha256", false, "build the CertID with SHA-256 (default SHA-1)")
	get := flag.Bool("get", false, "use HTTP GET (default POST)")
	flag.Parse()
	if flag.NArg() != 3 {
		fmt.Fprintln(os.Stderr, "usage: ocspcheck [-sha256] [-get] CA.pem CERT.pem URL")
		os.Exit(2)
	}
	issuer, cert, base := loadCert(flag.Arg(0)), loadCert(flag.Arg(1)), flag.Arg(2)

	opts := &ocsp.RequestOptions{Hash: crypto.SHA1}
	if *sha256 {
		opts.Hash = crypto.SHA256
	}
	req, err := ocsp.CreateRequest(cert, issuer, opts)
	if err != nil {
		fail(err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	var resp *http.Response
	if *get {
		resp, err = client.Get(base + "/" + url.PathEscape(base64.StdEncoding.EncodeToString(req)))
	} else {
		resp, err = client.Post(base, "application/ocsp-request", bytes.NewReader(req))
	}
	if err != nil {
		fail(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fail(err)
	}
	if resp.StatusCode != http.StatusOK {
		fail(fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/ocsp-response" {
		fail(fmt.Errorf("Content-Type %q", ct))
	}

	parsed, err := ocsp.ParseResponseForCert(body, cert, issuer)
	if err != nil {
		var respErr ocsp.ResponseError
		if errors.As(err, &respErr) && respErr.Status == ocsp.Unauthorized {
			fmt.Println("unauthorized")
			return
		}
		fail(err)
	}
	now := time.Now()
	if now.Before(parsed.ThisUpdate.Add(-time.Minute)) || (!parsed.NextUpdate.IsZero() && now.After(parsed.NextUpdate)) {
		fail(fmt.Errorf("response not current: thisUpdate %s nextUpdate %s", parsed.ThisUpdate, parsed.NextUpdate))
	}
	switch parsed.Status {
	case ocsp.Good:
		fmt.Println("good")
	case ocsp.Revoked:
		fmt.Println("revoked")
	default:
		fmt.Println("unknown")
	}
}
