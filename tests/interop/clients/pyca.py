#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""OCSP client using the Python `cryptography` package.

    pyca.py [--iterate] CA.pem CERT.pem URL

Prints one line: good | revoked | unknown | unauthorized | error: <why>.

`cryptography` parses OCSP but does not validate it, so this does what an
application has to do itself: find the signer (the issuer, or a delegated
certificate the issuer signed for OCSP signing), verify the response
signature, and check that the answer is for this certificate and is current.

Without --iterate it reads the status through the response's convenience
properties (`certificate_status`, `serial_number`, ...), as most code written
against this package does. Those raise when a response carries more than one
SingleResponse. With --iterate it walks `responses` and picks the entry whose
serial and hash algorithm match the request.
"""
import datetime
import sys
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID


def verify(public_key, signature, data, algorithm):
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, data, padding.PKCS1v15(), algorithm)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(algorithm))
    else:
        raise ValueError(f"unsupported key type {type(public_key).__name__}")


def main():
    args = sys.argv[1:]
    iterate = "--iterate" in args
    ca_path, cert_path, url = [a for a in args if a != "--iterate"]
    ca = x509.load_pem_x509_certificate(open(ca_path, "rb").read())
    cert = x509.load_pem_x509_certificate(open(cert_path, "rb").read())

    request = ocsp.OCSPRequestBuilder().add_certificate(cert, ca, hashes.SHA256()).build()
    http = urllib.request.Request(
        url, data=request.public_bytes(serialization.Encoding.DER),
        headers={"Content-Type": "application/ocsp-request"})
    with urllib.request.urlopen(http, timeout=10) as reply:
        if reply.headers.get("Content-Type") != "application/ocsp-response":
            return f"error: Content-Type {reply.headers.get('Content-Type')}"
        response = ocsp.load_der_ocsp_response(reply.read())

    if response.response_status == ocsp.OCSPResponseStatus.UNAUTHORIZED:
        return "unauthorized"
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return f"error: response status {response.response_status.name}"

    signer = ca
    if response.certificates:
        delegate = response.certificates[0]
        verify(ca.public_key(), delegate.signature, delegate.tbs_certificate_bytes,
               delegate.signature_hash_algorithm)
        usage = delegate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.OCSP_SIGNING not in usage:
            return "error: delegated certificate lacks id-kp-OCSPSigning"
        signer = delegate
    verify(signer.public_key(), response.signature, response.tbs_response_bytes,
           response.signature_hash_algorithm)

    single = response
    if iterate:
        matches = [r for r in response.responses
                   if r.serial_number == cert.serial_number
                   and isinstance(r.hash_algorithm, hashes.SHA256)]
        if len(matches) != 1:
            return f"error: {len(matches)} SingleResponses match the request"
        single = matches[0]
    if single.serial_number != cert.serial_number:
        return "error: response is for a different serial"
    now = datetime.datetime.now(datetime.timezone.utc)
    if single.this_update_utc > now + datetime.timedelta(minutes=1):
        return "error: thisUpdate is in the future"
    if single.next_update_utc is not None and single.next_update_utc < now:
        return "error: nextUpdate has passed"
    return {
        ocsp.OCSPCertStatus.GOOD: "good",
        ocsp.OCSPCertStatus.REVOKED: "revoked",
        ocsp.OCSPCertStatus.UNKNOWN: "unknown",
    }[single.certificate_status]


if __name__ == "__main__":
    try:
        print(main())
    except Exception as exc:  # one line per run, whatever went wrong
        print(f"error: {type(exc).__name__}: {exc}")
