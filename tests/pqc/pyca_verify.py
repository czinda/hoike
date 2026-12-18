#!/usr/bin/env python3
"""Python `cryptography` as an ML-DSA verifier for hoike
(crates/hoike-sign/tests/crypto_agility.rs).

    pyca_verify.py ISSUER_CERT RESPONSE
    pyca_verify.py --probe        exit 0 when this `cryptography` has ML-DSA

Verifies an OCSP response and prints the line described in bc/PqcPeer.java.
"""

import datetime
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID

ML_DSA = {
    "2.16.840.1.101.3.4.3.17": "MLDSA44PublicKey",
    "2.16.840.1.101.3.4.3.18": "MLDSA65PublicKey",
    "2.16.840.1.101.3.4.3.19": "MLDSA87PublicKey",
}


class Rejected(Exception):
    pass


def ml_dsa_verify(public_key, oid, message, signature):
    """Pure ML-DSA, empty context: the parameter set named by the signature
    algorithm must be the key's."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    name = ML_DSA.get(oid.dotted_string)
    if name is None:
        raise Rejected(f"signature algorithm {oid.dotted_string} is not ML-DSA")
    if not isinstance(public_key, getattr(mldsa, name)):
        raise Rejected(f"key is {type(public_key).__name__}, signature is {name}")
    public_key.verify(signature, message)


def sha256(data):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def verify(issuer_path, response_path):
    with open(issuer_path, "rb") as f:
        issuer = x509.load_der_x509_certificate(f.read())
    with open(response_path, "rb") as f:
        response = ocsp.load_der_ocsp_response(f.read())
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise Rejected(f"response status {response.response_status.name}")

    signer, signer_key = "issuer", issuer.public_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    if response.certificates:
        delegate = response.certificates[0]
        if delegate.issuer != issuer.subject:
            raise Rejected("responder certificate was not issued by the CA")
        try:
            ml_dsa_verify(
                issuer.public_key(),
                delegate.signature_algorithm_oid,
                delegate.tbs_certificate_bytes,
                delegate.signature,
            )
        except Rejected:
            raise
        except Exception as e:
            raise Rejected(f"responder certificate signature: {e!r}")
        try:
            usages = delegate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            usages = []
        if ExtendedKeyUsageOID.OCSP_SIGNING not in usages:
            raise Rejected("responder certificate lacks id-kp-OCSPSigning")
        if not delegate.not_valid_before_utc <= now <= delegate.not_valid_after_utc:
            raise Rejected("responder certificate is outside its validity")
        signer, signer_key = "delegated", delegate.public_key()

    try:
        ml_dsa_verify(
            signer_key,
            response.signature_algorithm_oid,
            response.tbs_response_bytes,
            response.signature,
        )
    except Rejected:
        raise
    except Exception as e:
        raise Rejected(f"response signature: {e!r}")

    name_hash = sha256(issuer.subject.public_bytes())
    key_hash = sha256(
        issuer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    statuses = []
    for single in response.responses:
        if (
            not isinstance(single.hash_algorithm, hashes.SHA256)
            or single.issuer_name_hash != name_hash
            or single.issuer_key_hash != key_hash
        ):
            continue
        if single.this_update_utc > now or (
            single.next_update_utc is not None and single.next_update_utc < now
        ):
            raise Rejected("response is outside its validity window")
        word = {
            ocsp.OCSPCertStatus.GOOD: "good",
            ocsp.OCSPCertStatus.REVOKED: "revoked",
            ocsp.OCSPCertStatus.UNKNOWN: "unknown",
        }[single.certificate_status]
        statuses.append(f"{single.serial_number:x}={word}")

    nonce = "none"
    try:
        nonce = response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce.hex()
    except x509.ExtensionNotFound:
        pass
    line = f"verified alg={response.signature_algorithm_oid.dotted_string} signer={signer} nonce={nonce}"
    return " ".join([line, *statuses])


def main():
    if sys.argv[1:] == ["--probe"]:
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
        except ImportError:
            sys.exit(1)
        import cryptography

        print(cryptography.__version__)
        return
    if len(sys.argv) != 3:
        sys.exit("usage: pyca_verify.py ISSUER_CERT RESPONSE")
    try:
        print(verify(sys.argv[1], sys.argv[2]))
    except Rejected as e:
        print(f"rejected: {e}")
        sys.exit(1)
    except ValueError as e:
        print(f"rejected: unparseable: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
