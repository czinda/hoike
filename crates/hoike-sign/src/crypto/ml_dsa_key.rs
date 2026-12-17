//! ML-DSA private keys in PKCS#8 (RFC 9881 §6).
//!
//! The `privateKey` OCTET STRING of an ML-DSA `PrivateKeyInfo` holds one of
//! three encodings:
//!
//! ```text
//! ML-DSA-PrivateKey ::= CHOICE {
//!     seed        [0] IMPLICIT OCTET STRING (SIZE (32)),
//!     expandedKey OCTET STRING,
//!     both        SEQUENCE { seed OCTET STRING (SIZE (32)),
//!                            expandedKey OCTET STRING } }
//! ```
//!
//! The `ml-dsa` crate reads only `seed`. OpenSSL 3.5 writes `both` by
//! default (`openssl genpkey -algorithm ML-DSA-65`), so a key made the
//! obvious way did not load. This module accepts `seed` and `both` — for
//! `both` it derives the key from the seed and checks that it matches the
//! stored expanded key, as RFC 9881 §6 asks — and refuses `expandedKey` with
//! an error that says why: an expanded key carries no seed, and importing one
//! needs the crate's unvalidated, deprecated decoder.

use ml_dsa::pkcs8::PrivateKeyInfoRef;

const SEED_LEN: usize = 32;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CONTEXT_0_PRIMITIVE: u8 = 0x80;

/// One DER TLV: `(tag, value, rest)`. Definite lengths only, as DER requires.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (len_bytes, rest) = rest.split_at(n);
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, rest)
    };
    if rest.len() < len {
        return None;
    }
    let (value, rest) = rest.split_at(len);
    Some((tag, value, rest))
}

/// The dotted `privateKeyAlgorithm` OID of a PKCS#8 `PrivateKeyInfo`.
pub(crate) fn algorithm_oid(pkcs8_der: &[u8]) -> Result<String, String> {
    let info = PrivateKeyInfoRef::try_from(pkcs8_der).map_err(|e| format!("PKCS#8: {e}"))?;
    Ok(info.algorithm.oid.to_string())
}

/// Load an ML-DSA signing key from PKCS#8 DER in the `seed` or `both` form.
/// The caller has already matched the `privateKeyAlgorithm` OID to `P`.
pub(crate) fn signing_key<P>(pkcs8_der: &[u8]) -> Result<ml_dsa::SigningKey<P>, String>
where
    P: ml_dsa::MlDsaParams,
{
    let info = PrivateKeyInfoRef::try_from(pkcs8_der).map_err(|e| format!("PKCS#8: {e}"))?;
    let malformed = || "malformed ML-DSA-PrivateKey (RFC 9881 §6)".to_string();
    let (tag, value, rest) = tlv(info.private_key.as_bytes()).ok_or_else(malformed)?;
    if !rest.is_empty() {
        return Err(malformed());
    }
    match tag {
        TAG_CONTEXT_0_PRIMITIVE => from_seed(value),
        TAG_SEQUENCE => {
            let (seed_tag, seed, rest) = tlv(value).ok_or_else(malformed)?;
            let (expanded_tag, expanded, rest) = tlv(rest).ok_or_else(malformed)?;
            if seed_tag != TAG_OCTET_STRING || expanded_tag != TAG_OCTET_STRING || !rest.is_empty()
            {
                return Err(malformed());
            }
            let key = from_seed::<P>(seed)?;
            #[allow(deprecated)]
            let derived = key.expanded_key().to_expanded();
            // Both values are secret: compare without an early exit.
            let same = derived.len() == expanded.len()
                && derived
                    .iter()
                    .zip(expanded)
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0;
            if !same {
                return Err(
                    "the seed does not derive the expanded key stored beside it \
                     (RFC 9881 §6 consistency check)"
                        .into(),
                );
            }
            Ok(key)
        }
        TAG_OCTET_STRING => Err(
            "the key file holds only the expanded private key (RFC 9881 `expandedKey`), \
             which carries no seed; use a key file that includes the seed (the `seed` or \
             `both` form — OpenSSL writes `both` by default). A seed cannot be recovered \
             from an expanded key"
                .into(),
        ),
        _ => Err(malformed()),
    }
}

fn from_seed<P>(seed: &[u8]) -> Result<ml_dsa::SigningKey<P>, String>
where
    P: ml_dsa::MlDsaParams,
{
    if seed.len() != SEED_LEN {
        return Err(format!(
            "ML-DSA seed is {} bytes, expected {SEED_LEN}",
            seed.len()
        ));
    }
    let mut buf = ml_dsa::Seed::default();
    buf.copy_from_slice(seed);
    let key = ml_dsa::SigningKey::<P>::from_seed(&buf);
    buf.fill(0);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::pkcs8::EncodePrivateKey;
    use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};

    fn der_len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n <= 0xff {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, n as u8]
        }
    }

    fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_len(value.len()));
        out.extend_from_slice(value);
        out
    }

    /// Re-wrap a seed-form PKCS#8 document around a different inner
    /// `ML-DSA-PrivateKey` encoding, keeping its AlgorithmIdentifier.
    fn pkcs8_with_inner(seed_form: &[u8], inner: &[u8]) -> Vec<u8> {
        let (_, body, _) = tlv(seed_form).unwrap();
        let (_, version, rest) = tlv(body).unwrap();
        let (_, algorithm, _) = tlv(rest).unwrap();
        let mut content = der(0x02, version);
        content.extend(der(TAG_SEQUENCE, algorithm));
        content.extend(der(TAG_OCTET_STRING, inner));
        der(TAG_SEQUENCE, &content)
    }

    fn check<P>(seed_byte: u8)
    where
        P: MlDsaParams,
        ml_dsa::SigningKey<P>: EncodePrivateKey + Keypair<VerifyingKey = ml_dsa::VerifyingKey<P>>,
    {
        let seed = [seed_byte; SEED_LEN];
        let key = ml_dsa::SigningKey::<P>::from_seed((&seed).into());
        let seed_form = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        #[allow(deprecated)]
        let expanded = key.expanded_key().to_expanded().to_vec();
        let public = key.verifying_key().encode().to_vec();
        let public_of = |k: &ml_dsa::SigningKey<P>| k.verifying_key().encode().to_vec();

        // seed: what the ml-dsa crate writes.
        assert_eq!(public_of(&signing_key::<P>(&seed_form).unwrap()), public);

        // both: what OpenSSL 3.5 writes by default.
        let mut both = der(TAG_OCTET_STRING, &seed);
        both.extend(der(TAG_OCTET_STRING, &expanded));
        let both = pkcs8_with_inner(&seed_form, &der(TAG_SEQUENCE, &both));
        assert_eq!(public_of(&signing_key::<P>(&both).unwrap()), public);

        // both, with a seed that does not derive the stored expanded key.
        let mut wrong = der(TAG_OCTET_STRING, &[seed_byte ^ 0xff; SEED_LEN]);
        wrong.extend(der(TAG_OCTET_STRING, &expanded));
        let wrong = pkcs8_with_inner(&seed_form, &der(TAG_SEQUENCE, &wrong));
        let err = signing_key::<P>(&wrong).err().unwrap();
        assert!(err.contains("consistency check"), "{err}");

        // expandedKey only: refused, and the error says why.
        let only = pkcs8_with_inner(&seed_form, &der(TAG_OCTET_STRING, &expanded));
        let err = signing_key::<P>(&only).err().unwrap();
        assert!(err.contains("only the expanded private key"), "{err}");

        // Malformed inner encodings never panic and never load.
        for inner in [
            Vec::new(),
            der(TAG_CONTEXT_0_PRIMITIVE, &seed[..31]),
            der(TAG_SEQUENCE, &der(TAG_OCTET_STRING, &seed)),
            der(0x02, &seed),
            {
                let mut trailing = der(TAG_CONTEXT_0_PRIMITIVE, &seed);
                trailing.push(0);
                trailing
            },
            vec![TAG_CONTEXT_0_PRIMITIVE, 0x85, 1, 2, 3, 4, 5],
        ] {
            assert!(signing_key::<P>(&pkcs8_with_inner(&seed_form, &inner)).is_err());
        }
    }

    #[test]
    fn loads_seed_and_both_forms_and_refuses_the_rest() {
        check::<MlDsa44>(0x11);
        check::<MlDsa65>(0x22);
        check::<MlDsa87>(0x33);
    }

    #[test]
    fn reports_the_algorithm_oid() {
        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed((&[7u8; SEED_LEN]).into());
        let doc = key.to_pkcs8_der().unwrap();
        assert_eq!(
            algorithm_oid(doc.as_bytes()).unwrap(),
            "2.16.840.1.101.3.4.3.18"
        );
        assert!(algorithm_oid(&[0x30, 0x00]).is_err());
    }
}
