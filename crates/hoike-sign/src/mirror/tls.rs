//! TLS settings for the SQL mirror connections (PostgreSQL, MariaDB).
//!
//! The mirror holds every serial a CA has issued and its revocation state,
//! and the DSN carries a password, so anything but a host-local socket
//! needs an authenticated, encrypted channel (FTP_ITC.1). The trust model is
//! the one the LDAP and forward channels use: the operator names the CA
//! that issued the database server's certificate (`mirror_tls_ca`). For
//! PostgreSQL nothing is trusted that was not named. The MariaDB client
//! library adds its built-in public web roots to the named CA and offers no
//! way to turn that off; `mariadb.rs` says what that means.
//!
//! The DSN chooses the mode; the configuration file supplies the trust
//! material. The DSN never carries certificate paths.

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
use std::path::Path;
use std::path::PathBuf;

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
use crate::error::{Result, SignError};

/// Trust material for a TLS mirror connection, from the `[ca.source]`
/// block (`mirror_tls_ca`, `mirror_tls_cert`, `mirror_tls_key`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MirrorTls {
    /// PEM bundle of the CA certificates the database server's certificate
    /// must chain to. Required by every TLS mode.
    pub ca: Option<PathBuf>,
    /// PEM client certificate chain, for servers that authenticate clients
    /// by certificate. Set together with `client_key`.
    pub client_cert: Option<PathBuf>,
    /// PEM private key for `client_cert`.
    pub client_key: Option<PathBuf>,
}

/// What a mirror connection will be, decided from the DSN before any
/// connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// No TLS: an explicit opt-out in the DSN.
    Cleartext,
    /// TLS; the server certificate must chain to `mirror_tls_ca`, but its
    /// name is not compared with the host connected to.
    VerifyCa,
    /// TLS; the server certificate must chain to `mirror_tls_ca` and name
    /// the host connected to.
    VerifyFull,
}

impl Channel {
    /// True for the modes that negotiate TLS.
    pub fn is_tls(self) -> bool {
        !matches!(self, Channel::Cleartext)
    }
}

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
impl MirrorTls {
    /// The pinned CA bundle, or the error a TLS-requesting DSN gets
    /// without one. `requested` is the DSN text that asked for TLS.
    pub(super) fn require_ca(&self, requested: &str) -> Result<&Path> {
        self.ca.as_deref().ok_or_else(|| {
            SignError::Config(format!(
                "mirror store: the DSN requests TLS ({requested}) but mirror_tls_ca is not \
                 set: name the PEM CA bundle that issued the database server's certificate \
                 in the [ca.source] block"
            ))
        })
    }

    /// The client certificate and key, when both are configured.
    pub(super) fn client_identity(&self) -> Result<Option<(&Path, &Path)>> {
        match (self.client_cert.as_deref(), self.client_key.as_deref()) {
            (Some(cert), Some(key)) => Ok(Some((cert, key))),
            (None, None) => Ok(None),
            _ => Err(SignError::Config(
                "mirror store: mirror_tls_cert and mirror_tls_key must be set together".into(),
            )),
        }
    }

    /// Refuse trust material that a cleartext connection would silently
    /// ignore: an operator who configured a CA expects it to be used.
    pub(super) fn refuse_unused(&self, opt_out: &str) -> Result<()> {
        if self.ca.is_some() || self.client_cert.is_some() || self.client_key.is_some() {
            return Err(SignError::Config(format!(
                "mirror store: mirror_tls_* is configured but the DSN says {opt_out} \
                 (cleartext): remove the TLS settings or request TLS in the DSN"
            )));
        }
        Ok(())
    }
}

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
/// The cleartext warning, shared by both backends.
pub(super) fn warn_cleartext(server: &str, opt_out: &str) {
    tracing::warn!(
        "mirror store: cleartext {server} connection ({opt_out}): issuance data and \
         credentials transit unencrypted (FTP_ITC.1) — lab use only"
    );
}

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
/// The warning for a mode that authenticates the CA but not the host.
pub(super) fn warn_verify_ca(server: &str, mode: &str, full: &str) {
    tracing::warn!(
        "mirror store: {server} connection with {mode}: the server certificate is checked \
         against mirror_tls_ca but its name is not compared with the host — any server \
         holding a certificate from that CA is accepted. Prefer {full}"
    );
}

#[cfg(any(feature = "mirror-postgres", feature = "mirror-mariadb"))]
/// Why encryption without authentication is refused.
pub(super) fn encrypt_only_refused(mode: &str, full: &str) -> SignError {
    SignError::Config(format!(
        "mirror store: {mode} encrypts without authenticating the server, which is not a \
         trusted channel: use {full} with mirror_tls_ca"
    ))
}

#[cfg(feature = "mirror-postgres")]
pub(super) use rustls_config::client_config;

/// A rustls client configuration built from [`MirrorTls`]. Used by the
/// PostgreSQL connector; the MariaDB client builds its own from the same
/// files.
#[cfg(feature = "mirror-postgres")]
mod rustls_config {
    use std::path::Path;
    use std::sync::Arc;

    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

    use super::MirrorTls;
    use crate::error::{Result, SignError};

    fn read_certs(path: &Path, what: &str) -> Result<Vec<CertificateDer<'static>>> {
        let certs = CertificateDer::pem_file_iter(path)
            .map_err(|e| {
                SignError::Config(format!(
                    "mirror store: opening {what} {}: {e}",
                    path.display()
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| {
                SignError::Config(format!(
                    "mirror store: parsing {what} {}: {e}",
                    path.display()
                ))
            })?;
        if certs.is_empty() {
            return Err(SignError::Config(format!(
                "mirror store: no certificates found in {what} {}",
                path.display()
            )));
        }
        Ok(certs)
    }

    /// Build the client configuration: aws-lc provider (named explicitly,
    /// so it does not depend on a process default), TLS 1.2 and 1.3, the
    /// pinned roots only, and the client certificate when configured.
    pub(in crate::mirror) fn client_config(
        tls: &MirrorTls,
        ca: &Path,
        verify_hostname: bool,
    ) -> Result<Arc<rustls::ClientConfig>> {
        let mut roots = RootCertStore::empty();
        for cert in read_certs(ca, "mirror_tls_ca")? {
            roots.add(cert).map_err(|e| {
                SignError::Config(format!(
                    "mirror store: mirror_tls_ca {}: not usable as a trust anchor: {e}",
                    ca.display()
                ))
            })?;
        }
        let roots = Arc::new(roots);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| SignError::Config(format!("mirror store: TLS protocol setup: {e}")))?;
        let webpki = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| SignError::Config(format!("mirror store: TLS verifier setup: {e}")))?;
        let builder = if verify_hostname {
            builder.with_webpki_verifier(webpki)
        } else {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(ChainOnly(webpki)))
        };
        let mut config = match tls.client_identity()? {
            Some((cert, key)) => {
                let chain = read_certs(cert, "mirror_tls_cert")?;
                let key = PrivateKeyDer::from_pem_file(key).map_err(|e| {
                    SignError::Config(format!(
                        "mirror store: reading mirror_tls_key {}: {e}",
                        key.display()
                    ))
                })?;
                builder.with_client_auth_cert(chain, key).map_err(|e| {
                    SignError::Config(format!("mirror store: client certificate: {e}"))
                })?
            }
            None => builder.with_no_client_auth(),
        };
        // PostgreSQL 17's direct TLS negotiation requires this protocol
        // name; servers negotiating the classic way ignore it.
        config.alpn_protocols = vec![b"postgresql".to_vec()];
        Ok(Arc::new(config))
    }

    /// `verify-ca`: full chain, validity and signature checks against the
    /// pinned roots, with exactly one failure forgiven — the certificate
    /// not naming the host.
    #[derive(Debug)]
    struct ChainOnly(Arc<WebPkiServerVerifier>);

    impl ServerCertVerifier for ChainOnly {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, Error> {
            match self.0.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Err(Error::InvalidCertificate(
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. },
                )) => Ok(ServerCertVerified::assertion()),
                other => other,
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }
}

/// The TLS lab started by `scripts/sql-mirror-tls-lab.sh`, for the
/// `tls_live_*` tests of both backends.
#[cfg(all(test, any(feature = "mirror-postgres", feature = "mirror-mariadb")))]
pub(super) mod lab {
    use std::path::PathBuf;

    use super::MirrorTls;

    /// The lab's certificate directory, or `None` when the lab is not
    /// running (the calling test skips). `HOIKE_REQUIRE_SQL_MIRROR_TLS`
    /// turns that into a failure, as CI sets it.
    pub fn dir() -> Option<PathBuf> {
        match std::env::var_os("HOIKE_TEST_MIRROR_TLS_DIR") {
            Some(dir) => Some(PathBuf::from(dir)),
            None => {
                assert!(
                    std::env::var_os("HOIKE_REQUIRE_SQL_MIRROR_TLS").is_none(),
                    "HOIKE_REQUIRE_SQL_MIRROR_TLS is set but the lab is not running \
                     (scripts/sql-mirror-tls-lab.sh)"
                );
                eprintln!(
                    "SKIPPED: HOIKE_TEST_MIRROR_TLS_DIR not set (scripts/sql-mirror-tls-lab.sh)"
                );
                None
            }
        }
    }

    /// A port the lab exported, e.g. `HOIKE_TEST_PG_TLS_PORT`.
    pub fn port(var: &str) -> u16 {
        std::env::var(var)
            .unwrap_or_else(|_| panic!("{var} is not set; source the lab's env file"))
            .parse()
            .unwrap_or_else(|_| panic!("{var} is not a port"))
    }

    /// Trust the lab's CA.
    pub fn pinned() -> MirrorTls {
        with_ca("ca.crt")
    }

    /// Trust the named certificate file in the lab directory.
    pub fn with_ca(file: &str) -> MirrorTls {
        let dir = dir().expect("checked by the caller");
        MirrorTls {
            ca: Some(dir.join(file)),
            ..MirrorTls::default()
        }
    }

    /// Trust the lab's CA and present the lab's client certificate.
    pub fn with_client_cert() -> MirrorTls {
        let dir = dir().expect("checked by the caller");
        MirrorTls {
            ca: Some(dir.join("ca.crt")),
            client_cert: Some(dir.join("client.crt")),
            client_key: Some(dir.join("client.key")),
        }
    }
}
