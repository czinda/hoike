//! Reading a CRL from an LDAP directory: the transport behind an `ldap://` or
//! `ldaps://` CRL url.
//!
//! CAs publish CRLs in the `certificateRevocationList` attribute of an entry
//! (RFC 4523), and certificates then carry an RFC 4516 URL for it. This module
//! parses that URL and performs the search; `crl_fetch` owns everything else —
//! the cache, authentication against the issuer certificate, the refusal of an
//! older CRL, the status and the audit events.
//!
//! * `ldaps://` is TLS from the first byte. `ldap://` upgrades with StartTLS
//!   before anything else is sent; staying in cleartext is an explicit choice
//!   and is never combined with a bind.
//! * The bind is anonymous unless a DN is configured; the password comes from
//!   an environment variable.
//! * A directory has no conditional GET. The entry's `modifyTimestamp` is read
//!   first, and the attribute itself only when that has changed. The stamp
//!   counts whole seconds, so one read within [`SETTLE_SECS`] of the change it
//!   records is not remembered: a second write in that same second would
//!   otherwise never be seen.
//! * Referrals are not followed.
//!
//! The URL parser is always built; the search needs `ldap3` (feature
//! `dogtag-sync`).

/// Entries a search may return before it is refused.
pub const MAX_ENTRIES: i32 = 16;

/// A `modifyTimestamp` younger than this when it is read is not kept as the
/// state the cached CRL was read under.
pub const SETTLE_SECS: u64 = 5;

/// The attribute read when the URL names none.
const DEFAULT_ATTRIBUTE: &str = "certificateRevocationList;binary";

/// How deep the search goes (RFC 4516 `scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LdapScope {
    Base,
    One,
    Sub,
}

/// An RFC 4516 URL that names a CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapCrlUrl {
    /// `ldap://host:port` or `ldaps://host:port`: what the connection takes.
    pub server: String,
    /// `ldaps://`.
    pub implicit_tls: bool,
    pub base_dn: String,
    /// As it is requested, options included.
    pub attribute: String,
    pub scope: LdapScope,
    /// As written, or `(objectClass=*)`.
    pub filter: String,
}

impl LdapCrlUrl {
    /// `ldap[s]://host[:port]/dn[?attribute[?scope[?filter]]]`.
    pub fn parse(url: &str) -> Result<LdapCrlUrl, String> {
        let bad = |why: &str| format!("CRL url \"{url}\": {why}");
        let parsed = url::Url::parse(url).map_err(|e| bad(&format!("not a URL: {e}")))?;
        let implicit_tls = match parsed.scheme() {
            "ldap" => false,
            "ldaps" => true,
            _ => return Err(bad("not an ldap:// or ldaps:// URL")),
        };
        let host = parsed
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| bad("an LDAP CRL url must name the directory host"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(bad(
                "must not carry credentials (use ldap_bind_dn and ldap_bind_password_env)",
            ));
        }
        if parsed.fragment().is_some() {
            return Err(bad("must not have a #fragment"));
        }
        let server = match parsed.port() {
            Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
            None => format!("{}://{host}", parsed.scheme()),
        };
        let base_dn = percent_decode(parsed.path().trim_start_matches('/'))
            .ok_or_else(|| bad("the DN is not valid percent-encoded UTF-8"))?;
        if base_dn.is_empty() {
            return Err(bad("must name the entry that holds the CRL (the DN)"));
        }

        let mut parts = parsed.query().unwrap_or("").split('?');
        let mut part = || {
            percent_decode(parts.next().unwrap_or(""))
                .ok_or_else(|| bad("not valid percent-encoded UTF-8"))
        };
        let attribute = part()?;
        let scope = part()?;
        let filter = part()?;
        let extensions = part()?;
        if !extensions.is_empty() {
            return Err(bad("LDAP URL extensions are not supported"));
        }

        let attribute = if attribute.is_empty() {
            DEFAULT_ATTRIBUTE.to_string()
        } else {
            attribute
        };
        if attribute.contains(',') {
            return Err(bad("names more than one attribute"));
        }
        let mut options = attribute.split(';');
        let name = options.next().unwrap_or("").to_ascii_lowercase();
        match name.as_str() {
            "certificaterevocationlist" | "authorityrevocationlist" => {}
            "deltarevocationlist" => {
                return Err(bad(
                    "deltaRevocationList is a delta CRL, which hoike does not accept; name \
                     certificateRevocationList",
                ));
            }
            _ => {
                return Err(bad("the attribute must be certificateRevocationList or \
                     authorityRevocationList, with or without ;binary"));
            }
        }
        if options.any(|option| !option.eq_ignore_ascii_case("binary")) {
            return Err(bad("the only attribute option accepted is ;binary"));
        }
        let scope = match scope.to_ascii_lowercase().as_str() {
            "" | "base" => LdapScope::Base,
            "one" => LdapScope::One,
            "sub" => LdapScope::Sub,
            _ => return Err(bad("the scope must be base, one or sub")),
        };
        let filter = if filter.is_empty() {
            "(objectClass=*)".to_string()
        } else if filter.starts_with('(') && filter.ends_with(')') {
            filter
        } else {
            return Err(bad(
                "the filter must be parenthesised, as in (cn=Example CA)",
            ));
        };
        Ok(LdapCrlUrl {
            server,
            implicit_tls,
            base_dn,
            attribute,
            scope,
            filter,
        })
    }

    /// The attribute's name without options, as a server may return it either
    /// way.
    pub fn attribute_name(&self) -> &str {
        self.attribute.split(';').next().unwrap_or("")
    }
}

/// Unix seconds of a `modifyTimestamp` (`yyyyMMddHHmmss[.f]Z`).
#[cfg(any(feature = "dogtag-sync", test))]
fn generalized_time(stamp: &str) -> Option<u64> {
    let digits = stamp.get(..14)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !stamp.ends_with('Z') {
        return None;
    }
    let field = |range: std::ops::Range<usize>| digits[range].parse::<u64>().ok();
    let (year, month, day) = (field(0..4)?, field(4..6)?, field(6..8)?);
    let (hour, minute, second) = (field(8..10)?, field(10..12)?, field(12..14)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || year < 1970 {
        return None;
    }
    // Days from 1970-01-01 (the civil-from-days algorithm, run backwards).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let year_of_era = year - era * 400;
    let shifted = (month + 9) % 12;
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// One string for the `modifyTimestamp` of every entry read (`(dn, stamp)`),
/// to compare with the next read; and whether it may be kept. `None` when an
/// entry shows no stamp: then every poll reads the CRL.
#[cfg(any(feature = "dogtag-sync", test))]
fn timestamp_state(mut stamps: Vec<(String, Option<String>)>, now: u64) -> Option<(String, bool)> {
    stamps.sort();
    let mut lines = Vec::with_capacity(stamps.len());
    let mut settled = true;
    for (dn, stamp) in stamps {
        let stamp = stamp?;
        settled &= generalized_time(&stamp).is_some_and(|at| at + SETTLE_SECS <= now);
        lines.push(format!("{dn} {stamp}"));
    }
    Some((lines.join("\n"), settled))
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(feature = "dogtag-sync")]
pub(crate) use search::fetch;

#[cfg(feature = "dogtag-sync")]
mod search {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry, SearchOptions};

    use super::{LdapCrlUrl, LdapScope, MAX_ENTRIES};
    use crate::crl_fetch::{CrlFetchSettings, Fetched};

    /// Read the CRL attribute, unless `validator` (the `modifyTimestamp`
    /// state the cached CRL was read under) still describes the directory.
    ///
    /// The blocking LDAP client drives a runtime of its own and panics when
    /// it is started on a thread that already runs one, which is where a
    /// signer's first pass calls from. So the exchange gets a thread.
    pub(crate) fn fetch(
        settings: &CrlFetchSettings,
        validator: Option<String>,
    ) -> Result<Fetched, String> {
        std::thread::scope(|threads| {
            threads
                .spawn(|| exchange(settings, validator))
                .join()
                .unwrap_or_else(|_| Err("the LDAP exchange panicked".into()))
        })
    }

    fn exchange(settings: &CrlFetchSettings, validator: Option<String>) -> Result<Fetched, String> {
        let url = LdapCrlUrl::parse(&settings.url)?;
        let deadline = Instant::now() + settings.timeout;
        let left = |what: &str| {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or_else(|| format!("timed out after {} s ({what})", settings.timeout.as_secs()))
        };

        let mut conn = connect(settings, &url)?;
        if let Some(bind_dn) = &settings.ldap.bind_dn {
            let variable = settings
                .ldap
                .bind_password_env
                .as_deref()
                .ok_or("ldap_bind_dn needs ldap_bind_password_env")?;
            let password = std::env::var(variable).map_err(|_| {
                format!("the bind password variable {variable} is not set in the environment")
            })?;
            conn.with_timeout(left("bind")?)
                .simple_bind(bind_dn, &password)
                .and_then(|result| result.success())
                .map_err(|e| format!("LDAP bind as {bind_dn}: {e}"))?;
        }

        let scope = match url.scope {
            LdapScope::Base => Scope::Base,
            LdapScope::One => Scope::OneLevel,
            LdapScope::Sub => Scope::Subtree,
        };
        // Only entries that hold the attribute, whatever else the filter says.
        let filter = format!("(&{}({}=*))", url.filter, url.attribute_name());
        let mut search = |attribute: &str, what: &str| -> Result<Vec<SearchEntry>, String> {
            let (entries, _) = conn
                .with_search_options(SearchOptions::new().sizelimit(MAX_ENTRIES))
                .with_timeout(left(what)?)
                .search(&url.base_dn, scope, &filter, vec![attribute])
                .and_then(|result| result.success())
                .map_err(|e| format!("LDAP search at \"{}\": {e}", url.base_dn))?;
            Ok(entries.into_iter().map(SearchEntry::construct).collect())
        };

        // `modifyTimestamp` first: it is small, and an unchanged directory
        // then costs no transfer of the CRL itself.
        let stamps = search("modifyTimestamp", "reading modifyTimestamp")?;
        if stamps.is_empty() {
            return Err(format!(
                "no entry at \"{}\" holds {} (or the bind may not read it)",
                url.base_dn,
                url.attribute_name()
            ));
        }
        let stamps = stamps
            .iter()
            .map(|entry| {
                let stamp = entry
                    .attrs
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case("modifyTimestamp"))
                    .and_then(|(_, values)| values.first().cloned());
                (entry.dn.clone(), stamp)
            })
            .collect();
        let now = crate::source::unix_now().map_err(|e| e.to_string())?;
        let state = super::timestamp_state(stamps, now);
        if let (Some((current, _)), Some(held)) = (&state, &validator) {
            if current == held {
                let _ = conn.unbind();
                return Ok(Fetched::NotModified);
            }
        }

        let entries = search(&url.attribute, "reading the CRL")?;
        let _ = conn.unbind();
        let wanted = url.attribute_name();
        let mut candidates: Vec<Vec<u8>> = Vec::new();
        for entry in entries {
            let named = |key: &String| {
                key.split(';')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
            };
            // DER arrives as a binary value; a CRL stored as PEM is text.
            for (key, values) in entry.bin_attrs {
                if named(&key) {
                    candidates.extend(values);
                }
            }
            for (key, values) in entry.attrs {
                if named(&key) {
                    candidates.extend(values.into_iter().map(String::into_bytes));
                }
            }
        }
        candidates.retain(|value| !value.is_empty());
        if candidates.is_empty() {
            return Err(format!(
                "the directory returned no {wanted} value at \"{}\"",
                url.base_dn
            ));
        }
        // The library reads a whole response before this can look at it, so
        // the cap bounds what is kept, not what the directory may send.
        let total: u64 = candidates.iter().map(|value| value.len() as u64).sum();
        if total > settings.max_bytes {
            return Err(format!(
                "the directory returned {total} bytes of CRL, over the {} byte limit (max_bytes)",
                settings.max_bytes
            ));
        }
        Ok(Fetched::Body {
            candidates,
            etag: None,
            last_modified: state
                .filter(|(_, settled)| *settled)
                .map(|(state, _)| state),
        })
    }

    fn connect(settings: &CrlFetchSettings, url: &LdapCrlUrl) -> Result<LdapConn, String> {
        let mut conn =
            LdapConnSettings::new().set_conn_timeout(settings.timeout.min(Duration::from_secs(10)));
        if !url.implicit_tls && !settings.ldap.cleartext {
            // Completed before the bind and before any search.
            conn = conn.set_starttls(true);
        }
        if let Some(roots) = &settings.tls_roots {
            conn = conn.set_config(Arc::new(client_config(roots)?));
        }
        LdapConn::with_settings(conn, &url.server)
            .map_err(|e| format!("LDAP connect {}: {e}", url.server))
    }

    /// A TLS client that trusts only `roots` (PEM, one or more, or one DER
    /// certificate), on the AWS-LC provider like the rest of the build.
    fn client_config(roots: &[u8]) -> Result<rustls::ClientConfig, String> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        // A PEM file may open with text (NSS writes the nickname first).
        let pem = roots.windows(10).any(|window| window == b"-----BEGIN");
        let certs: Vec<CertificateDer<'static>> = if pem {
            CertificateDer::pem_slice_iter(roots)
                .collect::<Result<_, _>>()
                .map_err(|e| format!("directory ca_cert: {e}"))?
        } else {
            vec![CertificateDer::from(roots.to_vec())]
        };
        if certs.is_empty() {
            return Err("directory ca_cert holds no certificate".into());
        }
        let mut store = rustls::RootCertStore::empty();
        for cert in certs {
            store
                .add(cert)
                .map_err(|e| format!("directory ca_cert: {e}"))?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Ok(rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("LDAP TLS setup: {e}"))?
            .with_root_certificates(store)
            .with_no_client_auth())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_rfc_4516_url() {
        let url = LdapCrlUrl::parse(
            "ldaps://ldap.pki.example/cn=Example%20CA,o=pki?certificateRevocationList;binary",
        )
        .unwrap();
        assert_eq!(url.server, "ldaps://ldap.pki.example");
        assert!(url.implicit_tls);
        assert_eq!(url.base_dn, "cn=Example CA,o=pki");
        assert_eq!(url.attribute, "certificateRevocationList;binary");
        assert_eq!(url.scope, LdapScope::Base);
        assert_eq!(url.filter, "(objectClass=*)");

        let url = LdapCrlUrl::parse(
            "ldap://127.0.0.1:3389/ou=crl,o=pki?certificaterevocationlist?sub?(cn=Example CA)",
        )
        .unwrap();
        assert_eq!(url.server, "ldap://127.0.0.1:3389");
        assert!(!url.implicit_tls);
        assert_eq!(url.attribute, "certificaterevocationlist");
        assert_eq!(url.scope, LdapScope::Sub);
        assert_eq!(url.filter, "(cn=Example CA)");
    }

    #[test]
    fn the_attribute_defaults_to_the_crl() {
        let url = LdapCrlUrl::parse("ldap://ds.example/cn=CA,o=pki").unwrap();
        assert_eq!(url.attribute, "certificateRevocationList;binary");
        let url = LdapCrlUrl::parse("ldap://ds.example/cn=CA,o=pki??one").unwrap();
        assert_eq!(url.attribute, "certificateRevocationList;binary");
        assert_eq!(url.scope, LdapScope::One);
    }

    #[test]
    fn reads_modify_timestamps() {
        assert_eq!(generalized_time("19700101000000Z"), Some(0));
        assert_eq!(generalized_time("20000229120000Z"), Some(951_825_600));
        assert_eq!(generalized_time("20261222203000.123Z"), Some(1_797_971_400));
        for bad in [
            "",
            "20261222",
            "2026122220300Z",
            "20261322203000Z",
            "20261222203000",
        ] {
            assert_eq!(generalized_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_fresh_timestamp_is_compared_but_not_kept() {
        let at = generalized_time("20261222203000Z").unwrap();
        let stamps = || {
            vec![
                ("cn=b".to_string(), Some("20261222203000Z".to_string())),
                ("cn=a".to_string(), Some("20261222202000Z".to_string())),
            ]
        };
        let (state, settled) = timestamp_state(stamps(), at + SETTLE_SECS).unwrap();
        assert_eq!(state, "cn=a 20261222202000Z\ncn=b 20261222203000Z");
        assert!(settled);
        // Read in the second it was written: another write may still land in it.
        assert!(!timestamp_state(stamps(), at).unwrap().1);
        // A clock behind the directory's reads as not settled, never as settled.
        assert!(!timestamp_state(stamps(), at - 60).unwrap().1);
        // An entry that shows no stamp: nothing to compare.
        let mut hidden = stamps();
        hidden[0].1 = None;
        assert_eq!(timestamp_state(hidden, at + 60), None);
    }

    #[test]
    fn refuses_what_it_would_not_read_correctly() {
        for (url, why) in [
            ("ldap://ds.example/cn=CA?deltaRevocationList", "delta CRL"),
            (
                "ldap://ds.example/cn=CA?cACertificate;binary",
                "must be certificateRevocationList",
            ),
            (
                "ldap://ds.example/cn=CA?certificateRevocationList,cn",
                "more than one",
            ),
            (
                "ldap://ds.example/cn=CA?certificateRevocationList;lang-en",
                ";binary",
            ),
            (
                "ldap://ds.example/cn=CA?certificateRevocationList?children",
                "scope",
            ),
            (
                "ldap://ds.example/cn=CA?certificateRevocationList?base?cn=CA",
                "parenthesised",
            ),
            (
                "ldap://ds.example/cn=CA?certificateRevocationList?base??x-ext=1",
                "extensions",
            ),
            ("ldap://ds.example/", "the DN"),
            ("ldap:///cn=CA,o=pki", "host"),
            ("ldap://uid:secret@ds.example/cn=CA", "credentials"),
            ("ldap://ds.example/cn=%ZZ", "percent-encoded"),
            ("http://ds.example/ca.crl", "not an ldap://"),
        ] {
            let refused = LdapCrlUrl::parse(url).expect_err(url);
            assert!(refused.contains(why), "{url}: {refused}");
        }
    }
}
