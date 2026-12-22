//! The CRL-by-URL source reading from a real 389 Directory Server.
//!
//! `scripts/389ds-lab.sh up DIR` starts the directory; `source DIR/env`
//! exports what this file reads. Without the lab every test skips with a note
//! on stderr; `HOIKE_REQUIRE_389DS` (set in CI) turns that into a failure.
//!
//! Each test publishes CRLs it signs itself, now, in an entry of its own
//! (`cRLDistributionPoint`, RFC 4523) and reads them back the way a signer
//! would: as the lab's read-only user, or anonymously where the test says so.
//! No CA publishes here; `docs/qualification/389ds.md` says what that leaves
//! untested.
#![cfg(feature = "dogtag-sync")]

use std::collections::HashSet;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use hoike_sign::crl_fetch::{CrlFetchSettings, CrlUrlSource, LdapOptions};
use hoike_sign::crl_ldap::SETTLE_SECS;
use hoike_sign::{CertificateStatus, RevocationSource};
use ldap3::{LdapConn, LdapConnSettings, Mod};

mod crl_support;
use crl_support::{Ca, ca, crl, impostor_ca, pem};

const ATTRIBUTE: &str = "certificateRevocationList;binary";
/// The variable the tests' bind password is read from.
const PASSWORD_VARIABLE: &str = "HOIKE_TEST_LDAP_READER_PW";

struct Lab {
    url: String,
    ldaps_url: String,
    suffix: String,
    admin_dn: String,
    admin_pw: String,
    reader_dn: String,
    ca: PathBuf,
    other_ca: PathBuf,
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set; source the lab's env file"))
}

impl Lab {
    /// The lab, or `None` when it is not running (the calling test skips).
    fn get() -> Option<Lab> {
        if std::env::var_os("HOIKE_TEST_LDAP_URL").is_none() {
            assert!(
                std::env::var_os("HOIKE_REQUIRE_389DS").is_none(),
                "HOIKE_REQUIRE_389DS is set but the lab is not running (scripts/389ds-lab.sh)"
            );
            eprintln!("SKIPPED: HOIKE_TEST_LDAP_URL not set (scripts/389ds-lab.sh)");
            return None;
        }
        var(PASSWORD_VARIABLE);
        Some(Lab {
            url: var("HOIKE_TEST_LDAP_URL"),
            ldaps_url: var("HOIKE_TEST_LDAPS_URL"),
            suffix: var("HOIKE_TEST_LDAP_SUFFIX"),
            admin_dn: var("HOIKE_TEST_LDAP_ADMIN_DN"),
            admin_pw: var("HOIKE_TEST_LDAP_ADMIN_PW"),
            reader_dn: var("HOIKE_TEST_LDAP_READER_DN"),
            ca: var("HOIKE_TEST_LDAP_CA").into(),
            other_ca: var("HOIKE_TEST_LDAP_OTHER_CA").into(),
        })
    }

    /// A new entry holding `crls`, in a subtree of its own. With `anonymous`
    /// the subtree may be read without a bind.
    fn publish(&self, name: &str, anonymous: bool, crls: &[Vec<u8>]) -> Published {
        static N: AtomicU32 = AtomicU32::new(0);
        let unique = format!(
            "{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let parent = format!("ou={unique},{}", self.suffix);
        let mut conn = LdapConn::with_settings(
            LdapConnSettings::new().set_conn_timeout(Duration::from_secs(10)),
            &self.url,
        )
        .expect("connect");
        conn.simple_bind(&self.admin_dn, &self.admin_pw)
            .expect("bind")
            .success()
            .expect("Directory Manager bind");
        let mut attrs = vec![
            attr("objectClass", &[b"top", b"organizationalUnit"]),
            attr("ou", &[unique.as_bytes()]),
        ];
        if anonymous {
            attrs.push(attr(
                "aci",
                &[br#"(targetattr="*")(version 3.0; acl "hoike lab: anyone reads"; allow (read,search,compare) userdn="ldap:///anyone";)"#],
            ));
        }
        conn.add(&parent, attrs)
            .expect("add")
            .success()
            .expect("create the subtree");
        let dn = format!("cn=Example CA,{parent}");
        conn.add(
            &dn,
            vec![
                attr("objectClass", &[b"top", b"cRLDistributionPoint"]),
                attr("cn", &[b"Example CA"]),
                values(ATTRIBUTE, crls),
            ],
        )
        .expect("add")
        .success()
        .expect("publish the CRL entry");
        Published {
            conn,
            parent,
            // As a certificate's distribution point would carry it.
            path: format!("cn=Example%20CA,ou={unique},{}", self.suffix),
        }
    }

    /// Read as the lab's read-only user over `ldaps://`, trusting only the
    /// directory's own CA.
    fn settings(&self, ca: &Ca, published: &Published, cache: &Path) -> CrlFetchSettings {
        CrlFetchSettings {
            label: "ldap".into(),
            url: format!("{}/{}?{ATTRIBUTE}", self.ldaps_url, published.path),
            issuer_cert: ca.cert_der.clone(),
            cache_dir: Some(cache.to_path_buf()),
            timeout: Duration::from_secs(15),
            // Every snapshot in a test is a fetch attempt.
            min_interval: Duration::ZERO,
            max_bytes: 64 * 1024,
            tls_roots: Some(std::fs::read(&self.ca).unwrap()),
            ldap: LdapOptions {
                bind_dn: Some(self.reader_dn.clone()),
                bind_password_env: Some(PASSWORD_VARIABLE.into()),
                cleartext: false,
            },
        }
    }
}

struct Published {
    conn: LdapConn,
    parent: String,
    path: String,
}

impl Published {
    fn dn(&self) -> String {
        format!("cn=Example CA,{}", self.parent)
    }

    /// Replace every value of the attribute.
    fn replace(&mut self, crls: &[Vec<u8>]) {
        let (name, set) = values(ATTRIBUTE, crls);
        self.conn
            .modify(&self.dn(), vec![Mod::Replace(name, set)])
            .expect("modify")
            .success()
            .expect("replace the CRL");
    }
}

impl Drop for Published {
    fn drop(&mut self) {
        let _ = self.conn.delete(&self.dn());
        let _ = self.conn.delete(&self.parent);
    }
}

fn attr(name: &str, all: &[&[u8]]) -> (Vec<u8>, HashSet<Vec<u8>>) {
    (
        name.as_bytes().to_vec(),
        all.iter().map(|value| value.to_vec()).collect(),
    )
}

fn values(name: &str, all: &[Vec<u8>]) -> (Vec<u8>, HashSet<Vec<u8>>) {
    (name.as_bytes().to_vec(), all.iter().cloned().collect())
}

fn revoked(source: &CrlUrlSource, ca: &Ca) -> Vec<u8> {
    let mut serials: Vec<u8> = source
        .snapshot(&ca.identity)
        .unwrap()
        .entries
        .into_iter()
        .map(|(serial, status)| {
            assert!(matches!(status, CertificateStatus::Revoked { .. }));
            serial[0]
        })
        .collect();
    serials.sort();
    serials
}

fn count(source: &CrlUrlSource, result: &str) -> u64 {
    source.status().counts[result]
}

/// A loopback port with nothing listening on it.
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// The first read, a newer CRL, and an older one put back in its place.
#[test]
fn reads_the_crl_takes_a_newer_one_and_refuses_an_older_one() {
    let Some(lab) = Lab::get() else { return };
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let first = crl(&ca, 1, &[0x0a], 600, 3600);
    let mut published = lab.publish("follow", false, std::slice::from_ref(&first));
    let source = CrlUrlSource::new(lab.settings(&ca, &published, dir.path())).unwrap();

    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert_eq!(count(&source, "fetched"), 1);
    assert_eq!(source.status().cached_crl_number.as_deref(), Some("01"));

    published.replace(&[crl(&ca, 2, &[0x0a, 0x0b], 300, 3600)]);
    assert_eq!(revoked(&source, &ca), [0x0a, 0x0b]);
    assert_eq!(count(&source, "fetched"), 2);

    // Someone puts the old CRL back: serial 0b would stop being revoked.
    published.replace(&[first]);
    assert_eq!(revoked(&source, &ca), [0x0a, 0x0b]);
    assert_eq!(count(&source, "replayed"), 1);
    assert_eq!(source.status().cached_crl_number.as_deref(), Some("02"));

    // A signer that starts later has the newer CRL in its cache.
    let restarted = CrlUrlSource::new(lab.settings(&ca, &published, dir.path())).unwrap();
    assert_eq!(restarted.status().cached_crl_number.as_deref(), Some("02"));
}

/// An entry that has not changed costs a read of `modifyTimestamp` and no
/// more, once the stamp is old enough to be trusted. The proof that the CRL
/// itself is not read: a limit it would not fit under does not trip.
#[test]
fn an_unchanged_entry_is_not_read_again() {
    let Some(lab) = Lab::get() else { return };
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let mut published = lab.publish("unchanged", false, &[crl(&ca, 1, &[0x0a], 600, 3600)]);
    let source = CrlUrlSource::new(lab.settings(&ca, &published, dir.path())).unwrap();

    assert_eq!(revoked(&source, &ca), [0x0a]);
    // Read again at once: the same CRL comes back and nothing is accepted anew.
    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert_eq!(
        (count(&source, "fetched"), count(&source, "not_modified")),
        (1, 1)
    );

    std::thread::sleep(Duration::from_secs(SETTLE_SECS + 2));
    assert_eq!(revoked(&source, &ca), [0x0a]);
    assert_eq!(count(&source, "not_modified"), 2);

    let tiny = CrlFetchSettings {
        max_bytes: 16,
        ..lab.settings(&ca, &published, dir.path())
    };
    let limited = CrlUrlSource::new(tiny).unwrap();
    assert_eq!(revoked(&limited, &ca), [0x0a]);
    assert_eq!(limited.status().last_result, Some("not_modified"));

    // The entry changes: now the CRL is read, and it is over the limit. The
    // cached one, still valid, keeps the pass going.
    published.replace(&[crl(&ca, 2, &[0x0a, 0x0b], 300, 3600)]);
    assert_eq!(revoked(&limited, &ca), [0x0a]);
    let status = limited.status();
    assert_eq!(status.last_result, Some("error"));
    assert!(
        status.last_error.as_deref().unwrap().contains("max_bytes"),
        "{:?}",
        status.last_error
    );
}

/// `ldap://` upgrades with StartTLS and checks the directory's certificate;
/// cleartext is a choice, and never one made together with a bind.
#[test]
fn starttls_is_the_default_and_cleartext_never_carries_a_bind() {
    let Some(lab) = Lab::get() else { return };
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let published = lab.publish("transport", true, &[crl(&ca, 1, &[0x0a], 600, 3600)]);
    let ldap_url = format!("{}/{}?{ATTRIBUTE}", lab.url, published.path);
    let over_ldap = |cache: &Path| CrlFetchSettings {
        url: ldap_url.clone(),
        ..lab.settings(&ca, &published, cache)
    };

    let source = CrlUrlSource::new(over_ldap(dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0a]);

    // A directory whose certificate is not from the pinned CA is not spoken to.
    let elsewhere = tempfile::tempdir().unwrap();
    let wrong_ca = CrlFetchSettings {
        tls_roots: Some(std::fs::read(&lab.other_ca).unwrap()),
        ..over_ldap(elsewhere.path())
    };
    let source = CrlUrlSource::new(wrong_ca).unwrap();
    let refused = source
        .snapshot(&ca.identity)
        .err()
        .unwrap_or_else(|| panic!("TLS must fail"))
        .to_string();
    assert!(refused.contains("no cached CRL"), "{refused}");
    assert_eq!(count(&source, "error"), 1);

    let cleartext_bind = CrlFetchSettings {
        tls_roots: None,
        ldap: LdapOptions {
            cleartext: true,
            ..over_ldap(elsewhere.path()).ldap
        },
        ..over_ldap(elsewhere.path())
    };
    let refused = CrlUrlSource::new(cleartext_bind)
        .err()
        .unwrap_or_else(|| panic!("refused"))
        .to_string();
    assert!(refused.contains("never sent in cleartext"), "{refused}");

    // Anonymous and in cleartext: allowed, because the CRL is signed.
    let anonymous = CrlFetchSettings {
        tls_roots: None,
        ldap: LdapOptions {
            cleartext: true,
            ..Default::default()
        },
        ..over_ldap(elsewhere.path())
    };
    let source = CrlUrlSource::new(anonymous).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0a]);
}

/// An attribute holding several CRLs: the newest one this CA signed is taken,
/// and none at all when none of them is this CA's. The other CA has this
/// CA's name and a key of its own.
#[test]
fn of_several_values_the_newest_that_verifies_is_taken() {
    let Some(lab) = Lab::get() else { return };
    let (ca, other) = (ca(), impostor_ca());
    let dir = tempfile::tempdir().unwrap();
    let mut published = lab.publish(
        "several",
        false,
        &[
            crl(&other, 9, &[0x77], 60, 3600),
            crl(&ca, 1, &[0x0a], 900, 3600),
            // PEM, as some publishers store it.
            pem(&crl(&ca, 3, &[0x0a, 0x0b, 0x0c], 300, 3600)),
            crl(&ca, 2, &[0x0a, 0x0b], 600, 3600),
        ],
    );
    let source = CrlUrlSource::new(lab.settings(&ca, &published, dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0a, 0x0b, 0x0c]);
    assert_eq!(source.status().cached_crl_number.as_deref(), Some("03"));

    published.replace(&[
        crl(&other, 10, &[0x77], 60, 3600),
        crl(&other, 11, &[0x78], 30, 3600),
    ]);
    assert_eq!(revoked(&source, &ca), [0x0a, 0x0b, 0x0c]);
    assert_eq!(count(&source, "rejected"), 1);
    let problem = source.status().last_error.unwrap();
    assert!(problem.contains("none of the 2 CRLs"), "{problem}");
}

/// The directory away: a signer keeps going on the cached CRL while that is
/// valid, and fails its pass when it no longer is or was never there.
#[test]
fn a_directory_that_is_down_costs_nothing_until_the_cached_crl_expires() {
    let Some(lab) = Lab::get() else { return };
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let published = lab.publish("down", false, &[crl(&ca, 1, &[0x0a], 600, 4)]);
    let source = CrlUrlSource::new(lab.settings(&ca, &published, dir.path())).unwrap();
    assert_eq!(revoked(&source, &ca), [0x0a]);

    let away = |cache: &Path| CrlFetchSettings {
        url: format!("ldaps://localhost:{}/{}", closed_port(), published.path),
        ..lab.settings(&ca, &published, cache)
    };
    let restarted = CrlUrlSource::new(away(dir.path())).unwrap();
    assert_eq!(revoked(&restarted, &ca), [0x0a]);
    assert_eq!(count(&restarted, "error"), 1);

    std::thread::sleep(Duration::from_secs(5));
    let expired = restarted
        .snapshot(&ca.identity)
        .err()
        .unwrap_or_else(|| panic!("expired"))
        .to_string();
    assert!(
        expired.contains("nextUpdate") || expired.contains("expired"),
        "{expired}"
    );

    let empty = tempfile::tempdir().unwrap();
    let never = CrlUrlSource::new(away(empty.path())).unwrap();
    let refused = never
        .snapshot(&ca.identity)
        .err()
        .unwrap_or_else(|| panic!("no CRL"))
        .to_string();
    assert!(refused.contains("no cached CRL"), "{refused}");
}

/// What goes wrong at the directory is said in words an operator can act on.
#[test]
fn a_wrong_entry_bind_or_password_is_reported() {
    let Some(lab) = Lab::get() else { return };
    let ca = ca();
    let dir = tempfile::tempdir().unwrap();
    let published = lab.publish("errors", false, &[crl(&ca, 1, &[0x0a], 600, 3600)]);
    let problem = |settings: CrlFetchSettings| {
        let source = CrlUrlSource::new(settings).unwrap();
        source
            .snapshot(&ca.identity)
            .err()
            .unwrap_or_else(|| panic!("must fail"))
            .to_string()
    };

    let missing = CrlFetchSettings {
        url: format!("{}/cn=Nobody,{}", lab.ldaps_url, lab.suffix),
        ..lab.settings(&ca, &published, dir.path())
    };
    let said = problem(missing);
    assert!(
        said.contains("cn=Nobody") && said.contains("LDAP search"),
        "{said}"
    );

    // An anonymous bind may not read this subtree: nothing is found.
    let anonymous = CrlFetchSettings {
        ldap: LdapOptions::default(),
        ..lab.settings(&ca, &published, dir.path())
    };
    let said = problem(anonymous);
    assert!(said.contains("holds certificateRevocationList"), "{said}");

    let unset = CrlFetchSettings {
        ldap: LdapOptions {
            bind_password_env: Some("HOIKE_TEST_NO_SUCH_VARIABLE".into()),
            ..lab.settings(&ca, &published, dir.path()).ldap
        },
        ..lab.settings(&ca, &published, dir.path())
    };
    let said = problem(unset);
    assert!(
        said.contains("HOIKE_TEST_NO_SUCH_VARIABLE is not set"),
        "{said}"
    );

    let wrong_user = CrlFetchSettings {
        ldap: LdapOptions {
            bind_dn: Some(format!("uid=nobody,ou=people,{}", lab.suffix)),
            ..lab.settings(&ca, &published, dir.path()).ldap
        },
        ..lab.settings(&ca, &published, dir.path())
    };
    let said = problem(wrong_user);
    assert!(said.contains("LDAP bind as uid=nobody"), "{said}");
}
