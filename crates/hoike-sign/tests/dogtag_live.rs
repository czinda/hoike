//! The dogtag-sync change feeds against a real 389 Directory Server.
//!
//! `scripts/389ds-lab.sh up DIR` starts the servers; `source DIR/env` exports
//! what this file reads. Without the lab every test skips with a note on
//! stderr; `HOIKE_REQUIRE_389DS` (set in CI) turns that into a failure.
//!
//! There is no Dogtag CA in the lab. The tests write certificate records
//! themselves in the form Dogtag's record mappers produce (`DateMapper`,
//! `RevocationInfoMapper`, `BigIntegerMapper` in the PKI source): `cn` is the
//! decimal serial, dates are `yyyyMMddHHmmssZ`, the revocation reason lives
//! inside `revInfo`. What a real CA writes that these records do not have is
//! listed in `docs/qualification/389ds.md`.
//!
//! Every test uses its own repository subtree, and the sync user is a
//! read-only account, never Directory Manager. The tests share one directory
//! and some of them restart it or delete changelog records, so they take a
//! lock and run one at a time.
#![cfg(feature = "dogtag-sync")]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hoike_sign::mirror::Store;
use hoike_sign::source::{
    CaIdentity, CertificateStatus, CompletenessProof, RevocationSource, StatusSnapshot,
};
use hoike_sign::{DogtagSyncConfig, DogtagSyncSource, FeedKind};
use ldap3::{LdapConn, LdapConnSettings, Mod, Scope, SearchEntry};
use x509_cert::ext::pkix::CrlReason;

const ALL_FEEDS: [FeedKind; 4] = [
    FeedKind::Changelog,
    FeedKind::Timestamp,
    FeedKind::Syncrepl,
    FeedKind::Fullpoll,
];

/// One test at a time: they share a directory and its changelog.
static LAB_LOCK: Mutex<()> = Mutex::new(());

struct Lab {
    _guard: MutexGuard<'static, ()>,
    url: String,
    ldaps_url: String,
    plain_url: String,
    suffix: String,
    admin_dn: String,
    admin_pw: String,
    reader_dn: String,
    reader_pw: String,
    unlimited_reader_dn: String,
    ca: PathBuf,
    other_ca: PathBuf,
    container: String,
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
        Some(Lab {
            _guard: LAB_LOCK.lock().unwrap_or_else(|e| e.into_inner()),
            url: var("HOIKE_TEST_LDAP_URL"),
            ldaps_url: var("HOIKE_TEST_LDAPS_URL"),
            plain_url: var("HOIKE_TEST_LDAP_PLAIN_URL"),
            suffix: var("HOIKE_TEST_LDAP_SUFFIX"),
            admin_dn: var("HOIKE_TEST_LDAP_ADMIN_DN"),
            admin_pw: var("HOIKE_TEST_LDAP_ADMIN_PW"),
            reader_dn: var("HOIKE_TEST_LDAP_READER_DN"),
            reader_pw: var("HOIKE_TEST_LDAP_READER_PW"),
            unlimited_reader_dn: var("HOIKE_TEST_LDAP_UNLIMITED_READER_DN"),
            ca: var("HOIKE_TEST_LDAP_CA").into(),
            other_ca: var("HOIKE_TEST_LDAP_OTHER_CA").into(),
            container: var("HOIKE_TEST_LDAP_CONTAINER"),
        })
    }

    /// A Directory Manager connection to `url`, for writing test records.
    fn admin(&self, url: &str) -> LdapConn {
        let mut conn = LdapConn::with_settings(
            LdapConnSettings::new().set_conn_timeout(Duration::from_secs(10)),
            url,
        )
        .expect("connect");
        conn.simple_bind(&self.admin_dn, &self.admin_pw)
            .expect("bind")
            .success()
            .expect("Directory Manager bind");
        conn
    }

    /// A new, empty certificate repository on the main server.
    fn repo(&self, name: &str) -> Repo {
        self.repo_on(&self.url, name)
    }

    fn repo_on(&self, url: &str, name: &str) -> Repo {
        static N: AtomicU32 = AtomicU32::new(0);
        let unique = format!(
            "{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let base = format!("ou={unique},ou=ca,{}", self.suffix);
        let mut conn = self.admin(url);
        conn.add(
            &base,
            vec![
                attr("objectClass", &["top", "organizationalUnit"]),
                attr("ou", &[unique.as_str()]),
            ],
        )
        .expect("add")
        .success()
        .expect("create repository");
        Repo {
            conn,
            base,
            url: url.to_string(),
        }
    }

    /// The configuration a signer would run with: the read-only user.
    fn config(&self, repo: &Repo, feed: FeedKind) -> DogtagSyncConfig {
        DogtagSyncConfig {
            ldap_url: repo.url.clone(),
            base_dn: repo.base.clone(),
            bind_dn: self.reader_dn.clone(),
            bind_password: self.reader_pw.clone(),
            cookie_path: PathBuf::from("/nonexistent/hoike-live-test-cookie"),
            filter: "(objectClass=certificateRecord)".into(),
            tls: "none".into(),
            ca_cert: None,
            feed,
            reconcile_secs: None,
            mirror_backend: "sqlite".into(),
            mirror_dsn: None,
        }
    }

    fn restart_server(&self) {
        let status = std::process::Command::new("docker")
            .args(["restart", &self.container])
            .output()
            .expect("docker restart");
        assert!(status.status.success(), "docker restart failed");
        for _ in 0..120 {
            if let Ok(mut conn) = LdapConn::new(&self.url) {
                if conn
                    .simple_bind(&self.admin_dn, &self.admin_pw)
                    .and_then(|r| r.success())
                    .is_ok()
                {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        panic!("the directory did not come back after a restart");
    }
}

fn set(values: &[&str]) -> HashSet<String> {
    values.iter().map(|v| v.to_string()).collect()
}

fn attr(name: &str, values: &[&str]) -> (String, HashSet<String>) {
    (name.to_string(), set(values))
}

fn replace(name: &str, values: &[&str]) -> Mod<String> {
    Mod::Replace(name.to_string(), set(values))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `yyyyMMddHHmmssZ`, the form Dogtag's `DateMapper` writes.
fn generalized(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}Z",
        (secs / 3600) % 24,
        (secs / 60) % 60,
        secs % 60
    )
}

/// A certificate repository subtree and a Directory Manager connection that
/// plays the CA: it issues, revokes, releases and deletes records.
struct Repo {
    conn: LdapConn,
    base: String,
    url: String,
}

impl Repo {
    fn dn(&self, serial: u64) -> String {
        format!("cn={serial},{}", self.base)
    }

    fn issue(&mut self, serial: u64, not_after: u64) {
        self.issue_with_status(serial, not_after, "VALID");
    }

    fn issue_with_status(&mut self, serial: u64, not_after: u64, status: &str) {
        let decimal = serial.to_string();
        // Dogtag's BigIntegerMapper: two-digit length, then the decimal value.
        let serialno = format!("{:02}{decimal}", decimal.len());
        let created = generalized(now());
        self.conn
            .add(
                &self.dn(serial),
                vec![
                    attr("objectClass", &["top", "certificateRecord"]),
                    attr("cn", &[decimal.as_str()]),
                    attr("serialno", &[serialno.as_str()]),
                    attr("certStatus", &[status]),
                    attr("dateOfCreate", &[created.as_str()]),
                    attr("dateOfModify", &[created.as_str()]),
                    attr("notBefore", &[generalized(now() - 86_400).as_str()]),
                    attr("notAfter", &[generalized(not_after).as_str()]),
                    attr("subjectName", &[format!("CN=lab {serial}").as_str()]),
                ],
            )
            .expect("add")
            .success()
            .expect("issue");
    }

    /// Revoke as Dogtag does: status, `revokedOn`, `revokedBy`, and
    /// `revInfo` carrying the date and the reason.
    fn revoke(&mut self, serial: u64, at: u64, reason: u32) {
        self.revoke_with_status(serial, at, reason, "REVOKED");
    }

    fn revoke_with_status(&mut self, serial: u64, at: u64, reason: u32, status: &str) {
        let date = generalized(at);
        let info = format!("{date};CRLReasonExtension={reason}");
        self.conn
            .modify(
                &self.dn(serial),
                vec![
                    replace("certStatus", &[status]),
                    replace("revokedOn", &[date.as_str()]),
                    replace("revokedBy", &["caadmin"]),
                    replace("revInfo", &[info.as_str()]),
                    replace("dateOfModify", &[generalized(now()).as_str()]),
                ],
            )
            .expect("modify")
            .success()
            .expect("revoke");
    }

    /// Take a certificate off hold: valid again, revocation data removed.
    fn release(&mut self, serial: u64) {
        self.conn
            .modify(
                &self.dn(serial),
                vec![
                    replace("certStatus", &["VALID"]),
                    Mod::Delete("revokedOn".to_string(), HashSet::new()),
                    Mod::Delete("revInfo".to_string(), HashSet::new()),
                    replace("dateOfModify", &[generalized(now()).as_str()]),
                ],
            )
            .expect("modify")
            .success()
            .expect("release");
    }

    fn delete(&mut self, serial: u64) {
        self.conn
            .delete(&self.dn(serial))
            .expect("delete")
            .success()
            .expect("delete record");
    }

    /// The changelog's highest change number.
    fn last_changenumber(&mut self) -> u64 {
        let (entries, _) = self
            .conn
            .search("", Scope::Base, "(objectClass=*)", vec!["lastchangenumber"])
            .expect("search")
            .success()
            .expect("root DSE");
        SearchEntry::construct(entries.into_iter().next().expect("root DSE"))
            .attrs
            .get("lastchangenumber")
            .and_then(|v| v.first())
            .and_then(|v| v.parse().ok())
            .expect("lastchangenumber")
    }

    /// Remove changelog records, as trimming does.
    fn trim_changelog(&mut self, numbers: impl IntoIterator<Item = u64>) {
        for n in numbers {
            let result = self
                .conn
                .delete(&format!("changenumber={n},cn=changelog"))
                .expect("delete");
            // rc 32: that record was already trimmed.
            assert!(
                result.rc == 0 || result.rc == 32,
                "trim changenumber {n}: {result}"
            );
        }
    }
}

/// A signer's view of one repository: a source and its own mirror.
struct Signer {
    source: DogtagSyncSource,
    ca: CaIdentity,
    _dir: tempfile::TempDir,
}

impl Signer {
    fn new(config: DogtagSyncConfig) -> Signer {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_sqlite(&dir.path().join("mirror.sqlite3")).unwrap());
        Signer {
            source: DogtagSyncSource::new(config, store),
            ca: CaIdentity {
                label: "lab".into(),
                issuer_name_der: b"lab issuer name".to_vec(),
                issuer_key_bytes: b"lab issuer key".to_vec(),
            },
            _dir: dir,
        }
    }

    fn sync(&self) -> StatusSnapshot {
        self.source.snapshot(&self.ca).expect("sync")
    }

    fn proof(&self) -> CompletenessProof {
        self.source.completeness()
    }
}

fn serial(n: u64) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
    bytes[first..].to_vec()
}

fn status(snapshot: &StatusSnapshot, n: u64) -> Option<&CertificateStatus> {
    snapshot.entries.get(&serial(n))
}

fn assert_good(snapshot: &StatusSnapshot, n: u64, context: &str) {
    assert!(
        matches!(status(snapshot, n), Some(CertificateStatus::Good)),
        "{context}: serial {n} should be good, got {:?}",
        status(snapshot, n)
    );
}

fn assert_revoked(snapshot: &StatusSnapshot, n: u64, at: u64, reason: CrlReason, context: &str) {
    match status(snapshot, n) {
        Some(CertificateStatus::Revoked {
            revocation_time,
            reason: got,
        }) => {
            assert_eq!(
                *revocation_time, at,
                "{context}: serial {n} revocation time"
            );
            assert_eq!(*got, Some(reason), "{context}: serial {n} reason");
        }
        other => panic!("{context}: serial {n} should be revoked, got {other:?}"),
    }
}

fn assert_absent(snapshot: &StatusSnapshot, n: u64, context: &str) {
    assert!(
        status(snapshot, n).is_none(),
        "{context}: serial {n} should be absent, got {:?}",
        status(snapshot, n)
    );
}

/// Timestamps in the directory have one-second resolution. Step past the
/// current second so a change made next is strictly later than the last sync.
fn next_second() {
    std::thread::sleep(Duration::from_millis(1100));
}

// ── 1. Initial load ─────────────────────────────────────────────────────────

/// Every feed reads a repository of Dogtag-form records correctly on its
/// first sync: status, revocation time, revocation reason and expiry.
#[test]
fn initial_load_reads_dogtag_records() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("initial");
    let not_after = now() + 365 * 86_400;
    let revoked_at = now() - 3_600;
    repo.issue(10, not_after);
    repo.issue(11, not_after);
    repo.revoke(11, revoked_at, 1);
    repo.issue(12, not_after);
    repo.revoke(12, revoked_at, 6);
    repo.issue_with_status(13, now() - 60, "EXPIRED");
    repo.issue_with_status(14, not_after, "INVALID");
    repo.issue(15, now() - 60);
    repo.revoke_with_status(15, revoked_at, 4, "REVOKED_EXPIRED");
    // A serial wider than 64 bits, as random serial numbers are.
    let wide = "248163264128256512102420484096";
    repo.conn
        .add(
            &format!("cn={wide},{}", repo.base),
            vec![
                attr("objectClass", &["top", "certificateRecord"]),
                attr("cn", &[wide]),
                attr("serialno", &[format!("{}{wide}", wide.len()).as_str()]),
                attr("certStatus", &["VALID"]),
                attr("notAfter", &[generalized(not_after).as_str()]),
            ],
        )
        .unwrap()
        .success()
        .unwrap();

    for feed in ALL_FEEDS {
        let context = format!("{feed:?}");
        let signer = Signer::new(lab.config(&repo, feed));
        let snapshot = signer.sync();

        assert_good(&snapshot, 10, &context);
        assert_revoked(
            &snapshot,
            11,
            revoked_at,
            CrlReason::KeyCompromise,
            &context,
        );
        assert_revoked(
            &snapshot,
            12,
            revoked_at,
            CrlReason::CertificateHold,
            &context,
        );
        assert_absent(&snapshot, 13, &context);
        assert_absent(&snapshot, 14, &context);
        assert_revoked(&snapshot, 15, revoked_at, CrlReason::Superseded, &context);
        let wide_bytes = num_bytes(wide);
        assert!(
            matches!(
                snapshot.entries.get(&wide_bytes),
                Some(CertificateStatus::Good)
            ),
            "{context}: the wide serial should be good"
        );
        assert_eq!(
            snapshot.entries.len(),
            5,
            "{context}: {:?}",
            snapshot.entries
        );
        assert_eq!(
            snapshot.not_after.get(&serial(10)),
            Some(&not_after),
            "{context}: notAfter"
        );

        // A feed that cannot see deletions proves nothing complete without a
        // reconciliation bound.
        match feed {
            FeedKind::Timestamp => assert_eq!(signer.proof(), CompletenessProof::Partial),
            _ => assert_eq!(
                signer.proof(),
                CompletenessProof::Authoritative,
                "{context}"
            ),
        }
    }

    let mut bounded = lab.config(&repo, FeedKind::Timestamp);
    bounded.reconcile_secs = Some(3_600);
    let signer = Signer::new(bounded);
    signer.sync();
    assert_eq!(signer.proof(), CompletenessProof::Authoritative);
}

/// Big-endian bytes of a decimal string.
fn num_bytes(decimal: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = vec![0];
    for digit in decimal.bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in bytes.iter_mut().rev() {
            let v = u32::from(*byte) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    bytes
}

// ── 2. Issue, revoke, release ───────────────────────────────────────────────

/// After the first sync, each feed picks up a new certificate, a revocation
/// and a certificate coming off hold.
#[test]
fn incremental_changes_reach_every_feed() {
    let Some(lab) = Lab::get() else { return };
    let not_after = now() + 365 * 86_400;
    for feed in ALL_FEEDS {
        let context = format!("{feed:?}");
        let mut repo = lab.repo("incremental");
        repo.issue(20, not_after);
        repo.issue(21, not_after);
        repo.issue(22, not_after);
        let held_at = now() - 7_200;
        repo.revoke(22, held_at, 6);

        let signer = Signer::new(lab.config(&repo, feed));
        let first = signer.sync();
        assert_good(&first, 20, &context);
        assert_good(&first, 21, &context);
        assert_revoked(&first, 22, held_at, CrlReason::CertificateHold, &context);

        next_second();
        let revoked_at = now() - 60;
        repo.issue(23, not_after);
        repo.revoke(21, revoked_at, 5);
        repo.release(22);

        let second = signer.sync();
        assert_good(&second, 20, &context);
        assert_revoked(
            &second,
            21,
            revoked_at,
            CrlReason::CessationOfOperation,
            &context,
        );
        assert_good(&second, 22, &context);
        assert_good(&second, 23, &context);
        assert_eq!(second.entries.len(), 4, "{context}");

        // Nothing changed: the next sync says the same.
        let third = signer.sync();
        assert_eq!(
            format!("{:?}", third.entries),
            format!("{:?}", second.entries),
            "{context}: idle sync"
        );
    }
}

// ── 3. Deletion ─────────────────────────────────────────────────────────────

/// A record deleted from the directory disappears for the feeds that see
/// deletions. The timestamp feed keeps it, and says so by not claiming a
/// complete view.
#[test]
fn deletions_are_seen_by_the_feeds_that_can_see_them() {
    let Some(lab) = Lab::get() else { return };
    let not_after = now() + 365 * 86_400;
    for feed in ALL_FEEDS {
        let context = format!("{feed:?}");
        let mut repo = lab.repo("delete");
        repo.issue(30, not_after);
        repo.issue(31, not_after);
        let signer = Signer::new(lab.config(&repo, feed));
        assert_eq!(signer.sync().entries.len(), 2, "{context}");

        next_second();
        repo.delete(31);
        let after = signer.sync();
        assert_good(&after, 30, &context);
        match feed {
            FeedKind::Timestamp => {
                assert_good(&after, 31, &context);
                assert_eq!(signer.proof(), CompletenessProof::Partial, "{context}");
            }
            _ => {
                assert_absent(&after, 31, &context);
                assert_eq!(
                    signer.proof(),
                    CompletenessProof::Authoritative,
                    "{context}"
                );
            }
        }
    }
}

/// With a reconciliation bound, the timestamp feed's full poll removes a
/// deleted record once the bound has passed.
#[test]
fn timestamp_reconciliation_removes_deleted_records() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("reconcile");
    let not_after = now() + 365 * 86_400;
    repo.issue(40, not_after);
    repo.issue(41, not_after);
    let mut config = lab.config(&repo, FeedKind::Timestamp);
    config.reconcile_secs = Some(2);
    let signer = Signer::new(config);
    assert_eq!(signer.sync().entries.len(), 2);

    repo.delete(41);
    std::thread::sleep(Duration::from_secs(3));
    let after = signer.sync();
    assert_good(&after, 40, "timestamp");
    assert_absent(&after, 41, "timestamp");
    assert_eq!(signer.proof(), CompletenessProof::Authoritative);
}

// ── 4–6. The retro changelog ────────────────────────────────────────────────

/// Changelog records removed while the signer was away, past its position:
/// the next sync must not trust what is left and must still end up right.
#[test]
fn changelog_trimmed_past_the_cursor_forces_a_full_read() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("trimmed");
    let not_after = now() + 365 * 86_400;
    repo.issue(50, not_after);
    repo.issue(51, not_after);
    repo.issue(52, not_after);
    let signer = Signer::new(lab.config(&repo, FeedKind::Changelog));
    assert_eq!(signer.sync().entries.len(), 3);
    let cursor = repo.last_changenumber();

    let revoked_at = now() - 60;
    repo.revoke(50, revoked_at, 1); // cursor + 1
    repo.delete(51); // cursor + 2
    repo.issue(53, not_after); // cursor + 3
    // The first two changes are gone from the changelog; only the last
    // remains, and it is not the one after the signer's position.
    repo.trim_changelog([cursor + 1, cursor + 2]);

    let after = signer.sync();
    assert_revoked(&after, 50, revoked_at, CrlReason::KeyCompromise, "trimmed");
    assert_absent(&after, 51, "trimmed");
    assert_good(&after, 52, "trimmed");
    assert_good(&after, 53, "trimmed");
    assert_eq!(signer.proof(), CompletenessProof::Authoritative);

    // And the feed is incremental again afterwards.
    repo.issue(54, not_after);
    assert_good(&signer.sync(), 54, "after the full read");
}

/// The whole changelog emptied while the signer was away.
#[test]
fn changelog_emptied_forces_a_full_read() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("emptied");
    let not_after = now() + 365 * 86_400;
    repo.issue(60, not_after);
    repo.issue(61, not_after);
    let signer = Signer::new(lab.config(&repo, FeedKind::Changelog));
    assert_eq!(signer.sync().entries.len(), 2);
    let cursor = repo.last_changenumber();

    repo.delete(61); // cursor + 1
    repo.issue(62, not_after); // cursor + 2
    let last = repo.last_changenumber();
    assert_eq!(last, cursor + 2, "another writer touched the changelog");
    // Everything up to and including the new changes is trimmed away.
    let first = first_changenumber(&mut repo);
    repo.trim_changelog(first..=last);

    let after = signer.sync();
    assert_good(&after, 60, "emptied");
    assert_absent(&after, 61, "emptied");
    assert_good(&after, 62, "emptied");
}

fn first_changenumber(repo: &mut Repo) -> u64 {
    let (entries, _) = repo
        .conn
        .search(
            "",
            Scope::Base,
            "(objectClass=*)",
            vec!["firstchangenumber"],
        )
        .unwrap()
        .success()
        .unwrap();
    SearchEntry::construct(entries.into_iter().next().unwrap())
        .attrs
        .get("firstchangenumber")
        .and_then(|v| v.first())
        .and_then(|v| v.parse().ok())
        .expect("firstchangenumber")
}

/// One record missing from the middle of what the signer has yet to read.
#[test]
fn changelog_gap_forces_a_full_read() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("gap");
    let not_after = now() + 365 * 86_400;
    repo.issue(70, not_after);
    repo.issue(71, not_after);
    let signer = Signer::new(lab.config(&repo, FeedKind::Changelog));
    assert_eq!(signer.sync().entries.len(), 2);
    let cursor = repo.last_changenumber();

    repo.issue(72, not_after); // cursor + 1
    repo.delete(71); // cursor + 2, about to go missing
    repo.issue(73, not_after); // cursor + 3
    repo.trim_changelog([cursor + 2]);

    let after = signer.sync();
    assert_good(&after, 70, "gap");
    assert_absent(&after, 71, "gap");
    assert_good(&after, 72, "gap");
    assert_good(&after, 73, "gap");
}

/// A directory without the retro changelog plugin — the usual 389 DS
/// installation. The changelog feed must still serve the right answer.
#[test]
fn changelog_feed_without_the_plugin_reads_everything_each_time() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo_on(&lab.plain_url, "noplugin");
    let not_after = now() + 365 * 86_400;
    repo.issue(80, not_after);
    repo.issue(81, not_after);
    let signer = Signer::new(lab.config(&repo, FeedKind::Changelog));
    let first = signer.sync();
    assert_eq!(first.entries.len(), 2);
    assert_eq!(signer.proof(), CompletenessProof::Authoritative);

    let revoked_at = now() - 60;
    repo.revoke(80, revoked_at, 1);
    repo.delete(81);
    repo.issue(82, not_after);
    let second = signer.sync();
    assert_revoked(
        &second,
        80,
        revoked_at,
        CrlReason::KeyCompromise,
        "no plugin",
    );
    assert_absent(&second, 81, "no plugin");
    assert_good(&second, 82, "no plugin");
}

/// The same directory has no RFC 4533 support either.
#[test]
fn syncrepl_feed_without_the_plugin_reads_everything_each_time() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo_on(&lab.plain_url, "nosync");
    let not_after = now() + 365 * 86_400;
    repo.issue(90, not_after);
    repo.issue(91, not_after);
    let signer = Signer::new(lab.config(&repo, FeedKind::Syncrepl));
    assert_eq!(signer.sync().entries.len(), 2);

    repo.delete(91);
    repo.issue(92, not_after);
    let second = signer.sync();
    assert_good(&second, 90, "no sync plugin");
    assert_absent(&second, 91, "no sync plugin");
    assert_good(&second, 92, "no sync plugin");
}

// ── 7. Server restart ───────────────────────────────────────────────────────

/// The directory restarts between two syncs. Every feed carries on from
/// where it was and sees what changed across the restart.
#[test]
fn feeds_resume_across_a_server_restart() {
    let Some(lab) = Lab::get() else { return };
    let not_after = now() + 365 * 86_400;
    let mut repos = Vec::new();
    for feed in ALL_FEEDS {
        let mut repo = lab.repo("restart");
        repo.issue(100, not_after);
        repo.issue(101, not_after);
        let signer = Signer::new(lab.config(&repo, feed));
        assert_eq!(signer.sync().entries.len(), 2, "{feed:?}");
        repos.push((feed, repo, signer));
    }

    next_second();
    let revoked_at = now() - 60;
    for (_, repo, _) in &mut repos {
        repo.revoke(100, revoked_at, 1);
    }
    lab.restart_server();
    for (_, repo, _) in &mut repos {
        *repo = Repo {
            conn: lab.admin(&lab.url),
            base: repo.base.clone(),
            url: repo.url.clone(),
        };
        repo.issue(102, not_after);
    }

    for (feed, _, signer) in &repos {
        let context = format!("{feed:?} after restart");
        let after = signer.sync();
        assert_revoked(&after, 100, revoked_at, CrlReason::KeyCompromise, &context);
        assert_good(&after, 101, &context);
        assert_good(&after, 102, &context);
    }
}

// ── 8. Same-second changes ──────────────────────────────────────────────────

/// `modifyTimestamp` has one-second resolution. A change made in the same
/// second as a sync, after it, must not be lost by the timestamp feed.
#[test]
fn timestamp_feed_does_not_lose_a_change_in_the_second_of_a_sync() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("samesecond");
    let not_after = now() + 365 * 86_400;
    repo.issue(110, not_after);
    repo.issue(111, not_after);
    let signer = Signer::new(lab.config(&repo, FeedKind::Timestamp));
    signer.sync();

    let revoked_at = now() - 60;
    // Many rounds, each: change, sync, change again straight away. Some of
    // the second changes land in the same second as the sync before them.
    for round in 0..12u64 {
        let a = 200 + round * 2;
        let b = a + 1;
        repo.issue(a, not_after);
        signer.sync();
        repo.issue(b, not_after);
        if round == 5 {
            repo.revoke(110, revoked_at, 1);
        }
        std::thread::sleep(Duration::from_millis(170));
    }
    next_second();
    let after = signer.sync();
    for round in 0..12u64 {
        assert_good(&after, 200 + round * 2, "same second");
        assert_good(&after, 201 + round * 2, "same second");
    }
    assert_revoked(
        &after,
        110,
        revoked_at,
        CrlReason::KeyCompromise,
        "same second",
    );
}

// ── 12. Size limits ─────────────────────────────────────────────────────────

/// More records than the server returns to an ordinary user in one search
/// (389 DS: 2000). The feeds that search page through them. Content
/// synchronisation cannot be paged, so the syncrepl feed needs a bind whose
/// size limit is lifted, and says so when it does not have one.
#[test]
fn initial_load_past_the_server_size_limit() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("sizelimit");
    let not_after = now() + 365 * 86_400;
    const COUNT: u64 = 2_500;
    for n in 0..COUNT {
        repo.issue(10_000 + n, not_after);
    }
    for feed in ALL_FEEDS {
        let mut config = lab.config(&repo, feed);
        if feed == FeedKind::Syncrepl {
            let signer = Signer::new(config.clone());
            let err = match signer.source.snapshot(&signer.ca) {
                Ok(snapshot) => panic!(
                    "syncrepl with the default size limit returned {} records",
                    snapshot.entries.len()
                ),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains("size limit") && err.contains("nsSizeLimit"),
                "the failure must name the limit: {err}"
            );
            config.bind_dn = lab.unlimited_reader_dn.clone();
        }
        let signer = Signer::new(config);
        match signer.source.snapshot(&signer.ca) {
            Ok(snapshot) => assert_eq!(
                snapshot.entries.len() as u64,
                COUNT,
                "{feed:?}: every record must be read"
            ),
            Err(e) => panic!("{feed:?}: the first load failed: {e}"),
        }
        // A second pass over the same population changes nothing.
        assert_eq!(signer.sync().entries.len() as u64, COUNT, "{feed:?}");
    }
}

// ── 13. TLS ─────────────────────────────────────────────────────────────────

/// LDAPS and StartTLS against the server's own certificate, checked against
/// its CA; a CA that did not issue it is refused.
#[test]
fn tls_to_the_directory_is_verified() {
    let Some(lab) = Lab::get() else { return };
    let mut repo = lab.repo("tls");
    repo.issue(120, now() + 86_400);

    for (mode, url) in [("ldaps", &lab.ldaps_url), ("starttls", &lab.url)] {
        let mut config = lab.config(&repo, FeedKind::Fullpoll);
        config.ldap_url = url.clone();
        config.tls = mode.into();
        config.ca_cert = Some(lab.ca.clone());
        let signer = Signer::new(config.clone());
        assert_good(&signer.sync(), 120, mode);

        config.ca_cert = Some(lab.other_ca.clone());
        let signer = Signer::new(config);
        let err = signer
            .source
            .snapshot(&signer.ca)
            .expect_err("a server certificate from another CA must be refused")
            .to_string();
        assert!(
            !err.to_ascii_lowercase().contains("connection refused"),
            "{mode}: the server was not reachable, so this proves nothing: {err}"
        );
    }
}
