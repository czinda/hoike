//! One admitted bundle as it is served.
//!
//! A response is signed once and asked for many times. What a request needs
//! beside the stored octets — the generation's window as HTTP dates, the
//! response's SHA-256 for the `ETag`, what the response states about the
//! certificate — is the same for every request, so it is found once and
//! kept here, beside the bundle and for exactly as long as that bundle is
//! served. A new generation starts with nothing remembered.
//!
//! None of it is part of the bundle format, and none of it is trusted input:
//! it is derived from bytes that passed admission, and a value that was not
//! remembered is simply found again.

use std::ops::Deref;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use ahu::Bundle;
use sha2::{Digest, Sha256};

/// What a stored response states about the certificate it was looked up for.
///
/// `hoike-core` does not read OCSP responses; the caller that wants this
/// supplies the reading ([`crate::ResponderState::resolve_classified`]) and
/// the answer is kept with the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServedStatus {
    Good,
    Revoked,
    Unknown,
    /// The response could not be read for that certificate. Kept like any
    /// other answer, so that such a response is not read again on every
    /// request.
    Undetermined,
}

impl ServedStatus {
    fn code(self) -> u8 {
        match self {
            ServedStatus::Good => 1,
            ServedStatus::Revoked => 2,
            ServedStatus::Unknown => 3,
            ServedStatus::Undetermined => 4,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(ServedStatus::Good),
            2 => Some(ServedStatus::Revoked),
            3 => Some(ServedStatus::Unknown),
            4 => Some(ServedStatus::Undetermined),
            _ => None,
        }
    }
}

/// An HTTP date in the fixed form of RFC 9110 §5.6.7
/// (`Sun, 06 Nov 1994 08:49:37 GMT`): always 29 octets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HttpDate([u8; 29]);

impl HttpDate {
    /// The date for a time in seconds since the Unix epoch. `None` past the
    /// year 9999, which the fixed form has no room for.
    pub fn from_unix(seconds: u64) -> Option<Self> {
        const WEEKDAYS: &[u8; 21] = b"ThuFriSatSunMonTueWed";
        const MONTHS: &[u8; 36] = b"JanFebMarAprMayJunJulAugSepOctNovDec";

        let days = seconds / 86_400;
        let second_of_day = seconds % 86_400;
        let (year, month, day) = civil_from_days(days);
        if year > 9999 {
            return None;
        }
        // 1970-01-01 was a Thursday.
        let weekday = (days % 7) as usize * 3;
        let month_name = (month as usize - 1) * 3;

        let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
        out[0..3].copy_from_slice(&WEEKDAYS[weekday..weekday + 3]);
        two_digits(&mut out[5..7], day);
        out[8..11].copy_from_slice(&MONTHS[month_name..month_name + 3]);
        two_digits(&mut out[12..14], year / 100);
        two_digits(&mut out[14..16], year % 100);
        two_digits(&mut out[17..19], second_of_day / 3600);
        two_digits(&mut out[20..22], second_of_day % 3600 / 60);
        two_digits(&mut out[23..25], second_of_day % 60);
        Some(HttpDate(out))
    }

    pub fn as_bytes(&self) -> &[u8; 29] {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        // Written from ASCII tables and digits only.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl std::fmt::Display for HttpDate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Debug for HttpDate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HttpDate({})", self.as_str())
    }
}

/// The mean response size from which a bundle's response digests are kept.
///
/// A kept digest is 32 octets a record. For responses of a few hundred
/// octets that is a tenth of the bundle, to save a hash that costs about as
/// much as finding the record; for post-quantum signatures it is under a
/// hundredth, and the hash it saves is most of the work of answering. So
/// digests are kept where they add at most one part in 32 to what is held
/// in memory, and computed for each request below that
/// (`docs/performance.md`).
pub const KEPT_DIGEST_MIN_MEAN_RESPONSE: u64 = 1024;

/// In a record's state: what its response states, as
/// [`ServedStatus::code`]; zero until asked.
const STATUS_BITS: u8 = 0b0000_0111;
/// In a record's state: its digest words are written.
const DIGEST_KEPT: u8 = 0b1000_0000;

/// A bundle in service, with what has been found out about its records.
pub struct ServedBundle {
    bundle: Bundle,
    last_modified: Option<HttpDate>,
    expires: Option<HttpDate>,
    /// One state per index record.
    ///
    /// A state is changed by read-modify-write operations only (`fetch_or`,
    /// `fetch_update`), never by a plain `store`. A reader trusts the digest
    /// words because it took the digest flag from the write that set it or
    /// from a read-modify-write after it, and that is what places the words
    /// written before that write ahead of its own reads. A `store` in
    /// between would end the chain: the flag would still be read as set,
    /// with nothing said about the words.
    states: Box<[AtomicU8]>,
    /// Four words per index record, when digests are kept: the SHA-256 of
    /// the record's response, valid once the state says so.
    digests: Option<Box<[AtomicU64]>>,
}

/// One record found in a [`ServedBundle`].
pub(crate) struct ServedRecord<'a> {
    served: &'a ServedBundle,
    index: usize,
    pub(crate) response: &'a [u8],
}

impl ServedBundle {
    pub(crate) fn new(bundle: Bundle) -> Self {
        Self::with_digest_threshold(bundle, KEPT_DIGEST_MIN_MEAN_RESPONSE)
    }

    fn with_digest_threshold(bundle: Bundle, min_mean_response: u64) -> Self {
        let records = bundle.index.len();
        let stored: u64 = bundle.index.iter().map(|r| u64::from(r.data_length)).sum();
        let keep_digests = records > 0 && stored / records as u64 >= min_mean_response;
        ServedBundle {
            last_modified: HttpDate::from_unix(bundle.manifest.window.this_update_min),
            expires: HttpDate::from_unix(bundle.manifest.window.next_update_min),
            states: (0..records).map(|_| AtomicU8::new(0)).collect(),
            digests: keep_digests.then(|| (0..records * 4).map(|_| AtomicU64::new(0)).collect()),
            bundle,
        }
    }

    /// `Last-Modified` for anything served from this bundle: its thisUpdate.
    pub(crate) fn last_modified(&self) -> Option<HttpDate> {
        self.last_modified
    }

    /// `Expires` for anything served from this bundle: its nextUpdate.
    pub(crate) fn expires(&self) -> Option<HttpDate> {
        self.expires
    }

    /// The record for an entry key: the default one, or the first of
    /// `preferred_algs` the bundle holds. The searches are the ones
    /// [`Bundle::lookup`] and [`Bundle::lookup_preferred`] run.
    pub(crate) fn find(
        &self,
        entry_key: &[u8; 32],
        preferred_algs: &[u16],
    ) -> Option<ServedRecord<'_>> {
        let index = if preferred_algs.is_empty() {
            ahu::index::binary_search(&self.bundle.index, entry_key)?
        } else {
            ahu::index::binary_search_preferred(&self.bundle.index, entry_key, preferred_algs)?
        };
        Some(ServedRecord {
            served: self,
            index,
            response: self.bundle.entry_at(index)?,
        })
    }
}

impl Deref for ServedBundle {
    type Target = Bundle;

    fn deref(&self) -> &Bundle {
        &self.bundle
    }
}

impl ServedRecord<'_> {
    /// SHA-256 of the response.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let kept = self.served.digests.as_deref().and_then(|words| {
            Some((
                self.served.states.get(self.index)?,
                words.get(self.index * 4..self.index * 4 + 4)?,
            ))
        });
        let Some((state, words)) = kept else {
            return Sha256::digest(self.response).into();
        };
        // The flag is set after the words are written, and read before they
        // are: whoever sees it sees whole words (see `states` for what that
        // rests on). Two requests that race write the same words.
        if state.load(Ordering::Acquire) & DIGEST_KEPT != 0 {
            let mut digest = [0u8; 32];
            for (octets, word) in digest.chunks_exact_mut(8).zip(words) {
                octets.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
            }
            return digest;
        }
        let digest: [u8; 32] = Sha256::digest(self.response).into();
        for (octets, word) in digest.chunks_exact(8).zip(words) {
            let mut value = [0u8; 8];
            value.copy_from_slice(octets);
            word.store(u64::from_le_bytes(value), Ordering::Relaxed);
        }
        state.fetch_or(DIGEST_KEPT, Ordering::Release);
        digest
    }

    /// What the response states, asking `classify` the first time only.
    pub(crate) fn status(&self, classify: impl FnOnce(&[u8]) -> ServedStatus) -> ServedStatus {
        let Some(state) = self.served.states.get(self.index) else {
            return classify(self.response);
        };
        if let Some(known) = ServedStatus::from_code(state.load(Ordering::Relaxed) & STATUS_BITS) {
            return known;
        }
        let status = classify(self.response);
        // The first answer stays, whoever else was asking at the same time.
        match state.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            (current & STATUS_BITS == 0).then_some(current | status.code())
        }) {
            Ok(_) => status,
            Err(current) => ServedStatus::from_code(current & STATUS_BITS).unwrap_or(status),
        }
    }
}

/// Write `value` (below 100) as two decimal digits.
fn two_digits(out: &mut [u8], value: u64) {
    out[0] = b'0' + (value / 10 % 10) as u8;
    out[1] = b'0' + (value % 10) as u8;
}

/// Year, month (1–12) and day (1–31) of a day counted from 1970-01-01, in
/// the proleptic Gregorian calendar.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    // Counted from 0000-03-01, so that a leap day is the last day of its
    // year and a 400-year era is a whole number of days.
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(seconds: u64) -> Option<String> {
        HttpDate::from_unix(seconds).map(|d| d.to_string())
    }

    #[test]
    fn http_dates_are_imf_fixdate() {
        for (seconds, want) in [
            (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            // The example of RFC 9110 §5.6.7.
            (784_111_777, "Sun, 06 Nov 1994 08:49:37 GMT"),
            // 2000 is a leap year, 2100 is not.
            (951_782_400, "Tue, 29 Feb 2000 00:00:00 GMT"),
            (951_868_799, "Tue, 29 Feb 2000 23:59:59 GMT"),
            (1_709_164_800, "Thu, 29 Feb 2024 00:00:00 GMT"),
            (4_102_444_800, "Fri, 01 Jan 2100 00:00:00 GMT"),
            (4_107_542_400, "Mon, 01 Mar 2100 00:00:00 GMT"),
            (253_402_300_799, "Fri, 31 Dec 9999 23:59:59 GMT"),
        ] {
            assert_eq!(date(seconds).as_deref(), Some(want), "{seconds}");
        }
    }

    #[test]
    fn a_year_of_five_digits_has_no_http_date() {
        assert_eq!(date(253_402_300_800), None);
        assert_eq!(date(u64::MAX), None);
    }
}
