//! The synthetic certificate population.
//!
//! Serials are 16 random-looking octets, the shape Dogtag's RSNv3 produces
//! (128 bits of entropy), derived from a seed so that a run can be repeated.
//! Sequential serials would be the wrong thing to measure: they sort and
//! compress in ways a real random-serial CA does not.

use sha2::{Digest, Sha256};

/// Octets per synthetic serial.
pub const SERIAL_OCTETS: usize = 16;

fn derive(domain: &[u8], seed: u64, index: u64) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(seed.to_be_bytes());
    hasher.update(index.to_be_bytes());
    let digest = hasher.finalize();
    let mut serial = digest[..SERIAL_OCTETS].to_vec();
    // Positive (top bit clear) and canonical (first octet non-zero).
    serial[0] = (serial[0] & 0x7f) | 0x01;
    serial
}

/// Serial `index` of the issued population.
pub fn issued_serial(seed: u64, index: u64) -> Vec<u8> {
    derive(b"hoike-perf issued", seed, index)
}

/// A serial the CA never issued: a request for it is a miss.
pub fn unissued_serial(seed: u64, index: u64) -> Vec<u8> {
    derive(b"hoike-perf unissued", seed, index)
}

/// Whether issued serial `index` is revoked, for a revocation share given in
/// hundredths of a percent (200 = 2 %).
pub fn is_revoked(index: u64, revoked_basis_points: u32) -> bool {
    // A multiplicative hash spreads the revoked set over the population
    // instead of making every Nth serial revoked.
    let mixed = index.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    (mixed % 10_000) < u64::from(revoked_basis_points)
}

/// A small deterministic generator for request selection (SplitMix64).
pub struct SplitMix(u64);

impl SplitMix {
    pub fn new(seed: u64) -> Self {
        SplitMix(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform in `[0, bound)`; `bound` must be non-zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serials_are_canonical_positive_and_repeatable() {
        for index in 0..1000 {
            let serial = issued_serial(7, index);
            assert_eq!(serial.len(), SERIAL_OCTETS);
            assert_ne!(serial[0], 0);
            assert_eq!(serial[0] & 0x80, 0);
            assert_eq!(serial, issued_serial(7, index));
            assert_ne!(serial, unissued_serial(7, index));
        }
    }

    #[test]
    fn revoked_share_is_close_to_the_request() {
        let revoked = (0..100_000).filter(|i| is_revoked(*i, 200)).count();
        assert!((1_800..2_200).contains(&revoked), "{revoked}");
    }
}
