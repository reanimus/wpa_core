// Copyright 2018, 2019 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::{Cipher, ConfigError};
use core::cmp::{max, min};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use zeroize::{Zeroize, Zeroizing};

type HmacSha1 = Hmac<Sha1>;

// IEEE 802.11-2016 J.4.1. PBKDF2-HMAC-SHA1 with a 256-bit output.
const PBKDF2_ROUNDS: u32 = 4096;

// Length is significant even for SSIDs that end in zero bytes.
#[derive(PartialEq, Eq)]
pub(crate) struct Ssid {
    bytes: Zeroizing<[u8; 32]>,
    len: u8,
}

impl Ssid {
    fn new(ssid: &[u8]) -> Result<Self, ConfigError> {
        let Ok(len @ 1..=32) = u8::try_from(ssid.len()) else {
            return Err(ConfigError::InvalidSsid);
        };
        let mut bytes = Zeroizing::new([0; 32]);
        bytes[..ssid.len()].copy_from_slice(ssid);
        Ok(Self { bytes, len })
    }
}

/// Pairwise master key. Keep it in the network profile and use [`Self::for_ssid`]
/// to issue an independent copy for each association, or move it directly into
/// [`crate::Association::new`] for one use. Each copy is wiped on drop.
///
/// Drop the retained key when the credential changes or the profile is removed.
/// The caller controls its lifetime. The supplicant has no global key cache.
pub struct Pmk {
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) ssid: Option<Ssid>,
}

impl Pmk {
    /// Import a raw PSK. Use [`Self::for_ssid`] to bind it to a network before
    /// starting a connection that should support roaming.
    #[must_use]
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
            ssid: None,
        }
    }

    /// Copy a PMK for the specified network without repeating PBKDF2.
    ///
    /// A derived or previously bound key requires an exact SSID match. An
    /// unbound raw key takes its SSID from the caller. The original is unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidSsid`] for a different SSID or a length
    /// outside 1–32 bytes.
    pub fn for_ssid(&self, ssid: &[u8]) -> Result<Self, ConfigError> {
        let ssid = Ssid::new(ssid)?;
        if self.ssid.as_ref().is_some_and(|bound| bound != &ssid) {
            return Err(ConfigError::InvalidSsid);
        }
        Ok(Self {
            key: self.key.clone(),
            ssid: Some(ssid),
        })
    }

    fn for_derivation(passphrase: &[u8], ssid: &[u8]) -> Result<Self, ConfigError> {
        if !(8..=63).contains(&passphrase.len())
            || !passphrase.iter().all(|b| (32..=126).contains(b))
        {
            return Err(ConfigError::InvalidPassphrase);
        }
        Ok(Self {
            key: Zeroizing::new([0; 32]),
            ssid: Some(Ssid::new(ssid)?),
        })
    }

    /// Derive a WPA PSK from 8–63 printable ASCII bytes and a binary SSID.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidPassphrase`] for any other passphrase or
    /// [`ConfigError::InvalidSsid`] for an SSID outside 1–32 bytes.
    pub fn derive(passphrase: &[u8], ssid: &[u8]) -> Result<Self, ConfigError> {
        let mut pmk = Self::for_derivation(passphrase, ssid)?;
        pbkdf2::pbkdf2_hmac::<Sha1>(passphrase, ssid, PBKDF2_ROUNDS, &mut pmk.key[..]);
        Ok(pmk)
    }

    /// As [`Self::derive`], polling a deadline or cancellation predicate every
    /// 64 rounds. Returning false discards the partially derived key.
    ///
    /// # Errors
    ///
    /// Validates inputs as in [`Self::derive`] before the first poll. Returns
    /// [`ConfigError::Cancelled`] if `keep_going` returns false.
    pub fn derive_while(
        passphrase: &[u8],
        ssid: &[u8],
        mut keep_going: impl FnMut() -> bool,
    ) -> Result<Self, ConfigError> {
        let mut pmk = Self::for_derivation(passphrase, ssid)?;

        // RustCrypto's one-shot PBKDF2 has no cancellation hook. Schedule
        // its HMAC rounds here only when the caller needs bounded polling.
        let prf =
            HmacSha1::new_from_slice(passphrase).map_err(|_| ConfigError::InvalidPassphrase)?;
        let mut u = Zeroizing::new([0u8; 20]);
        for (index, block) in (1u32..).zip(pmk.key.chunks_mut(20)) {
            for round in 0..PBKDF2_ROUNDS {
                if round % 64 == 0 && !keep_going() {
                    return Err(ConfigError::Cancelled);
                }
                let mut hmac = prf.clone();
                if round == 0 {
                    hmac.update(ssid);
                    hmac.update(&index.to_be_bytes());
                } else {
                    hmac.update(&u[..]);
                }
                let mut digest = hmac.finalize().into_bytes();
                u.copy_from_slice(&digest);
                digest.as_mut_slice().zeroize();
                for (out, byte) in block.iter_mut().zip(u.iter()) {
                    *out ^= byte;
                }
            }
        }
        Ok(pmk)
    }
}

// IEEE 802.11-2016 12.7.1.2. The counter starts at zero, unlike PBKDF2.
fn prf(k: &[u8], a: &str, b: &[u8], result: &mut [u8]) {
    for (i, chunk) in (0u8..).zip(result.chunks_mut(20)) {
        let mut hmac = HmacSha1::new_from_slice(k).expect("HMAC accepts any key length");
        hmac.update(a.as_bytes());
        hmac.update(&[0u8]);
        hmac.update(b);
        hmac.update(&[i]);
        let mut digest = hmac.finalize().into_bytes();
        chunk.copy_from_slice(&digest[..chunk.len()]);
        digest.as_mut_slice().zeroize();
    }
}

pub(crate) struct Ptk {
    bytes: Zeroizing<[u8; 64]>,
    cipher: Cipher,
}

impl Ptk {
    // IEEE 802.11-2016 12.7.1.3. Sort addresses and nonces independently.
    pub fn new(
        pmk: &[u8; 32],
        aa: &[u8; 6],
        spa: &[u8; 6],
        anonce: &[u8; 32],
        snonce: &[u8; 32],
        cipher: Cipher,
    ) -> Self {
        let mut data = Zeroizing::new([0u8; 76]);
        data[0..6].copy_from_slice(min(aa, spa));
        data[6..12].copy_from_slice(max(aa, spa));
        data[12..44].copy_from_slice(min(anonce, snonce));
        data[44..].copy_from_slice(max(anonce, snonce));
        let mut bytes = Zeroizing::new([0u8; 64]);
        prf(
            pmk,
            "Pairwise key expansion",
            &data[..],
            &mut bytes[..32 + cipher.key_len()],
        );
        Self { bytes, cipher }
    }

    fn kck(&self) -> &[u8] {
        &self.bytes[..16]
    }

    pub fn kek(&self) -> &[u8; 16] {
        self.bytes[16..32].try_into().expect("the KEK is 16 bytes")
    }

    pub fn tk(&self) -> &[u8] {
        &self.bytes[32..32 + self.cipher.key_len()]
    }

    pub fn clear_tk(&mut self) {
        self.bytes[32..].zeroize();
    }

    pub fn mic(&self, parts: &[&[u8]]) -> [u8; 16] {
        match self.cipher {
            Cipher::Ccmp128 => {
                let mut mac =
                    HmacSha1::new_from_slice(self.kck()).expect("HMAC accepts a 16-byte KCK");
                for part in parts {
                    mac.update(part);
                }
                let mut mic = [0; 16];
                mic.copy_from_slice(&mac.finalize().into_bytes()[..16]);
                mic
            }
            Cipher::Tkip => {
                let mut mac = Hmac::<md5::Md5>::new_from_slice(self.kck())
                    .expect("HMAC accepts a 16-byte KCK");
                for part in parts {
                    mac.update(part);
                }
                mac.finalize().into_bytes().into()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn decode<const N: usize>(hex: &str) -> [u8; N] {
        let mut buf = [0; N];
        hex::decode_to_slice(hex, &mut buf).unwrap();
        buf
    }

    // Fuchsia auth/psk.rs, IEEE 802.11-2016 J.4.2.
    #[test]
    fn passphrase_vectors() {
        for (password, ssid, expected) in [
            (
                "password",
                "IEEE",
                "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e",
            ),
            (
                "ThisIsAPassword",
                "ThisIsASSID",
                "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af",
            ),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
                "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62",
            ),
        ] {
            let pmk = Pmk::derive(password.as_bytes(), ssid.as_bytes()).unwrap();
            assert_eq!(*pmk.key, decode(expected));
            let polled = Pmk::derive_while(password.as_bytes(), ssid.as_bytes(), || true).unwrap();
            assert_eq!(*polled.key, *pmk.key);
        }
    }

    #[test]
    fn cancellable_derivation_matches_rustcrypto_at_input_limits() {
        for (pass, ssid) in [(&[b' '; 8][..], &[0xff][..]), (&[b'~'; 63], &[0; 32])] {
            let pmk = Pmk::derive(pass, ssid).unwrap();
            let mut calls = 0;
            let polled = Pmk::derive_while(pass, ssid, || {
                calls += 1;
                true
            })
            .unwrap();
            assert_eq!(*polled.key, *pmk.key);
            assert_eq!(calls, 128);
        }
    }

    #[test]
    fn reusable_keys_require_the_exact_binary_ssid() {
        let ssid = b"n\x00\xff\0";
        for pmk in [
            Pmk::derive(b"password", ssid).unwrap(),
            Pmk::derive_while(b"password", ssid, || true).unwrap(),
            Pmk::new([0x55; 32]).for_ssid(ssid).unwrap(),
        ] {
            for other in [&b""[..], b"n\0\xff", b"N\0\xff\0", b"n\0\xff\0\0", &[0; 33]] {
                assert!(matches!(pmk.for_ssid(other), Err(ConfigError::InvalidSsid)));
            }
            let mut copy = pmk.for_ssid(ssid).unwrap();
            assert_eq!(copy.key, pmk.key);
            copy.key.zeroize();
            assert_ne!(copy.key, pmk.key);
            let another = pmk.for_ssid(ssid).unwrap();
            drop(pmk);
            assert_ne!(another.key, copy.key);
            assert!(matches!(
                another.for_ssid(b"different"),
                Err(ConfigError::InvalidSsid)
            ));
        }
    }

    #[test]
    fn credentials_are_bounded_and_cancellable() {
        for pass in [&b"1234567"[..], &[b' '; 64], b"1234567\0", b"passwor\xff"] {
            assert!(matches!(
                Pmk::derive(pass, b"s"),
                Err(ConfigError::InvalidPassphrase)
            ));
            assert!(matches!(
                Pmk::derive_while(pass, b"s", || panic!("polled before validation")),
                Err(ConfigError::InvalidPassphrase)
            ));
        }
        for ssid in [&[][..], &[0; 33], &[0; 257]] {
            assert!(matches!(
                Pmk::derive(b"password", ssid),
                Err(ConfigError::InvalidSsid)
            ));
            assert!(matches!(
                Pmk::derive_while(b"password", ssid, || panic!("polled before validation")),
                Err(ConfigError::InvalidSsid)
            ));
        }
        for stop_at in [1, 66, 128] {
            let mut calls = 0;
            assert!(matches!(
                Pmk::derive_while(b"password", b"s", || {
                    calls += 1;
                    calls < stop_at
                }),
                Err(ConfigError::Cancelled)
            ));
            assert_eq!(calls, stop_at);
        }
    }

    // Fuchsia prf.rs, IEEE 802.11-2016 J.3.2.
    #[test]
    fn test_prf_test_case_1() {
        let mut actual = [0; 64];
        prf(&[0x0b; 20], "prefix", b"Hi There", &mut actual);
        assert_eq!(
            actual,
            decode(
                "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a"
            )
        );
    }

    // Fuchsia key/ptk.rs, IEEE 802.11-2016 J.7.1 through J.7.3.
    #[test]
    fn test_pairwise_key_hierarchy() {
        let pmk = Pmk::new(decode(
            "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af",
        ));
        let aa = decode("a0a1a1a3a4a5");
        let spa = decode("b0b1b2b3b4b5");
        let anonce = decode("e0e1e2e3e4e5e6e7e8e9f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405");
        let snonce = decode("c0c1c2c3c4c5c6c7c8c9d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5");
        for cipher in [Cipher::Ccmp128, Cipher::Tkip] {
            let ptk = Ptk::new(&pmk.key, &aa, &spa, &anonce, &snonce, cipher);
            let reversed = Ptk::new(&pmk.key, &spa, &aa, &snonce, &anonce, cipher);
            assert_eq!(ptk.bytes, reversed.bytes);
            assert_eq!(ptk.kck(), decode::<16>("379f9852d0199236b94e407ce4c00ec8"));
            assert_eq!(*ptk.kek(), decode("47c9edc01c2c6e5b4910caddfb3e51a7"));
            assert_eq!(
                ptk.tk(),
                &decode::<32>("b2360c79e9710fdd58bea93deaf06599db980afbc29c152855740a6ce5ae3827")
                    [..cipher.key_len()]
            );
        }
    }
}
