// Copyright 2018, 2019 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::organization::Oui;
use crate::protection::SecurityContext;
use thiserror::Error;

#[path = "connectivity/wlan/lib/common/rust/src/ie/rsn/mod.rs"]
pub mod rsn;
#[path = "connectivity/wlan/lib/common/rust/src/ie/wpa/mod.rs"]
pub mod wpa;

use rsn::{akm::PSK, cipher, rsne::ID as RSN};
pub const VENDOR: u8 = 221;
pub const RSNXE: u8 = 244;
pub const WPA_TYPE: [u8; 4] = [0, 0x50, 0xf2, wpa::VENDOR_SPECIFIC_TYPE];

/// The selected pairwise and group data cipher. Both must be the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    /// CCMP with a 128-bit temporal key.
    Ccmp128,
    /// Legacy TKIP with separate transmit and receive MIC keys.
    Tkip,
}

impl Cipher {
    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::Ccmp128 => 16,
            Self::Tkip => 32,
        }
    }

    const fn suite(self) -> u8 {
        match self {
            Self::Ccmp128 => cipher::CCMP_128,
            Self::Tkip => cipher::TKIP,
        }
    }
}

/// The caller explicitly selects one PSK mode. There is no fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// RSN with the PSK authentication suite.
    Wpa2(Cipher),
    /// Legacy WPA with a separate group key exchange.
    Wpa1(Cipher),
}

impl Mode {
    /// Return the negotiated cipher shared by pairwise and group keys.
    #[must_use]
    pub const fn cipher(self) -> Cipher {
        match self {
            Self::Wpa1(c) | Self::Wpa2(c) => c,
        }
    }

    pub(crate) const fn legacy(self) -> bool {
        matches!(self, Self::Wpa1(_))
    }

    pub(crate) fn selected_cipher(self) -> cipher::Cipher {
        match self {
            Self::Wpa2(Cipher::Ccmp128) => cipher::CIPHER_CCMP_128,
            Self::Wpa2(Cipher::Tkip) => cipher::CIPHER_TKIP,
            Self::Wpa1(c) => cipher::Cipher { oui: Oui::MSFT, suite_type: c.suite() },
        }
    }

    /// Complete station WPA IE or RSNE for the association request and message 2.
    #[must_use]
    pub fn station_ie(self) -> &'static [u8] {
        const fn rsne(c: u8) -> [u8; 22] {
            [RSN, 20, 1, 0, 0, 15, 172, c, 1, 0, 0, 15, 172, c, 1, 0, 0, 15, 172, PSK, 0, 0]
        }
        const fn wpa(c: u8) -> [u8; 24] {
            [
                VENDOR, 22, 0, 80, 242, 1, 1, 0, 0, 80, 242, c, 1, 0, 0, 80, 242, c, 1, 0, 0, 80,
                242, PSK,
            ]
        }
        const RSN_CCMP: [u8; 22] = rsne(Cipher::Ccmp128.suite());
        const RSN_TKIP: [u8; 22] = rsne(Cipher::Tkip.suite());
        const WPA_CCMP: [u8; 24] = wpa(Cipher::Ccmp128.suite());
        const WPA_TKIP: [u8; 24] = wpa(Cipher::Tkip.suite());
        match self {
            Self::Wpa2(Cipher::Ccmp128) => &RSN_CCMP,
            Self::Wpa2(Cipher::Tkip) => &RSN_TKIP,
            Self::Wpa1(Cipher::Ccmp128) => &WPA_CCMP,
            Self::Wpa1(Cipher::Tkip) => &WPA_TKIP,
        }
    }

    /// Check a complete, length-prefixed AP security IE and optional RSNXE.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::MalformedIe`] or [`ConfigError::InvalidRsnxe`] for
    /// invalid elements and [`ConfigError::UnsupportedMode`] for incompatible
    /// security parameters.
    pub fn validate_ap(self, ie: &[u8], rsnxe: Option<&[u8]>) -> Result<(), ConfigError> {
        SecurityContext { mode: self, ie, rsnxe }.negotiate().map(|_| ())
    }
}

/// A credential or AP configuration could not be used for association.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// The station and AP need distinct, nonzero unicast addresses.
    #[error("invalid station or AP address")]
    InvalidAddress,
    /// The advertised WPA or RSN element has an invalid length or layout.
    #[error("malformed WPA or RSN element")]
    MalformedIe,
    /// The AP and the requested PSK mode have incompatible parameters.
    #[error("incompatible AP security parameters")]
    UnsupportedMode,
    /// The RSNXE is malformed or was supplied for WPA1.
    #[error("invalid RSN extension element")]
    InvalidRsnxe,
    /// A passphrase must contain 8–63 printable ASCII bytes.
    #[error("passphrase must contain 8–63 printable ASCII bytes")]
    InvalidPassphrase,
    /// The SSID is outside 1–32 bytes or differs from the PMK's binding.
    #[error("invalid SSID length or PMK binding")]
    InvalidSsid,
    /// The caller stopped key derivation before completion.
    #[error("key derivation cancelled")]
    Cancelled,
}
