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

use rsn::{
    akm::{self, PSK},
    cipher,
    rsne::ID as RSN,
};
pub const VENDOR: u8 = 221;
pub const RSNXE: u8 = 244;
pub const WPA_TYPE: [u8; 4] = [0, 0x50, 0xf2, wpa::VENDOR_SPECIFIC_TYPE];

// WPA1 needs 24 bytes. The largest SAE request carries a 22-byte RSNE,
// a two-byte count and one PMKID inside it, then the three-byte H2E RSNXE.
pub(crate) const MAX_STATION_IES_LEN: usize =
    if cfg!(feature = "wpa3") { 22 + 2 + 16 + 3 } else { 24 };
#[cfg(feature = "wpa3")]
pub(crate) type StationIes = arrayvec::ArrayVec<u8, MAX_STATION_IES_LEN>;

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

/// The caller explicitly selects one mode. There is no fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// RSN with the PSK authentication suite.
    Wpa2(Cipher),
    /// Legacy WPA with a separate group key exchange.
    Wpa1(Cipher),
    /// WPA2-PSK, CCMP-128 and mandatory protected management frames.
    #[cfg(feature = "pmf")]
    Wpa2Pmf,
    /// WPA2-PSK-SHA256 (AKM 6), CCMP-128 and mandatory protected management frames.
    #[cfg(feature = "pmf")]
    Wpa2PmfSha256,
    /// WPA3-Personal (SAE, group 19), CCMP-128 and mandatory protected management frames.
    /// Use [`crate::Sae`] or [`crate::DriverSae`] to prepare the association.
    #[cfg(feature = "wpa3")]
    Wpa3(crate::PweMethod),
}

impl Mode {
    /// Return the negotiated cipher shared by pairwise and group keys.
    #[must_use]
    pub const fn cipher(self) -> Cipher {
        match self {
            Self::Wpa1(c) | Self::Wpa2(c) => c,
            #[cfg(feature = "pmf")]
            Self::Wpa2Pmf | Self::Wpa2PmfSha256 => Cipher::Ccmp128,
            #[cfg(feature = "wpa3")]
            Self::Wpa3(_) => Cipher::Ccmp128,
        }
    }

    pub(crate) const fn legacy(self) -> bool {
        matches!(self, Self::Wpa1(_))
    }

    /// Whether the radio must enforce protected management frames, including
    /// BIP-CMAC-128 replay protection for group-addressed management frames.
    #[must_use]
    pub const fn requires_pmf(self) -> bool {
        !matches!(self, Self::Wpa1(_) | Self::Wpa2(_))
    }

    pub(crate) fn selected_cipher(self) -> cipher::Cipher {
        if let Self::Wpa1(c) = self {
            return cipher::Cipher { oui: Oui::MSFT, suite_type: c.suite() };
        }
        match self.cipher() {
            Cipher::Ccmp128 => cipher::CIPHER_CCMP_128,
            Cipher::Tkip => cipher::CIPHER_TKIP,
        }
    }

    pub(crate) const fn selected_akm(self) -> akm::Akm {
        match self {
            #[cfg(feature = "pmf")]
            Self::Wpa2PmfSha256 => akm::AKM_PSK_SHA256,
            #[cfg(feature = "wpa3")]
            Self::Wpa3(_) => akm::AKM_SAE,
            _ => akm::AKM_PSK,
        }
    }

    pub(crate) const fn rsn_capabilities(self) -> rsn::rsne::RsnCapabilities {
        // Set MFPC and MFPR together. Never copy other AP capabilities.
        rsn::rsne::RsnCapabilities(if self.requires_pmf() { 0xc0 } else { 0 })
    }

    const fn rsne(self) -> [u8; 22] {
        let c = self.cipher().suite();
        let akm = self.selected_akm().suite_type;
        let [lo, hi] = self.rsn_capabilities().0.to_le_bytes();
        [RSN, 20, 1, 0, 0, 15, 172, c, 1, 0, 0, 15, 172, c, 1, 0, 0, 15, 172, akm, lo, hi]
    }

    /// Base station WPA IE or RSNE alone, without any PMKID or RSN extension.
    /// Use [`crate::Association::station_ies`] for the complete on-air elements.
    #[must_use]
    pub fn station_ie(self) -> &'static [u8] {
        const fn wpa(c: u8) -> [u8; 24] {
            [
                VENDOR, 22, 0, 80, 242, 1, 1, 0, 0, 80, 242, c, 1, 0, 0, 80, 242, c, 1, 0, 0, 80,
                242, PSK,
            ]
        }
        const RSN_CCMP: [u8; 22] = Mode::Wpa2(Cipher::Ccmp128).rsne();
        const RSN_TKIP: [u8; 22] = Mode::Wpa2(Cipher::Tkip).rsne();
        const WPA_CCMP: [u8; 24] = wpa(Cipher::Ccmp128.suite());
        const WPA_TKIP: [u8; 24] = wpa(Cipher::Tkip.suite());
        match self {
            Self::Wpa2(Cipher::Ccmp128) => &RSN_CCMP,
            Self::Wpa2(Cipher::Tkip) => &RSN_TKIP,
            Self::Wpa1(Cipher::Ccmp128) => &WPA_CCMP,
            Self::Wpa1(Cipher::Tkip) => &WPA_TKIP,
            #[cfg(feature = "pmf")]
            Self::Wpa2Pmf => &const { Mode::Wpa2Pmf.rsne() },
            #[cfg(feature = "pmf")]
            Self::Wpa2PmfSha256 => &const { Mode::Wpa2PmfSha256.rsne() },
            #[cfg(feature = "wpa3")]
            Self::Wpa3(_) => &const { Mode::Wpa3(crate::PweMethod::Loop).rsne() },
        }
    }

    /// Base station security elements, including the H2E RSNXE when required.
    /// For driver SAE these are the bytes before any firmware PMKID insertion.
    /// [`crate::Association::station_ies`] includes the PMKID when enabled.
    #[must_use]
    pub fn station_ies(self) -> &'static [u8] {
        #[cfg(feature = "wpa3")]
        if self == Self::Wpa3(crate::PweMethod::Direct) {
            const H2E: [u8; 25] = {
                let mut ies = [0; 25];
                let (rsne, rsnxe) = ies.split_at_mut(22);
                rsne.copy_from_slice(&Mode::Wpa3(crate::PweMethod::Direct).rsne());
                rsnxe.copy_from_slice(&[RSNXE, 1, 0x20]);
                ies
            };
            return &H2E;
        }
        self.station_ie()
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
    /// The AP and the requested mode have incompatible parameters.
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
