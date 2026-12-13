// Copyright 2018, 2019 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Adapted from wlan-common's rsn/rsne and wpa modules and wlan-rsn key_data.
use crate::{KeyType, Pmk};
use thiserror::Error;

const RSN: u8 = 48;
const VENDOR: u8 = 221;
const RSNXE: u8 = 244;
const WPA_TYPE: [u8; 4] = [0, 0x50, 0xf2, 1];
const RSN_OUI: [u8; 3] = [0, 0x0f, 0xac];
const PSK: u8 = 2;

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
            Self::Ccmp128 => 4,
            Self::Tkip => 2,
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

    /// Complete station WPA IE or RSNE for the association request and message 2.
    #[must_use]
    pub fn station_ie(self) -> &'static [u8] {
        const fn rsne(c: u8) -> [u8; 22] {
            [
                RSN, 20, 1, 0, 0, 15, 172, c, 1, 0, 0, 15, 172, c, 1, 0, 0, 15, 172, PSK, 0, 0,
            ]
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
        use ConfigError::{InvalidRsnxe, MalformedIe, UnsupportedMode};
        if let Some(xe) = rsnxe
            && (self.legacy()
                || !(3..=18).contains(&xe.len())
                || xe[0] != RSNXE
                || xe[1] as usize != xe.len() - 2
                || (xe[2] & 15) + 1 != xe[1])
        {
            return Err(InvalidRsnxe);
        }
        let [id, len, body @ ..] = ie else {
            return Err(MalformedIe);
        };
        let mut body = body;
        if *len as usize != body.len() {
            return Err(MalformedIe);
        }
        let oui = if self.legacy() {
            if *id != VENDOR {
                return Err(UnsupportedMode);
            }
            body = body.strip_prefix(&WPA_TYPE).ok_or(UnsupportedMode)?;
            [0, 0x50, 0xf2]
        } else {
            if *id != RSN {
                return Err(UnsupportedMode);
            }
            RSN_OUI
        };
        let selector = |suite| [oui[0], oui[1], oui[2], suite];
        let cipher = selector(self.cipher().suite());
        if read_u16(&mut body)? != 1 {
            return Err(UnsupportedMode);
        }
        if body.split_off(..4).ok_or(MalformedIe)? != cipher {
            return Err(UnsupportedMode);
        }
        require_suite(&mut body, cipher)?;
        require_suite(&mut body, selector(PSK))?;
        if body.is_empty() {
            return Ok(());
        }
        let caps = read_u16(&mut body)?;
        // No-pairwise, MFPR and SPP A-MSDU required cannot be negotiated here.
        if caps & 2 != 0 || (!self.legacy() && caps & (0x40 | 0x800) != 0) {
            return Err(UnsupportedMode);
        }
        if body.is_empty() {
            return Ok(());
        }
        if self.legacy() {
            return Err(MalformedIe);
        }
        // No cached PMK selection. Optional group management selector is
        // meaningful only when the AP advertises PMF capability.
        if read_u16(&mut body)? != 0 {
            return Err(UnsupportedMode);
        }
        if body.is_empty() || (caps & 0x80 != 0 && body.len() == 4 && body.starts_with(&RSN_OUI)) {
            Ok(())
        } else {
            Err(MalformedIe)
        }
    }
}

fn read_u16(bytes: &mut &[u8]) -> Result<u16, ConfigError> {
    let (value, rest) = bytes.split_first_chunk().ok_or(ConfigError::MalformedIe)?;
    *bytes = rest;
    Ok(u16::from_le_bytes(*value))
}

fn require_suite(bytes: &mut &[u8], suite: [u8; 4]) -> Result<(), ConfigError> {
    let count = usize::from(read_u16(bytes)?);
    if !(1..=16).contains(&count) {
        return Err(ConfigError::MalformedIe);
    }
    let list = bytes
        .split_off(..count * 4)
        .ok_or(ConfigError::MalformedIe)?;
    if !list.as_chunks::<4>().0.contains(&suite) {
        return Err(ConfigError::UnsupportedMode);
    }
    Ok(())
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

/// Validated, owned inputs for a single association.
pub struct Association {
    pub(crate) mode: Mode,
    pub(crate) station: [u8; 6],
    pub(crate) ap: [u8; 6],
    pub(crate) pmk: Pmk,
    pub(crate) protection: Protection,
}

impl Association {
    /// Supply unicast addresses and the complete AP elements including ID and length.
    /// Use [`Mode::station_ie`] for the station's association request.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidAddress`] for identical, zero or multicast
    /// addresses. Propagates element errors from [`Mode::validate_ap`].
    pub fn new(
        mode: Mode,
        station: [u8; 6],
        ap: [u8; 6],
        pmk: Pmk,
        ap_ie: &[u8],
        rsnxe: Option<&[u8]>,
    ) -> Result<Self, ConfigError> {
        if station == ap || [station, ap].iter().any(|a| *a == [0; 6] || a[0] & 1 != 0) {
            return Err(ConfigError::InvalidAddress);
        }
        mode.validate_ap(ap_ie, rsnxe)?;
        let mut protection = Protection {
            ie: [0; 257],
            xe: [0; 18],
        };
        protection.ie[..ap_ie.len()].copy_from_slice(ap_ie);
        if let Some(xe) = rsnxe {
            protection.xe[..xe.len()].copy_from_slice(xe);
        }
        Ok(Self {
            mode,
            station,
            ap,
            pmk,
            protection,
        })
    }
}

pub(crate) struct Protection {
    ie: [u8; 257],
    xe: [u8; 18],
}

pub(crate) struct Gtk<'a> {
    pub index: u8,
    pub bytes: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyDataError {
    Malformed,
    Mismatch,
}

impl Protection {
    /// Called only after MIC verification and, for RSN, key unwrap.
    pub fn extract<'a>(
        &self,
        mode: Mode,
        mut data: &'a [u8],
        kind: KeyType,
    ) -> Result<Option<Gtk<'a>>, KeyDataError> {
        use KeyDataError::{Malformed, Mismatch};
        let mut ie = None;
        let mut xe = None;
        let mut gtk = None;
        while !data.is_empty() {
            // AES key wrap padding is 0xdd followed by zero or more zeroes.
            if data[0] == VENDOR && data[1..].iter().all(|&b| b == 0) {
                break;
            }
            let len = *data.get(1).ok_or(Malformed)? as usize;
            let element = data.split_off(..len + 2).ok_or(Malformed)?;
            let body = &element[2..];
            match element[0] {
                RSN => {
                    if ie.replace(element).is_some() {
                        return Err(Malformed);
                    }
                }
                RSNXE => {
                    if xe.replace(element).is_some() {
                        return Err(Malformed);
                    }
                }
                VENDOR if body.starts_with(&WPA_TYPE) => {
                    if ie.replace(element).is_some() {
                        return Err(Malformed);
                    }
                }
                VENDOR if body.len() < 4 => return Err(Malformed),
                VENDOR if body.starts_with(&RSN_OUI) => match body[3] {
                    1 => {
                        if gtk.is_some()
                            || mode.legacy()
                            || len != 6 + mode.cipher().key_len()
                            || body[4] & !7 != 0
                            || body[5] != 0
                        {
                            return Err(Malformed);
                        }
                        // Only the low two bits are the key ID. The Tx flag
                        // does not enable group transmission by this station.
                        gtk = Some(Gtk {
                            index: body[4] & 3,
                            bytes: &body[6..],
                        });
                    }
                    9 | 11 => return Err(Malformed), // IGTK / BIGTK
                    _ => (),
                },
                _ => (),
            }
        }
        let advertised_ie = &self.ie[..self.ie[1] as usize + 2];
        let advertised_rsnxe = (self.xe[0] == RSNXE).then(|| &self.xe[..self.xe[1] as usize + 2]);
        if (kind == KeyType::Pairwise || ie.is_some() || xe.is_some())
            && (ie != Some(advertised_ie) || xe != advertised_rsnxe)
        {
            return Err(Mismatch);
        }
        if !mode.legacy() && gtk.is_none() {
            return Err(Malformed);
        }
        Ok(gtk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_kde_cannot_borrow_bytes_past_its_length() {
        let mode = Mode::Wpa2(Cipher::Ccmp128);
        let ap = Association::new(
            mode,
            [2; 6],
            [4; 6],
            Pmk::new([0; 32]),
            mode.station_ie(),
            None,
        )
        .unwrap()
        .protection;
        // The buffer always contains a complete GTK. Limit the declared
        // element to a partial OUI, selector, GTK header or key instead.
        let mut kde = [0xa5; 24];
        kde[..8].copy_from_slice(&[VENDOR, 22, 0, 15, 172, 1, 1, 0]);
        let gtk = ap.extract(mode, &kde, KeyType::Group).unwrap().unwrap();
        assert_eq!((gtk.index, gtk.bytes), (1, &kde[8..]));
        for declared in 0..22 {
            kde[1] = declared;
            assert!(matches!(
                ap.extract(mode, &kde, KeyType::Group),
                Err(KeyDataError::Malformed)
            ));
        }
    }
}
