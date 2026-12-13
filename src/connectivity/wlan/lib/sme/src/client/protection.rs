// Copyright 2019 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::ie::rsn::rsne::{self, Rsne};
use crate::ie::wpa::{self, WpaIe};
use crate::ie::{RSNXE, VENDOR, WPA_TYPE};
use crate::organization::Oui;
use crate::rsna::NegotiatedProtection;
use crate::wlan_rsn::ProtectionInfo;
use crate::{ConfigError, Mode, Pmk};
use ConfigError::{InvalidRsnxe, MalformedIe, UnsupportedMode};

// nom's verify predicates express unsupported suites and capabilities.
// Length, count and layout errors are malformed IEs.
fn ie_error(error: nom::Err<nom::error::Error<&[u8]>>) -> ConfigError {
    match error {
        nom::Err::Error(e) if e.code == nom::error::ErrorKind::Verify => UnsupportedMode,
        _ => MalformedIe,
    }
}

/// Context for authentication. The caller has selected the PSK mode and
/// supplies the complete security elements from the target BSS.
pub(crate) struct SecurityContext<'a> {
    pub mode: Mode,
    pub ie: &'a [u8],
    pub rsnxe: Option<&'a [u8]>,
}

impl SecurityContext<'_> {
    /// Gets the authenticator and supplicant IEs for WPA1 from the associated BSS.
    fn authenticator_supplicant_ie(&self, body: &[u8]) -> Result<(WpaIe, WpaIe), ConfigError> {
        let body = body.strip_prefix(&WPA_TYPE).ok_or(UnsupportedMode)?;
        let (extra, a_wpa_ie) =
            wpa::from_bytes(body, self.mode.selected_cipher()).map_err(ie_error)?;
        // Some WPA1 APs append capabilities, but no-pairwise is incompatible.
        match extra {
            // Diagnose a complete incompatible capability before trailing data.
            [lo, _, ..] if lo & 2 != 0 => return Err(UnsupportedMode),
            [] | [_, _] => (),
            _ => return Err(MalformedIe),
        }
        let s_wpa_ie = a_wpa_ie.construct_s_wpa();
        Ok((a_wpa_ie, s_wpa_ie))
    }

    /// Gets the authenticator and supplicant RSNEs for WPA2 Personal from the associated BSS.
    fn authenticator_supplicant_rsne(&self) -> Result<(Rsne, Rsne), ConfigError> {
        let (_, a_rsne) =
            rsne::from_bytes(self.ie, self.mode.selected_cipher()).map_err(ie_error)?;
        if let Some(mgmt) = a_rsne.group_mgmt_cipher_suite
            && (mgmt.oui != Oui::DOT11
                || !a_rsne.rsn_capabilities.is_some_and(|caps| caps.mgmt_frame_protection_cap()))
        {
            return Err(MalformedIe);
        }
        let s_rsne = a_rsne.derive_wpa2_s_rsne();
        Ok((a_rsne, s_rsne))
    }

    pub fn negotiate(&self) -> Result<NegotiatedProtection, ConfigError> {
        if let Some(xe) = self.rsnxe
            && (self.mode.legacy()
                || !(3..=18).contains(&xe.len())
                || xe[0] != RSNXE
                || xe[1] as usize != xe.len() - 2
                || (xe[2] & 15) + 1 != xe[1])
        {
            return Err(InvalidRsnxe);
        }
        let [id, len, body @ ..] = self.ie else {
            return Err(MalformedIe);
        };
        if *len as usize != body.len() {
            return Err(MalformedIe);
        }
        match (self.mode, *id) {
            (Mode::Wpa1(_), VENDOR) => {
                let (_, s_wpa_ie) = self.authenticator_supplicant_ie(body)?;
                NegotiatedProtection::from_legacy_wpa(&s_wpa_ie)
            }
            (Mode::Wpa2(_), rsne::ID) => {
                let (_, s_rsne) = self.authenticator_supplicant_rsne()?;
                NegotiatedProtection::from_rsne(&s_rsne)
            }
            _ => Err(UnsupportedMode),
        }
    }
}

/// Validated, owned inputs for a single association.
pub struct Association {
    pub(crate) mode: Mode,
    pub(crate) station: [u8; 6],
    pub(crate) ap: [u8; 6],
    pub(crate) pmk: Pmk,
    pub(crate) protection: ProtectionInfo,
    pub(crate) negotiated_protection: NegotiatedProtection,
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
        let negotiated_protection = SecurityContext { mode, ie: ap_ie, rsnxe }.negotiate()?;
        let mut protection = ProtectionInfo { ie: [0; 257], xe: [0; 18] };
        protection.ie[..ap_ie.len()].copy_from_slice(ap_ie);
        if let Some(xe) = rsnxe {
            protection.xe[..xe.len()].copy_from_slice(xe);
        }
        Ok(Self { mode, station, ap, pmk, protection, negotiated_protection })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cipher;

    #[test]
    fn protection_from_wpa1_psk() {
        for cipher in [Cipher::Tkip, Cipher::Ccmp128] {
            let mode = Mode::Wpa1(cipher);
            let mut ie = mode.station_ie().to_vec();
            // Offer a second unicast choice. Only the selected cipher is used.
            ie.splice(14..14, [0, 0x50, 0xf2, if cipher == Cipher::Tkip { 4 } else { 2 }]);
            ie[1] += 4;
            ie[12] = 2;
            let ctx = SecurityContext { mode, ie: &ie, rsnxe: None };
            let (ap, station) = ctx.authenticator_supplicant_ie(&ie[2..]).unwrap();
            assert_eq!(ap.unicast_cipher_list.len(), 2);
            let (extra, expected) =
                wpa::from_bytes(&mode.station_ie()[6..], mode.selected_cipher()).unwrap();
            assert!(extra.is_empty());
            assert_eq!(station, expected);
        }
    }

    #[test]
    fn protection_from_wpa2_personal_psk() {
        for cipher in [Cipher::Tkip, Cipher::Ccmp128] {
            let mode = Mode::Wpa2(cipher);
            let mut ie = mode.station_ie().to_vec();
            // The authenticator's PMF capability and OCVC bit stay on the AP side.
            ie[20..22].copy_from_slice(&0x4080u16.to_le_bytes());
            let ctx = SecurityContext { mode, ie: &ie, rsnxe: None };
            let (ap, station) = ctx.authenticator_supplicant_rsne().unwrap();
            assert_eq!(ap.rsn_capabilities, Some(rsne::RsnCapabilities(0x4080)));
            let (_, expected) =
                rsne::from_bytes(mode.station_ie(), mode.selected_cipher()).unwrap();
            assert_eq!(station, expected);
        }
    }

    #[test]
    fn wpa1_capability_check_precedes_trailing_bytes() {
        let mode = Mode::Wpa1(Cipher::Tkip);
        let mut ie = mode.station_ie().to_vec();
        ie.extend_from_slice(&[2, 0, 0]);
        ie[1] += 3;
        assert_eq!(mode.validate_ap(&ie, None), Err(UnsupportedMode));
        ie[24] = 0;
        assert_eq!(mode.validate_ap(&ie, None), Err(MalformedIe));
        ie.truncate(25);
        ie[1] -= 2;
        ie[24] = 2;
        assert_eq!(mode.validate_ap(&ie, None), Err(MalformedIe));
    }
}
