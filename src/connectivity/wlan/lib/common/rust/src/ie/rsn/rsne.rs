// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::akm::{self, AKM_PSK};
use super::cipher;
use super::suite_selector::{SuiteList, read_suite_list, read_suite_selector};
use nom::branch::alt;
use nom::combinator::{eof, map, verify};
use nom::number::complete::{le_u8, le_u16};
use nom::sequence::terminated;
use nom::{IResult, Parser};

macro_rules! if_remaining (
  // alt returns the first parser that succeeds
  ($f:expr) => (alt((map(eof, |_| None), map($f, Some))));
);

// IEEE 802.11-2016, 9.4.2.25.1
pub const ID: u8 = 48;
pub const VERSION: u16 = 1;

// IEEE 802.11-2016, 9.4.2.25.1
#[derive(Debug, PartialOrd, PartialEq, Clone)]
pub struct Rsne {
    pub version: u16,
    pub group_data_cipher_suite: cipher::Cipher,
    pub pairwise_cipher_suites: SuiteList<cipher::Cipher>,
    pub akm_suites: SuiteList<akm::Akm>,
    pub rsn_capabilities: Option<RsnCapabilities>,
    pub group_mgmt_cipher_suite: Option<cipher::Cipher>,
}

#[derive(Debug, PartialOrd, PartialEq, Clone, Copy)]
pub struct RsnCapabilities(pub u16);

impl RsnCapabilities {
    pub fn no_pairwise(&self) -> bool {
        self.0 & (1 << 1) != 0
    }

    pub fn mgmt_frame_protection_req(&self) -> bool {
        self.0 & (1 << 6) != 0
    }

    pub fn mgmt_frame_protection_cap(&self) -> bool {
        self.0 & (1 << 7) != 0
    }

    pub fn ssp_amsdu_req(&self) -> bool {
        self.0 & (1 << 11) != 0
    }

    pub fn is_wpa2_compatible(&self) -> bool {
        !self.no_pairwise() && !self.mgmt_frame_protection_req() && !self.ssp_amsdu_req()
    }
}

impl Rsne {
    // Selection is explicit. Never copy AP capabilities into the station IE.
    pub fn derive_wpa2_s_rsne(&self) -> Self {
        Rsne {
            version: VERSION,
            group_data_cipher_suite: self.group_data_cipher_suite,
            pairwise_cipher_suites: [self.group_data_cipher_suite].into_iter().collect(),
            akm_suites: [AKM_PSK].into_iter().collect(),
            rsn_capabilities: Some(RsnCapabilities(0)),
            group_mgmt_cipher_suite: None,
        }
    }
}

fn cipher(input: &[u8]) -> IResult<&[u8], cipher::Cipher> {
    read_suite_selector::<cipher::Cipher>(input)
}

/// The caller checks the outer IE length. Require the selected PSK suites
/// as each field is parsed, before considering any subsequent fields.
pub fn from_bytes(input: &[u8], selected: cipher::Cipher) -> IResult<&[u8], Rsne> {
    map(
        terminated(
            (
                le_u8,
                le_u8,
                verify(le_u16, |&v| v == VERSION),
                verify(cipher, |&c| c == selected),
                verify(read_suite_list::<cipher::Cipher>, |s: &SuiteList<_>| s.contains(&selected)),
                verify(read_suite_list::<akm::Akm>, |s: &SuiteList<_>| s.contains(&AKM_PSK)),
                if_remaining!(verify(
                    map(le_u16, RsnCapabilities),
                    RsnCapabilities::is_wpa2_compatible
                )),
                // PMKSA selection is outside the PSK profile.
                if_remaining!(verify(le_u16, |&count| count == 0)),
                if_remaining!(cipher),
            ),
            eof,
        ),
        |(
            _element_id,
            _length,
            version,
            group_cipher,
            pairwise_list,
            akm_list,
            rsn_capabilities,
            _pmkid_count,
            group_mgmt_cipher_suite,
        )| Rsne {
            version,
            group_data_cipher_suite: group_cipher,
            pairwise_cipher_suites: pairwise_list,
            akm_suites: akm_list,
            rsn_capabilities,
            group_mgmt_cipher_suite,
        },
    )
    .parse(input)
}

#[cfg(test)]
mod tests {
    use super::cipher::CIPHER_CCMP_128;
    use super::*;
    use crate::organization::Oui;

    #[test]
    fn test_rsn_fields_representation() {
        let frame = [
            0x30, // element id
            0x1A, // length
            0x01, 0x00, // version
            0x00, 0x0f, 0xac, 0x04, // group data cipher suite
            0x01, 0x00, // pairwise cipher suite count
            0x00, 0x0f, 0xac, 0x04, // pairwise cipher suite list
            0x01, 0x00, // akm suite count
            0x00, 0x0f, 0xac, 0x02, // akm suite list
            0xa8, 0x04, // rsn capabilities
            0x00, 0x00, // pmk id count
            0x00, 0x0f, 0xac, 0x04, // group management cipher suite
        ];
        let result = from_bytes(&frame, CIPHER_CCMP_128);
        assert!(result.is_ok());
        let rsne = result.unwrap().1;

        assert_eq!(rsne.version, VERSION);
        assert_eq!(rsne.group_data_cipher_suite, CIPHER_CCMP_128);
        assert_eq!(rsne.pairwise_cipher_suites.len(), 1);
        assert_eq!(rsne.pairwise_cipher_suites[0].oui, Oui::DOT11);
        assert_eq!(rsne.pairwise_cipher_suites[0].suite_type, cipher::CCMP_128);
        assert_eq!(rsne.akm_suites.len(), 1);
        assert_eq!(rsne.akm_suites[0].suite_type, akm::PSK);

        let rsn_capabilities = rsne.rsn_capabilities.expect("should have RSN capabilities");
        assert!(!rsn_capabilities.no_pairwise());
        assert!(!rsn_capabilities.mgmt_frame_protection_req());
        assert!(rsn_capabilities.mgmt_frame_protection_cap());
        assert!(!rsn_capabilities.ssp_amsdu_req());
        assert_eq!(rsn_capabilities.0, 0xa8 + (0x04 << 8));

        assert_eq!(rsne.group_mgmt_cipher_suite, Some(CIPHER_CCMP_128));
    }
}
