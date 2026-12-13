// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::akm;
use super::cipher;
#[cfg(feature = "wpa3")]
use super::pmkid;
use super::suite_selector::{SuiteList, read_suite_list, read_suite_selector};
#[cfg(feature = "wpa3")]
use crate::append::{Append, BufferTooSmall};
#[cfg(feature = "wpa3")]
use crate::buffer_writer::BufferWriter;
#[cfg(feature = "wpa3")]
use crate::ie::{MAX_STATION_IES_LEN, StationIes};
use crate::{ConfigError, Mode};
#[cfg(feature = "wpa3")]
use arrayvec::ArrayVec;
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
    #[cfg(feature = "wpa3")]
    pub pmkids: ArrayVec<pmkid::Pmkid, 1>,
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

    #[cfg(feature = "wpa3")]
    pub fn is_wpa3_compatible(&self, wpa2_compatibility_mode: bool) -> bool {
        self.mgmt_frame_protection_cap()
            && (self.mgmt_frame_protection_req() || wpa2_compatibility_mode)
            && !self.contains_unsupported_capability()
    }

    // Joint multiband, PeerKey, required SPP A-MSDU, PBAC and extended key ID.
    fn contains_unsupported_capability(&self) -> bool {
        self.no_pairwise() || self.ssp_amsdu_req() || self.0 & 0x3300 != 0
    }
}

impl Rsne {
    pub fn for_station(mode: Mode) -> Self {
        Rsne {
            version: VERSION,
            group_data_cipher_suite: mode.selected_cipher(),
            pairwise_cipher_suites: [mode.selected_cipher()].into_iter().collect(),
            akm_suites: [mode.selected_akm()].into_iter().collect(),
            rsn_capabilities: Some(mode.rsn_capabilities()),
            #[cfg(feature = "wpa3")]
            pmkids: ArrayVec::new(),
            group_mgmt_cipher_suite: None,
        }
    }

    // The selected group cipher and AKM were checked while parsing the AP's RSNE.
    pub fn derive_s_rsne(&self, mode: Mode) -> Result<Self, ConfigError> {
        #[cfg(feature = "wpa3")]
        if let Mode::Wpa3(_) = mode {
            // Only a transition network may omit MFPR on the AP side.
            let wpa2_compatibility_mode = self.akm_suites.contains(&akm::AKM_PSK);
            if !self
                .rsn_capabilities
                .is_some_and(|caps| caps.is_wpa3_compatible(wpa2_compatibility_mode))
            {
                return Err(ConfigError::UnsupportedMode);
            }
        }
        Ok(Self::for_station(mode))
    }

    /// Validates this RSNE contains only one of each cipher type and only one AKM with
    /// a defined number of MIC bytes.
    pub fn ensure_valid_s_rsne(&self) -> Result<(), ConfigError> {
        if self.pairwise_cipher_suites.len() != 1
            || self.akm_suites.len() != 1
            || self.akm_suites[0].mic_bytes().is_none()
        {
            return Err(ConfigError::UnsupportedMode);
        }
        Ok(())
    }

    /// Verify that Supplicant RSNE is a subset of Authenticator RSNE
    pub fn is_valid_subset_of(&self, a_rsne: &Rsne) -> Result<bool, ConfigError> {
        let s_rsne = self;
        s_rsne.ensure_valid_s_rsne()?;

        let s_caps = s_rsne.rsn_capabilities.as_ref().unwrap_or(&RsnCapabilities(0));
        let s_mgmt_req = s_caps.mgmt_frame_protection_req();
        let s_mgmt_cap = s_caps.mgmt_frame_protection_cap();
        let a_caps = a_rsne.rsn_capabilities.as_ref().unwrap_or(&RsnCapabilities(0));
        let a_mgmt_req = a_caps.mgmt_frame_protection_req();
        let a_mgmt_cap = a_caps.mgmt_frame_protection_cap();

        // IEEE Std 802.11-2016, 12.6.3, Table 12-2
        match (a_mgmt_cap, a_mgmt_req, s_mgmt_cap, s_mgmt_req) {
            (true, _, false, true) | (false, true, true, _) => {
                return Err(ConfigError::UnsupportedMode);
            }
            (true, true, false, false) | (false, false, true, true) => return Ok(false),
            // the remaining cases fall into either of these buckets:
            // 1 - spec mentions that "The AP may associate with the STA"
            // 2 - it's not covered in the spec, which means presumably we can ignore it. For example,
            //     if AP/client is not management frame protection capable, then it probably doesn't
            //     matter whether the opposite party advertises an invalid setting
            _ => (),
        }

        Ok(a_rsne.group_data_cipher_suite == s_rsne.group_data_cipher_suite
            && a_rsne.pairwise_cipher_suites.contains(&s_rsne.pairwise_cipher_suites[0])
            && a_rsne.akm_suites.contains(&s_rsne.akm_suites[0]))
    }
}

// The station SAE profile always writes through capabilities. The last
// field for a cached association is the single PMKID. BIP-CMAC-128 is implicit.
#[cfg(feature = "wpa3")]
impl Rsne {
    /// IEEE Std. 802.11-2016 9.4.2.25.1 specifies lengths for all fields.
    fn len(&self) -> usize {
        let mut length: usize = 4; // Element Id (1) + Length (1) + Version (2)
        length += 4; // Group data cipher (4)
        // Pairwise cipher count (2) + pairwise ciphers (4 * count)
        length += 2 + 4 * self.pairwise_cipher_suites.len();
        // AKM count (2) + AKMs (4 * count)
        length += 2 + 4 * self.akm_suites.len();
        if self.rsn_capabilities.is_none() {
            return length;
        }
        length += 2; // RSN capabilities (2)
        if self.pmkids.is_empty() {
            return length;
        }
        // PMKID count (2) + PMKIDs (16 * count)
        length += 2 + 16 * self.pmkids.len();
        length
    }

    pub fn into_bytes(self) -> StationIes {
        // The negotiated station suites each have one entry. The buffer also
        // reserves space for the H2E RSNXE outside the length-prefixed RSNE.
        let mut buf = StationIes::from([0; MAX_STATION_IES_LEN]);
        let mut writer = BufferWriter::new(&mut buf[..]);
        self.write_into(&mut writer).expect("error writing RSNE into buffer");
        let len = writer.written();
        buf.truncate(len);
        buf
    }

    fn write_into<A: Append>(&self, buf: &mut A) -> Result<(), BufferTooSmall> {
        if !buf.can_append(self.len()) {
            return Err(BufferTooSmall);
        }

        buf.append_byte(ID)?;
        buf.append_byte(u8::try_from(self.len() - 2).map_err(|_| BufferTooSmall)?)?;
        buf.append_value(&self.version.to_le_bytes())?;

        let cipher = &self.group_data_cipher_suite;
        buf.append_bytes(&cipher.oui[..])?;
        buf.append_byte(cipher.suite_type)?;

        buf.append_value(
            &u16::try_from(self.pairwise_cipher_suites.len())
                .map_err(|_| BufferTooSmall)?
                .to_le_bytes(),
        )?;
        for cipher in &self.pairwise_cipher_suites {
            buf.append_bytes(&cipher.oui[..])?;
            buf.append_byte(cipher.suite_type)?;
        }

        buf.append_value(
            &u16::try_from(self.akm_suites.len()).map_err(|_| BufferTooSmall)?.to_le_bytes(),
        )?;
        for akm in &self.akm_suites {
            buf.append_bytes(&akm.oui[..])?;
            buf.append_byte(akm.suite_type)?;
        }

        match self.rsn_capabilities.as_ref() {
            None => return Ok(()),
            Some(caps) => buf.append_value(&caps.0.to_le_bytes())?,
        }
        if self.pmkids.is_empty() {
            return Ok(());
        }

        buf.append_value(
            &u16::try_from(self.pmkids.len()).map_err(|_| BufferTooSmall)?.to_le_bytes(),
        )?;
        for pmkid in &self.pmkids {
            buf.append_bytes(&pmkid[..])?;
        }

        Ok(())
    }
}

fn cipher(input: &[u8]) -> IResult<&[u8], cipher::Cipher> {
    read_suite_selector::<cipher::Cipher>(input)
}

/// The caller checks the outer IE length. Require the selected suites
/// as each field is parsed, before considering any subsequent fields.
pub fn from_bytes(input: &[u8], mode: Mode) -> IResult<&[u8], Rsne> {
    let selected = mode.selected_cipher();
    map(
        terminated(
            (
                le_u8,
                le_u8,
                verify(le_u16, |&v| v == VERSION),
                verify(cipher, |&c| c == selected),
                verify(read_suite_list::<cipher::Cipher>, |s: &SuiteList<_>| s.contains(&selected)),
                verify(read_suite_list::<akm::Akm>, |s: &SuiteList<_>| {
                    s.contains(&mode.selected_akm())
                }),
                if_remaining!(verify(map(le_u16, RsnCapabilities), |caps: &RsnCapabilities| {
                    if mode.requires_pmf() {
                        caps.mgmt_frame_protection_cap() && !caps.contains_unsupported_capability()
                    } else {
                        caps.is_wpa2_compatible()
                    }
                })),
                // This parser handles AP advertisements. A driver PMKID
                // belongs only in the station request and message 2.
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
            #[cfg(feature = "wpa3")]
            pmkids: ArrayVec::new(),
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

    impl Rsne {
        fn wpa2_rsne() -> Self {
            Self { rsn_capabilities: None, ..Self::for_station(Mode::Wpa2(crate::Cipher::Ccmp128)) }
        }

        fn wpa2_rsne_with_caps(rsn_capabilities: RsnCapabilities) -> Self {
            Self { rsn_capabilities: Some(rsn_capabilities), ..Self::wpa2_rsne() }
        }
    }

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
        let result = from_bytes(&frame, Mode::Wpa2(crate::Cipher::Ccmp128));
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

    #[cfg(feature = "wpa3")]
    #[test]
    fn test_invalid_wpa3_caps() {
        assert!(!RsnCapabilities(0).is_wpa3_compatible(false));
        let wpa3_caps = RsnCapabilities(0xc0);
        assert!(wpa3_caps.is_wpa3_compatible(false));
        let wpa2_wpa3_caps = RsnCapabilities(0x80);
        assert!(wpa2_wpa3_caps.is_wpa3_compatible(true));
        assert!(!wpa2_wpa3_caps.is_wpa3_compatible(false));
        for bit in [1, 8, 9, 11, 12, 13] {
            let caps = RsnCapabilities(wpa3_caps.0 | (1 << bit));
            assert!(!caps.is_wpa3_compatible(false));
            let caps = RsnCapabilities(wpa2_wpa3_caps.0 | (1 << bit));
            assert!(!caps.is_wpa3_compatible(true));
        }
    }

    #[test]
    fn test_rsne_unsupported_group_data_cipher() {
        let s_rsne = Rsne::wpa2_rsne();
        let mut a_rsne = Rsne::wpa2_rsne();
        a_rsne.group_data_cipher_suite = cipher::CIPHER_TKIP;
        assert!(!s_rsne.is_valid_subset_of(&a_rsne).expect("expect Ok result"));
    }

    #[test]
    fn test_rsne_unsupported_pairwise_cipher() {
        let s_rsne = Rsne::wpa2_rsne();
        let mut a_rsne = Rsne::wpa2_rsne();
        a_rsne.pairwise_cipher_suites = [cipher::CIPHER_TKIP].into_iter().collect();
        assert!(!s_rsne.is_valid_subset_of(&a_rsne).expect("expect Ok result"));
    }

    #[test]
    fn test_rsne_unsupported_akm() {
        let s_rsne = Rsne::wpa2_rsne();
        let mut a_rsne = Rsne::wpa2_rsne();
        a_rsne.akm_suites = [akm::Akm::new_dot11(1)].into_iter().collect();
        assert!(!s_rsne.is_valid_subset_of(&a_rsne).expect("expect Ok result"));
    }

    #[test]
    fn test_ensure_valid_s_rsne() {
        let s_rsne = Rsne::wpa2_rsne();
        s_rsne.ensure_valid_s_rsne().unwrap();

        let mut invalid = s_rsne.clone();
        invalid.pairwise_cipher_suites.clear();
        assert!(invalid.ensure_valid_s_rsne().is_err());
        invalid.pairwise_cipher_suites.extend([CIPHER_CCMP_128; 2]);
        assert!(invalid.ensure_valid_s_rsne().is_err());

        let mut invalid = s_rsne;
        invalid.akm_suites.clear();
        assert!(invalid.ensure_valid_s_rsne().is_err());
        invalid.akm_suites.push(akm::Akm::new_dot11(200));
        assert!(invalid.ensure_valid_s_rsne().is_err());
        invalid.akm_suites[0] = akm::AKM_PSK;
        invalid.akm_suites.push(akm::AKM_PSK);
        assert!(invalid.ensure_valid_s_rsne().is_err());
    }

    #[test]
    fn test_valid_rsne() {
        let s_rsne = Rsne::wpa2_rsne();
        let a_rsne = Rsne::wpa2_rsne();
        assert!(s_rsne.is_valid_subset_of(&a_rsne).expect("expect Ok result"));
    }

    #[test]
    fn test_supplicant_missing_required_mpfc() {
        let s_rsne = Rsne::wpa2_rsne();
        let a_rsne = Rsne::wpa2_rsne_with_caps(RsnCapabilities(0xc0));
        assert!(!s_rsne.is_valid_subset_of(&a_rsne).expect("expect Ok result"));
    }

    #[test]
    fn test_authenticator_missing_required_mpfc() {
        let s_rsne = Rsne::wpa2_rsne_with_caps(RsnCapabilities(0xc0));
        let a_rsne = Rsne::wpa2_rsne();
        assert!(!s_rsne.is_valid_subset_of(&a_rsne).expect("expect Ok result"));
    }

    #[test]
    fn test_supplicant_has_invalid_mgmt_frame_protection_fields() {
        let s_rsne = Rsne::wpa2_rsne_with_caps(RsnCapabilities(0x40));
        // AP only cares about client's invalid setting if AP is mgmt frame protection capable
        let a_rsne = Rsne::wpa2_rsne_with_caps(RsnCapabilities(0x80));

        let result = s_rsne.is_valid_subset_of(&a_rsne);
        assert!(result.is_err());
    }

    #[test]
    fn test_authenticator_has_invalid_mgmt_frame_protection_fields() {
        // client only cares about AP's invalid setting if client is mgmt frame protection capable
        let s_rsne = Rsne::wpa2_rsne_with_caps(RsnCapabilities(0x80));
        let a_rsne = Rsne::wpa2_rsne_with_caps(RsnCapabilities(0x40));

        let result = s_rsne.is_valid_subset_of(&a_rsne);
        assert!(result.is_err());
    }

    #[cfg(feature = "wpa3")]
    #[test]
    fn station_with_no_pmkids_ends_at_capabilities() {
        for method in [crate::PweMethod::Loop, crate::PweMethod::Direct] {
            let mode = Mode::Wpa3(method);
            let rsne = Rsne::for_station(mode);
            assert_eq!(rsne.len(), mode.station_ie().len());
            assert_eq!(&rsne.into_bytes()[..], mode.station_ie());
        }
    }

    #[cfg(feature = "wpa3")]
    static PMKID_VAL: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    #[cfg(feature = "wpa3")]
    #[test]
    fn test_write_until_pmkids() {
        let expected_frame = [
            0x30, // element id
            30,   // length
            0x01, 0x00, // version
            0x00, 0x0f, 0xac, 0x04, // group data cipher suite
            0x00, 0x00, // pairwise suite count
            0x00, 0x00, // akm suite count
            0xcd, 0xab, // rsn capabilities
            0x01, 0x00, // pmkid count
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, // pmkid
        ];
        let rsne = Rsne {
            version: VERSION,
            group_data_cipher_suite: CIPHER_CCMP_128,
            pairwise_cipher_suites: SuiteList::new(),
            akm_suites: SuiteList::new(),
            rsn_capabilities: Some(RsnCapabilities(0xabcd)),
            pmkids: [PMKID_VAL].into(),
            group_mgmt_cipher_suite: None,
        };
        let mut short = [0; 31];
        let mut writer = BufferWriter::new(&mut short[..]);
        assert!(rsne.write_into(&mut writer).is_err());
        assert_eq!(writer.written(), 0);
        let buf = rsne.into_bytes();
        assert_eq!(&buf[..], &expected_frame[..]);
    }
}
