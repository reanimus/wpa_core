// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Adapted from wlan-eapol and the wlan-rsn 12.7.2 and per-message validators.
use crate::{Cipher, KeyType, Mode, crypto::Ptk};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Maximum input size in bytes, including any link-layer padding.
pub const MAX_EAPOL_LEN: usize = 512;
pub(crate) const MAX_DATA: usize = MAX_EAPOL_LEN - HEADER;
const HEADER: usize = 99;
const MIC_OFFSET: usize = 81;
const MIC_END: usize = MIC_OFFSET + 16;
const KEY: u8 = 3;

// IEEE 802.11-2016 12.7.2, Key Information.
const VERSION: u16 = 7;
const PAIRWISE: u16 = 1 << 3;
const KEY_ID: u16 = 3 << 4;
const INSTALL: u16 = 1 << 6;
const ACK: u16 = 1 << 7;
const MIC: u16 = 1 << 8;
const SECURE: u16 = 1 << 9;
const ERROR: u16 = 1 << 10;
const REQUEST: u16 = 1 << 11;
const ENCRYPTED: u16 = 1 << 12;

impl Mode {
    fn descriptor(self) -> u8 {
        if self.legacy() { 254 } else { 2 }
    }
    fn version(self) -> u16 {
        match self.cipher() {
            Cipher::Ccmp128 => 2,
            Cipher::Tkip => 1,
        }
    }
}

#[derive(PartialEq, Eq, Debug)]
pub(crate) enum Message {
    One,
    Three,
    Group,
}

/// Borrows exactly the declared EAPOL PDU. The MIC covers the PDU including
/// its length fields and excludes any trailing link-layer padding.
pub(crate) struct KeyFrameRx<'a> {
    pdu: &'a [u8],
    info: u16,
    pub replay: u64,
    pub nonce: &'a [u8; 32],
    pub iv: &'a [u8; 16],
    pub rsc: [u8; 8],
    pub data: &'a [u8],
}

impl<'a> KeyFrameRx<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if !(HEADER..=MAX_EAPOL_LEN).contains(&buf.len())
            || !matches!(buf[0], 1..=3)
            || buf[1] != KEY
        {
            return None;
        }
        // Bound all key fields by the declared PDU before reading them. Even
        // the length field itself must not come from link-layer padding.
        let body_len = u16::from_be_bytes([buf[2], buf[3]]);
        let pdu = buf.get(..usize::from(body_len.checked_add(4)?))?;
        let (header, payload) = pdu.split_at_checked(HEADER)?;
        let data_len = usize::from(u16::from_be_bytes([header[97], header[98]]));
        let data = payload.get(..data_len)?;
        Some(Self {
            pdu,
            data,
            info: u16::from_be_bytes([header[5], header[6]]),
            replay: u64::from_be_bytes(header[9..17].try_into().ok()?),
            nonce: header[17..49].try_into().ok()?,
            iv: header[49..65].try_into().ok()?,
            rsc: header[65..73].try_into().ok()?,
        })
    }

    pub fn validate(&self, mode: Mode) -> Option<Message> {
        if self.pdu[4] != mode.descriptor()
            || self.info & VERSION != mode.version()
            || self.pdu.len() != HEADER + self.data.len()
            || self.pdu[73..81] != [0; 8]
        {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([self.pdu[7], self.pdu[8]]));
        let expected = mode.cipher().key_len();
        let flags = self.info & !VERSION;
        // Exact masks also reject Request, Error, SMK and reserved bits.
        if flags & PAIRWISE != 0 {
            if len != expected || *self.nonce == [0; 32] {
                return None;
            }
            if flags == PAIRWISE | ACK {
                // Some APs leave garbage in the unused MIC field of M1.
                // A PSK PMKID KDE is optional and never selects a cached key.
                if *self.iv != [0; 16] || self.rsc != [0; 8] {
                    return None;
                }
                if !self.data.is_empty()
                    && (mode.legacy()
                        || self.data.len() != 22
                        || !self.data.starts_with(&[221, 20, 0, 15, 172, 4]))
                {
                    return None;
                }
                return Some(Message::One);
            }
            let base = PAIRWISE | INSTALL | ACK | MIC;
            let valid = if mode.legacy() {
                flags == base || flags == base | SECURE
            } else {
                flags == base | SECURE | ENCRYPTED
            };
            // Tolerate nonzero IVs on 802.1X-2001/2004 as in Fuchsia.
            if !valid || self.data.is_empty() || (self.pdu[0] == 3 && *self.iv != [0; 16]) {
                return None;
            }
            return Some(Message::Three);
        }
        // Some APs send a nonzero nonce/IV and the pairwise key length.
        let base = ACK | MIC | SECURE;
        let valid = if mode.legacy() {
            flags & !KEY_ID == base && len == expected
        } else {
            flags == base | ENCRYPTED && (len == 0 || len == expected)
        };
        (valid && !self.data.is_empty()).then_some(Message::Group)
    }

    pub fn key_index(&self) -> u8 {
        ((self.info & KEY_ID) >> 4) as u8
    }

    pub fn verify_mic(&self, ptk: &Ptk) -> bool {
        let mic = ptk.mic(&[&self.pdu[..MIC_OFFSET], &[0; 16], &self.pdu[MIC_END..]]);
        bool::from(mic.ct_eq(&self.pdu[MIC_OFFSET..MIC_END]))
    }

    pub fn message_2(&self, mode: Mode, ptk: &Ptk, snonce: &[u8; 32]) -> KeyFrameBuf {
        KeyFrameBuf::signed(
            mode,
            ptk,
            self.pdu[0],
            self.replay,
            PAIRWISE | MIC,
            snonce,
            mode.station_ie(),
        )
    }

    pub fn message_4(&self, mode: Mode, ptk: &Ptk) -> KeyFrameBuf {
        let flags = PAIRWISE | MIC | if mode.legacy() { 0 } else { SECURE };
        KeyFrameBuf::signed(mode, ptk, self.pdu[0], self.replay, flags, &[0; 32], &[])
    }

    pub fn group_reply(&self, mode: Mode, ptk: &Ptk) -> KeyFrameBuf {
        let flags = MIC | SECURE | (self.info & KEY_ID);
        KeyFrameBuf::signed(mode, ptk, self.pdu[0], self.replay, flags, &[0; 32], &[])
    }
}

// The longest supplicant frame is M2 with a 24-byte WPA IE.
#[derive(Clone)]
pub(crate) struct KeyFrameBuf {
    bytes: Zeroizing<[u8; HEADER + 24]>,
    len: usize,
}

impl KeyFrameBuf {
    fn signed(
        mode: Mode,
        ptk: &Ptk,
        version: u8,
        replay: u64,
        flags: u16,
        nonce: &[u8; 32],
        data: &[u8],
    ) -> Self {
        fn wire_len(len: usize) -> [u8; 2] {
            u16::try_from(len)
                .expect("outgoing lengths are bounded by the M2 buffer")
                .to_be_bytes()
        }

        let len = HEADER + data.len();
        let mut bytes = Zeroizing::new([0; HEADER + 24]);
        bytes[..2].copy_from_slice(&[version, KEY]);
        bytes[2..4].copy_from_slice(&wire_len(len - 4));
        bytes[4] = mode.descriptor();
        bytes[5..7].copy_from_slice(&(flags | mode.version()).to_be_bytes());
        if mode.legacy() && flags & REQUEST == 0 {
            bytes[7..9].copy_from_slice(&wire_len(mode.cipher().key_len()));
        }
        bytes[9..17].copy_from_slice(&replay.to_be_bytes());
        bytes[17..49].copy_from_slice(nonce);
        bytes[97..99].copy_from_slice(&wire_len(data.len()));
        bytes[HEADER..len].copy_from_slice(data);
        let mic = ptk.mic(&[&bytes[..len]]);
        bytes[MIC_OFFSET..MIC_END].copy_from_slice(&mic);
        Self { bytes, len }
    }

    // Backport of Fuchsia a1aa892e05a, IEEE 802.11-2020 12.7.2, 12.5.2.4.
    pub fn michael_failure(mode: Mode, ptk: &Ptk, kind: KeyType, replay: u64) -> Self {
        let mut flags = MIC | SECURE | ERROR | REQUEST;
        if kind == KeyType::Pairwise {
            flags |= PAIRWISE;
        }
        Self::signed(mode, ptk, 1, replay, flags, &[0; 32], &[])
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Compact form of the f33 KeyFrameRx parsing fixtures.
    fn frame() -> [u8; 103] {
        let mut buf = [0; 103];
        buf[..9].copy_from_slice(&[1, 3, 0, 0x62, 2, 0, 0x8a, 0, 16]);
        buf[16] = 1;
        buf[17] = 0x39;
        buf[98..].copy_from_slice(&[3, 1, 2, 3, 4]);
        buf
    }

    #[test]
    fn test_not_key_frame_and_truncated() {
        let mut buf = frame();
        for end in 0..102 {
            assert!(KeyFrameRx::parse(&buf[..end]).is_none());
        }
        buf[1] = 1;
        assert!(KeyFrameRx::parse(&buf).is_none());
    }

    #[test]
    fn test_padding_okay() {
        let mut buf = frame();
        let parsed = KeyFrameRx::parse(&buf).unwrap();
        assert_eq!(parsed.pdu.len(), 102);
        assert_eq!(parsed.replay, 1);
        assert_eq!(parsed.data, [1, 2, 3]);
        buf[3] = 0x63;
        assert_eq!(KeyFrameRx::parse(&buf).unwrap().data, [1, 2, 3]);
    }

    #[test]
    fn test_bad_packet_body_len_and_extra_key_data() {
        let mut buf = frame();
        for len in (0..0x62).chain([0xff]) {
            buf[3] = len;
            assert!(KeyFrameRx::parse(&buf).is_none());
        }
        buf[3] = 0x62;
        buf[98] = 4;
        assert!(KeyFrameRx::parse(&buf).is_none());
    }

    #[test]
    fn declared_length_including_header_must_fit_on_16_bit_targets() {
        let mut buf = frame();
        for len in u16::MAX - 3..=u16::MAX {
            buf[2..4].copy_from_slice(&len.to_be_bytes());
            assert!(KeyFrameRx::parse(&buf).is_none());
        }
    }
}
