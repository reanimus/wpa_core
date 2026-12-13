// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::eapol;
use crate::key::exchange::handshake::HandshakeMessageNumber;
use crate::key::exchange::handshake::fourway;
use crate::key::pmk::Ssid;
use crate::rsna::esssa::{Command, EssSa};
use crate::{Action, Association, Cipher, Disposition, Failure, KeyType, NonceSource, Submission};
use thiserror::Error;
use zerocopy::SplitByteSlice;

mod integrity;
pub mod key;
mod key_data;
mod keywrap;
mod prf;
#[path = "auth/psk.rs"]
mod psk;
pub mod rsna;

pub(crate) struct Supplicant {
    esssa: EssSa,
    // Retain the network binding after discarding the association PMK.
    pub ssid: Option<Ssid>,
}

/// Exact AP elements from the selected BSS, including their ID and length.
pub struct ProtectionInfo {
    pub ie: [u8; 257],
    pub xe: [u8; 18],
}

impl ProtectionInfo {
    fn ie(&self) -> &[u8] {
        &self.ie[..usize::from(self.ie[1]) + 2]
    }

    fn rsnxe(&self) -> Option<&[u8]> {
        (self.xe[0] == crate::ie::RSNXE).then(|| &self.xe[..usize::from(self.xe[1]) + 2])
    }
}

impl Supplicant {
    /// WPA personal supplicant which supports 4-Way- and Group-Key Handshakes.
    pub fn new_wpa_personal(association: Association) -> Self {
        let Association {
            mode: s_protection,
            station: s_addr,
            ap: a_addr,
            pmk,
            protection: a_protection,
            negotiated_protection,
        } = association;
        let cfg = fourway::Config {
            s_addr,
            s_protection,
            a_addr,
            a_protection,
            protection: negotiated_protection,
        };
        let esssa = EssSa::new(fourway::Fourway::new(cfg, pmk.key));
        Supplicant { esssa, ssid: pmk.ssid }
    }

    pub fn config(&self) -> &fourway::Config {
        &self.esssa.ptksa.cfg
    }

    pub fn is_established(&self) -> bool {
        self.esssa.is_established()
    }

    pub fn pending(&self) -> Option<Action<'_>> {
        match self.esssa.pending()? {
            Command::Tx(frame) => Some(Action::Transmit(frame)),
            Command::Key(key) => Some(Action::Install(key)),
        }
    }

    pub fn validate_for_queue<B: SplitByteSlice>(
        &self,
        frame: eapol::KeyFrameRx<B>,
    ) -> Result<(), Error> {
        self.esssa.validate_for_queue(frame)
    }

    pub fn on_eapol_frame<B: SplitByteSlice>(
        &mut self,
        frame: eapol::KeyFrameRx<B>,
        source: &mut impl NonceSource,
    ) -> Result<Disposition, Failure> {
        match self.esssa.on_eapol_frame(frame, source) {
            Ok(()) => Ok(Disposition::Accepted),
            Err(Error::Recovery(reason)) => Err(reason),
            Err(Error::InvalidKeyDataProtection) => Err(Failure::ProtectionMismatch),
            // Structural errors, unexpected messages, replayed counters and
            // unverifiable key data leave the current handshake in progress.
            Err(_) => Ok(Disposition::Discarded),
        }
    }

    pub fn on_eapol_conf(&mut self, result: Submission) -> Result<(), Failure> {
        self.esssa.on_eapol_conf(result)
    }

    pub fn on_rsna_retransmission_timeout(&mut self) -> bool {
        self.esssa.on_rsna_retransmission_timeout()
    }

    pub fn can_report_michael_mic_failure(&self) -> bool {
        self.esssa.pairwise_submitted && self.config().s_protection.cipher() == Cipher::Tkip
    }

    pub fn on_michael_mic_failure(&mut self, kind: KeyType) -> Result<(), Failure> {
        self.esssa.on_michael_mic_failure(kind)
    }
}

#[derive(Debug, Error)]
#[expect(
    clippy::enum_variant_names,
    reason = "Keep f33's error variants searchable by their upstream names"
)]
pub enum Error {
    #[error(transparent)]
    Recovery(#[from] crate::Failure),
    #[error("unsupported PRF bit size {}", _0)]
    InvalidBitSize(usize),
    #[error("error deriving PTK; invalid PMK")]
    PtkHierarchyInvalidPmkError,
    #[error("error deriving PTK; unsupported AKM suite")]
    PtkHierarchyUnsupportedAkmError,
    #[error("error deriving PTK; unsupported cipher suite")]
    PtkHierarchyUnsupportedCipherError,
    #[error("error deriving GTK; unsupported cipher suite")]
    GtkHierarchyUnsupportedCipherError,
    #[error("invalid key data")]
    InvalidKeyDataContent,
    #[error("invalid key data length; doesn't match with key data")]
    InvalidKeyDataLength,
    #[error("invalid key data; expected negotiated protection")]
    InvalidKeyDataProtection,
    #[error("unexpected message: {:?}", _0)]
    UnexpectedHandshakeMessage(HandshakeMessageNumber),
    #[error("invalid install bit value; message: {:?}", _0)]
    InvalidInstallBitValue(HandshakeMessageNumber),
    #[error("invalid key_ack bit value; message: {:?}", _0)]
    InvalidKeyAckBitValue(HandshakeMessageNumber),
    #[error("invalid key_mic bit value; message: {:?}", _0)]
    InvalidKeyMicBitValue(HandshakeMessageNumber),
    #[error("invalid secure bit value; message: {:?}", _0)]
    InvalidSecureBitValue(HandshakeMessageNumber),
    #[error("invalid encrypted_key_data bit value")]
    InvalidEncryptedKeyDataBitValue(HandshakeMessageNumber),
    #[error("invalid Nonce; expected to be non-zero")]
    InvalidNonce(HandshakeMessageNumber),
    #[error("invalid RSC; expected to be zero")]
    InvalidRsc(HandshakeMessageNumber),
    #[error("invalid key data; must not be zero")]
    EmptyKeyData(HandshakeMessageNumber),
    #[error("invalid IV; EAPOL protocol version: {:?}; message: {:?}", _0, _1)]
    InvalidIv(eapol::ProtocolVersion, HandshakeMessageNumber),
    #[error("unexpected Key Descriptor Type {:?}; expected {:?}", _0, _1)]
    InvalidKeyDescriptor(eapol::KeyDescriptor, eapol::KeyDescriptor),
    #[error("unsupported Key Descriptor Version: {:?}", _0)]
    UnsupportedKeyDescriptorVersion(u16),
    #[error("error, install bit set for Group-/SMK-Handshake")]
    InvalidInstallBitGroupSmkHandshake,
    #[error("error, Authenticator set request bit")]
    InvalidRequestBitAuthenticator,
    #[error("error, Authenticator set error bit")]
    InvalidErrorBitAuthenticator,
    #[error("encrypted_key_data bit requires MIC bit to be set")]
    InvalidMicBitForEncryptedKeyData,
    #[error("invalid key length {:?}; expected {:?}", _0, _1)]
    InvalidKeyLength(usize, usize),
    #[error("unsupported cipher suite")]
    UnsupportedCipherSuite,
    #[error("unsupported AKM suite")]
    UnsupportedAkmSuite,
    #[error("invalid MIC size")]
    InvalidMicSize,
    #[error("invalid MIC")]
    InvalidMic,
    #[error("cannot validate MIC; PTK not yet derived")]
    UnexpectedMic,
    #[error("invalid key replay counter {:?}; expected counter to be > {:?}", _0, _1)]
    InvalidKeyReplayCounter(u64, u64),
    #[error("error, SMK-Handshake is not supported")]
    SmkHandshakeNotSupported,
    #[error("unknown integrity algorithm for negotiated protection")]
    UnknownIntegrityAlgorithm,
    #[error("unknown keywrap algorithm for negotiated protection")]
    UnknownKeywrapAlgorithm,
    #[error("eapol error, {}", _0)]
    EapolError(#[from] eapol::Error),
    #[error("error, {}", _0)]
    GenericError(&'static str),
}

macro_rules! rsn_ensure {
    ($cond:expr, $err:literal) => {
        if !$cond {
            return Err(Error::GenericError($err));
        }
    };
    ($cond:expr, $err:expr $(,)?) => {
        if !$cond {
            return Err($err);
        }
    };
}

pub(crate) use rsn_ensure;
