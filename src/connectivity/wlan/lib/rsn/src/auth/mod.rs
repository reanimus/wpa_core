// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::key::pmk::Ssid;
use crate::protection::SecurityContext;
use crate::rsna::esssa::Ptksa;
use crate::wlan_fcg_crypto::sae::{self, AuthError, PweMethod, SaeHandshake, Timeout, frame};
use crate::{Association, ConfigError, Mode, NonceSource, Pmk};
use arrayvec::ArrayVec;
use zeroize::Zeroizing;

type MacAddr = [u8; 6];

/// State of the SAE authentication exchange, before association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeStatus {
    /// Waiting for a valid commit or confirm.
    Authenticating,
    /// Peer confirmation verified. The one-use association can be taken.
    Accepted,
    /// Discard this attempt. Starting another requires fresh randomness.
    Rejected(sae::RejectReason),
}

/// Opaque timer token for a single SAE exchange. Retain it until the
/// corresponding timer fires or a new token replaces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaeTimeout {
    exchange: [u8; 16],
    id: u64,
    kind: Timeout,
}

impl SaeTimeout {
    /// The caller sets the duration for this type of timer.
    #[must_use]
    pub fn kind(self) -> Timeout {
        self.kind
    }
}

/// Result of one SAE input. Transmit the frames in order and update the timer.
#[must_use]
pub struct SaeUpdates {
    frames: ArrayVec<sae::AuthFrameTx, 2>,
    /// Authentication state after handling the input.
    pub status: SaeStatus,
    /// Currently armed timer. Start it only when the token changes. An
    /// unchanged token retains its original deadline. None cancels it.
    pub timeout: Option<SaeTimeout>,
}

impl SaeUpdates {
    /// Up to two authentication frames in transmission order.
    #[must_use]
    pub fn frames(&self) -> &[sae::AuthFrameTx] {
        &self.frames
    }
}

fn sae_association(
    mode: Mode,
    station: MacAddr,
    peer: MacAddr,
    ssid: &[u8],
    ap_ie: &[u8],
    rsnxe: Option<&[u8]>,
    caching: PmksaCaching,
) -> Result<Association, ConfigError> {
    let pmksa_caching_supported = caching == PmksaCaching::Enabled;
    let cfg = SecurityContext { mode, ie: ap_ie, rsnxe }.prepare(
        station,
        peer,
        pmksa_caching_supported,
    )?;
    Ok(Association { ptksa: Ptksa::Uninitialized { cfg }, ssid: Some(Ssid::new(ssid)?) })
}

/// How the driver signals PMKSA caching in its SAE association request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PmksaCaching {
    /// Omit the PMKID from the station RSNE. Still check it if present in M1.
    #[default]
    Disabled,
    /// Include the driver's PMKID in the station RSNE and in message 2.
    Enabled,
}

/// One WPA3 connection or roam authenticated by a trusted driver or firmware.
///
/// The driver performs SAE or selects a valid PMKSA from its own cache.
/// Keep this object with the corresponding request and drop it on cancellation,
/// failure, timeout or a change of target.
///
/// Only [`Sae`](crate::Sae) handles SAE frames and timers. The type system rejects
/// mixing the two methods.
///
/// ```compile_fail,E0599
/// fn driver_sae_rejects_sme_sae_calls(request: &mut wpa_core::DriverSae) {
///     request.initiate_sae();
/// }
/// ```
pub struct DriverSae {
    pub(crate) association: Association,
}

impl DriverSae {
    /// Validate the target's complete RSNE and optional RSNXE before offloading SAE.
    ///
    /// Select [`PmksaCaching::Enabled`] only when the association request will
    /// carry the PMKID returned by this driver.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] for invalid addresses, an SSID outside 1–32 bytes,
    /// malformed elements or an AP incompatible with WPA3 and required PMF.
    pub fn new(
        station: MacAddr,
        peer: MacAddr,
        ssid: &[u8],
        ap_ie: &[u8],
        rsnxe: Option<&[u8]>,
        caching: PmksaCaching,
    ) -> Result<Self, ConfigError> {
        let mode = Mode::Wpa3(PweMethod::from_rsnxe(rsnxe));
        let association = sae_association(mode, station, peer, ssid, ap_ie, rsnxe, caching)?;
        Ok(Self { association })
    }

    /// Selected SAE mode. [`Mode::station_ies`] gives the base elements before
    /// any PMKID insertion by firmware.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.association.ptksa.config().s_protection
    }

    /// Complete this request with the driver's SAE PMK and PMKID.
    ///
    /// Accept only the result for this request's station, peer, network and
    /// credential. The driver owns cache expiry and invalidation. The core
    /// wipes its PMK copy after accepting M3 or discarding the association.
    /// Use [`Association::station_ies`] for the final on-air elements.
    #[must_use]
    pub fn on_pmk_available(mut self, pmk: &[u8; 32], pmkid: &[u8; 16]) -> Association {
        self.association.ptksa.initialize(driver_pmk(pmk, pmkid));
        self.association
    }
}

// f33 Method::DriverSae emits one Key::Pmk. Move that single result
// directly into the PTKSA instead of keeping a second copy in the method.
pub(super) fn driver_pmk(pmk: &[u8; 32], pmkid: &[u8; 16]) -> Pmk {
    Pmk::from_sae(Zeroizing::new(*pmk), *pmkid)
}

/// One group 19 SAE exchange, bound to the station, BSSID, SSID and AP elements.
///
/// Start with [`Self::initiate_sae`], or pass the peer's first commit to
/// [`Self::handle_frame`]. For each update, send the frames and honor the
/// timer token. Apply an overall authentication deadline in the caller.
/// Drop this object if transmission fails, the target changes or the attempt
/// is cancelled. Never automatically fall back to PSK on failure.
pub struct SaeData {
    peer: MacAddr,
    pmk: Option<sae::Key>,
    handshake: sae::SaeHandshakeImpl,
    target: Option<Association>,
    pwe_method: PweMethod,
    status: SaeStatus,
    retransmit_timeout_id: u64,
    timeout: Option<SaeTimeout>,
}

impl SaeData {
    /// Prepare SAE using the complete AP RSNE and optional RSNXE. Select
    /// hash-to-element when advertised, otherwise hunting and pecking.
    /// The password is borrowed only during this call. Supply a CSPRNG
    /// capable of independent draws for the private value and mask.
    ///
    /// # Errors
    ///
    /// Rejects incompatible or malformed AP elements, invalid addresses,
    /// SSIDs outside 1–32 bytes, passwords outside 1–63 bytes, entropy
    /// failures and failure to produce a password element.
    pub fn new(
        station: MacAddr,
        peer: MacAddr,
        ssid: &[u8],
        password: &[u8],
        ap_ie: &[u8],
        rsnxe: Option<&[u8]>,
        source: &mut impl NonceSource,
    ) -> Result<Self, AuthError> {
        let pwe_method = PweMethod::from_rsnxe(rsnxe);
        let mode = Mode::Wpa3(pwe_method);
        let target =
            sae_association(mode, station, peer, ssid, ap_ie, rsnxe, PmksaCaching::Disabled)?;
        let handshake = sae::new_sae_handshake(
            sae::SaeParameters {
                pwe_method,
                ssid,
                password,
                password_id: None,
                sta_a_mac: station,
                sta_b_mac: peer,
            },
            source,
        )?;
        Ok(Self {
            peer,
            pmk: None,
            handshake,
            target: Some(target),
            pwe_method,
            status: SaeStatus::Authenticating,
            retransmit_timeout_id: 0,
            timeout: None,
        })
    }

    /// Use [`Mode::station_ies`] on this mode when requesting association.
    #[must_use]
    pub fn mode(&self) -> Mode {
        Mode::Wpa3(self.pwe_method)
    }

    /// Send the station's first Commit. Further calls have no effect.
    pub fn initiate_sae(&mut self) -> SaeUpdates {
        let mut sae_update_sink = sae::SaeUpdateSink::default();
        self.handshake.initiate_sae(&mut sae_update_sink);
        process_sae_updates(self, sae_update_sink)
    }

    /// Handle an algorithm 3 authentication frame addressed to the station.
    /// Frames from other peers and malformed frames are ignored.
    pub fn handle_frame(&mut self, peer: MacAddr, frame_rx: sae::AuthFrameRx<'_>) -> SaeUpdates {
        let mut sae_update_sink = sae::SaeUpdateSink::default();
        if peer == self.peer {
            match (frame_rx.seq, frame_rx.status_code) {
                (1, frame::SUCCESS) if self.pwe_method != PweMethod::Loop => (),
                (1, frame::SAE_HASH_TO_ELEMENT) if self.pwe_method != PweMethod::Direct => (),
                (
                    1,
                    frame::SUCCESS
                    | frame::SAE_HASH_TO_ELEMENT
                    | frame::ANTI_CLOGGING_TOKEN_REQUIRED,
                )
                | (2, frame::SUCCESS) => {
                    self.handshake.handle_frame(&mut sae_update_sink, &frame_rx)
                }
                (1 | 2, status) if self.status == SaeStatus::Authenticating => {
                    self.handshake
                        .reject(&mut sae_update_sink, sae::RejectReason::PeerRejected(status));
                }
                _ => (),
            }
        }
        process_sae_updates(self, sae_update_sink)
    }

    /// Deliver the current timer when due. Stale or cancelled tokens are ignored.
    pub fn handle_timeout(&mut self, event: SaeTimeout) -> SaeUpdates {
        let mut sae_update_sink = sae::SaeUpdateSink::default();
        if self.timeout == Some(event) {
            self.timeout = None;
            self.handshake.handle_timeout(&mut sae_update_sink, event.kind);
        }
        process_sae_updates(self, sae_update_sink)
    }

    /// Transfer the verified PMK and PMKID into one association with the
    /// selected peer. Returns None before success, after expiry or on reuse.
    /// Cancel the SAE timer when taking the association. Discard the exchange
    /// once associated. A different BSSID needs a fresh exchange.
    #[must_use]
    pub fn take_association(&mut self) -> Option<Association> {
        let key = self.pmk.take()?;
        let mut target = self.target.take()?;
        self.timeout = None;
        target.ptksa.initialize(Pmk::from_sae(key.pmk, key.pmkid));
        Some(target)
    }
}

fn process_sae_updates(sae_data: &mut SaeData, sae_update_sink: sae::SaeUpdateSink) -> SaeUpdates {
    let mut frames = ArrayVec::new();
    for sae_update in sae_update_sink {
        match sae_update {
            sae::SaeUpdate::SendFrame(frame) => frames.push(frame),
            sae::SaeUpdate::Success(key) => {
                sae_data.pmk = Some(key);
                sae_data.status = SaeStatus::Accepted;
            }
            sae::SaeUpdate::Reject(reason) => {
                sae_data.pmk = None;
                sae_data.timeout = None;
                sae_data.status = SaeStatus::Rejected(reason);
            }
            sae::SaeUpdate::ResetTimeout(timer) => {
                // The SAE sync limit bounds the total number of resets per attempt.
                sae_data.retransmit_timeout_id += 1;
                sae_data.timeout = Some(SaeTimeout {
                    exchange: sae_data.handshake.exchange_id(),
                    id: sae_data.retransmit_timeout_id,
                    kind: timer,
                });
            }
            sae::SaeUpdate::CancelTimeout(timer) => {
                if sae_data.timeout.is_some_and(|active| active.kind == timer) {
                    sae_data.timeout = None;
                }
            }
        }
    }
    SaeUpdates { frames, status: sae_data.status, timeout: sae_data.timeout }
}

#[cfg(test)]
mod test {
    use super::*;
    #[test]
    fn driver_sae_handles_pmk() {
        let pmk = driver_pmk(&[0xcc; 32], &[0xdd; 16]);
        assert_eq!(*pmk.pmk, [0xcc; 32]);
        assert_eq!(pmk.pmkid, Some([0xdd; 16]));
    }
}
