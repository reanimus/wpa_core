// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

pub mod psk;

use crate::key::Pmk;
#[cfg(feature = "wpa3")]
use {
    crate::wlan_fcg_crypto::sae::{self, PweMethod, SaeHandshake, frame},
    crate::{NonceSource, SaeStatus, SaeTimeout, SaeUpdates},
    zeroize::Zeroizing,
};

#[cfg(feature = "wpa3")]
type MacAddr = [u8; 6];

#[cfg(feature = "wpa3")]
#[derive(Debug, thiserror::Error)]
pub(crate) enum AuthError {
    #[error("unexpected SAE event for this authentication method")]
    UnexpectedSaeEvent,
}

#[cfg(feature = "wpa3")]
pub struct SaeData {
    peer: MacAddr,
    pmk: Option<sae::Key>,
    handshake: sae::SaeHandshakeImpl,
    pwe_method: PweMethod,
    status: SaeStatus,
    retransmit_timeout_id: u64,
    timeout: Option<SaeTimeout>,
}

// Authentication ends at the PMK handoff. Keep the software exchange inline
// during SAE only. An established association never retains a second PMK.
#[cfg_attr(feature = "wpa3", expect(clippy::large_enum_variant, reason = "allocation-free SAE"))]
pub(crate) enum Method {
    Psk(Option<psk::Psk>),
    #[cfg(feature = "wpa3")]
    Sae(SaeData),
    #[cfg(feature = "wpa3")]
    /// SAE handled in the driver/firmware, so the PMK will just eventually arrive.
    DriverSae(Option<sae::Key>),
}

impl Method {
    /// Move the one available key into the pairwise exchange.
    pub fn take_pmk(&mut self) -> Option<Pmk> {
        match self {
            Method::Psk(psk) => psk.take().map(Pmk::from_pmk),
            #[cfg(feature = "wpa3")]
            Method::Sae(sae_data) => {
                let key = sae_data.pmk.take()?;
                sae_data.timeout = None;
                Some(Pmk::from_sae(key.pmk, key.pmkid))
            }
            #[cfg(feature = "wpa3")]
            Method::DriverSae(key) => key.take().map(|key| Pmk::from_sae(key.pmk, key.pmkid)),
        }
    }
}

#[cfg(feature = "wpa3")]
impl Method {
    pub fn new_sae(
        station: MacAddr,
        peer: MacAddr,
        ssid: &[u8],
        password: &[u8],
        pwe_method: PweMethod,
        source: &mut impl NonceSource,
    ) -> Result<Self, sae::AuthError> {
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
        Ok(Method::Sae(SaeData {
            peer,
            pmk: None,
            handshake,
            pwe_method,
            status: SaeStatus::Authenticating,
            retransmit_timeout_id: 0,
            timeout: None,
        }))
    }

    /// Currently only used so that an SAE handshake managed in firmware can send
    /// the PMK upward.
    pub fn on_pmk_available(&mut self, pmk: &[u8; 32], pmkid: &[u8; 16]) -> Result<(), AuthError> {
        match self {
            Method::DriverSae(key) if key.is_none() => {
                key.replace(sae::Key { pmk: Zeroizing::new(*pmk), pmkid: *pmkid });
                Ok(())
            }
            _ => Err(AuthError::UnexpectedSaeEvent),
        }
    }

    pub fn on_sae_handshake_ind(
        &mut self,
        assoc_update_sink: &mut SaeUpdates,
    ) -> Result<(), AuthError> {
        match self {
            Method::Sae(sae_data) => {
                let mut sae_update_sink = sae::SaeUpdateSink::default();
                sae_data.handshake.initiate_sae(&mut sae_update_sink);
                process_sae_updates(sae_data, assoc_update_sink, &mut sae_update_sink);
                Ok(())
            }
            _ => Err(AuthError::UnexpectedSaeEvent),
        }
    }

    pub fn on_sae_frame_rx(
        &mut self,
        assoc_update_sink: &mut SaeUpdates,
        peer: MacAddr,
        frame_rx: sae::AuthFrameRx<'_>,
    ) -> Result<(), AuthError> {
        let Method::Sae(sae_data) = self else { return Err(AuthError::UnexpectedSaeEvent) };
        let mut sae_update_sink = sae::SaeUpdateSink::default();
        if peer == sae_data.peer {
            match (frame_rx.seq, frame_rx.status_code) {
                (1, frame::SUCCESS) if sae_data.pwe_method != PweMethod::Loop => (),
                (1, frame::SAE_HASH_TO_ELEMENT) if sae_data.pwe_method != PweMethod::Direct => (),
                (
                    1,
                    frame::SUCCESS
                    | frame::SAE_HASH_TO_ELEMENT
                    | frame::ANTI_CLOGGING_TOKEN_REQUIRED,
                )
                | (2, frame::SUCCESS) => {
                    sae_data.handshake.handle_frame(&mut sae_update_sink, &frame_rx);
                }
                (1 | 2, status) if sae_data.status == SaeStatus::Authenticating => {
                    sae_data
                        .handshake
                        .reject(&mut sae_update_sink, sae::RejectReason::PeerRejected(status));
                }
                _ => (),
            }
        }
        process_sae_updates(sae_data, assoc_update_sink, &mut sae_update_sink);
        Ok(())
    }

    pub fn on_sae_timeout(
        &mut self,
        assoc_update_sink: &mut SaeUpdates,
        event: SaeTimeout,
    ) -> Result<(), AuthError> {
        match self {
            Method::Sae(sae_data) => {
                let mut sae_update_sink = sae::SaeUpdateSink::default();
                if sae_data.timeout == Some(event) {
                    sae_data.timeout = None;
                    sae_data.handshake.handle_timeout(&mut sae_update_sink, event.kind);
                }
                process_sae_updates(sae_data, assoc_update_sink, &mut sae_update_sink);
                Ok(())
            }
            _ => Err(AuthError::UnexpectedSaeEvent),
        }
    }
}

// The driver request or roam ID already identifies the pending method.
// Materialize it only for its one callback, then move the PMK into the
// PTKSA. No SAE handshake or second key copy stays in an established link.
#[cfg(feature = "wpa3")]
pub(crate) fn driver_pmk(pmk: &[u8; 32], pmkid: &[u8; 16]) -> Pmk {
    let mut auth_method = Method::DriverSae(None);
    auth_method.on_pmk_available(pmk, pmkid).expect("fresh driver SAE request");
    auth_method.take_pmk().expect("driver supplied a PMK")
}

#[cfg(feature = "wpa3")]
fn process_sae_updates(
    sae_data: &mut SaeData,
    assoc_update_sink: &mut SaeUpdates,
    sae_update_sink: &mut sae::SaeUpdateSink,
) {
    // Drain in order without moving the entire inline frame buffer.
    for sae_update in sae_update_sink.drain(..) {
        match sae_update {
            sae::SaeUpdate::SendFrame(frame) => assoc_update_sink.frames.push(frame),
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
    assoc_update_sink.status = sae_data.status;
    assoc_update_sink.timeout = sae_data.timeout;
}

#[cfg(all(test, feature = "wpa3"))]
mod test {
    use super::*;
    use assert_matches::assert_matches;

    fn assert_rejects_sme_sae_calls(auth: &mut Method) {
        let mut sink = SaeUpdates::new();
        assert_matches!(auth.on_sae_handshake_ind(&mut sink), Err(AuthError::UnexpectedSaeEvent));
        let frame = sae::AuthFrameRx { seq: 1, status_code: frame::SUCCESS, body: &[0; 10] };
        assert_matches!(
            auth.on_sae_frame_rx(&mut sink, [0xaa; 6], frame),
            Err(AuthError::UnexpectedSaeEvent)
        );
        let timeout = SaeTimeout { exchange: [0; 16], id: 0, kind: sae::Timeout::Retransmission };
        assert_matches!(
            auth.on_sae_timeout(&mut sink, timeout),
            Err(AuthError::UnexpectedSaeEvent)
        );
        assert_matches!(sink.frames(), []);
        assert!(sink.timeout.is_none());
    }

    #[test]
    fn psk_rejects_sae() {
        let mut auth = Method::Psk(Some(Zeroizing::new([8; 32])));
        assert_rejects_sme_sae_calls(&mut auth);
        assert_matches!(
            auth.on_pmk_available(&[1; 32], &[2; 16]),
            Err(AuthError::UnexpectedSaeEvent)
        );
        let key = auth.take_pmk().unwrap();
        assert_eq!(*key.pmk, [8; 32]);
        assert_eq!(key.pmkid, None);
        assert!(auth.take_pmk().is_none());
    }

    #[test]
    fn sae_handles_current_timeouts() {
        let mut value = 0u8;
        let mut source = |nonce: &mut [u8; 32]| {
            value += 1;
            nonce.fill(value);
            Ok(())
        };
        let mut sae =
            Method::new_sae([2; 6], [4; 6], b"test", b"password", PweMethod::Loop, &mut source)
                .unwrap();
        assert_matches!(
            sae.on_pmk_available(&[0xcc; 32], &[0xdd; 16]),
            Err(AuthError::UnexpectedSaeEvent)
        );
        assert!(sae.take_pmk().is_none());

        let mut commit = SaeUpdates::new();
        sae.on_sae_handshake_ind(&mut commit).unwrap();
        let event_id = commit.timeout.unwrap();
        let mut retry = SaeUpdates::new();
        sae.on_sae_timeout(&mut retry, event_id).expect("SAE handshake should accept timeout");
        assert_eq!(retry.frames().len(), 1);
        assert_eq!(retry.frames()[0].body(), commit.frames()[0].body());
        assert_ne!(retry.timeout, Some(event_id));

        // Don't handle the same timeout twice.
        let mut stale = SaeUpdates::new();
        sae.on_sae_timeout(&mut stale, event_id).unwrap();
        assert_matches!(stale.frames(), []);
        assert_eq!(stale.timeout, retry.timeout);

        // Don't handle a cancelled timeout.
        let reject = sae::AuthFrameRx { seq: 1, status_code: 1, body: &[] };
        let mut rejected = SaeUpdates::new();
        sae.on_sae_frame_rx(&mut rejected, [4; 6], reject).unwrap();
        assert_matches!(rejected.status, SaeStatus::Rejected(_));
        assert!(rejected.timeout.is_none());
        let mut stale = SaeUpdates::new();
        sae.on_sae_timeout(&mut stale, retry.timeout.unwrap()).unwrap();
        assert_matches!(stale.frames(), []);
        assert_eq!(stale.status, rejected.status);
        assert!(sae.take_pmk().is_none());
    }

    #[test]
    fn driver_sae_rejects_sme_sae_calls() {
        assert_rejects_sme_sae_calls(&mut Method::DriverSae(None));
    }

    #[test]
    fn driver_sae_handles_pmk() {
        let mut auth = Method::DriverSae(None);
        auth.on_pmk_available(&[0xcc; 32], &[0xdd; 16])
            .expect("Driver SAE should handle on_pmk_available");
        assert_matches!(
            auth.on_pmk_available(&[0; 32], &[0; 16]),
            Err(AuthError::UnexpectedSaeEvent)
        );
        let pmk = auth.take_pmk().expect("missing driver PMK");
        assert_eq!(*pmk.pmk, [0xcc; 32]);
        assert_eq!(pmk.pmkid, Some([0xdd; 16]));
        assert!(auth.take_pmk().is_none());
    }
}
