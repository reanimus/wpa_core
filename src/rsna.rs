// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// PSK-only coordinator adapted from wlan-rsn rsna/esssa.rs.
use crate::eapol::{KeyFrameBuf, KeyFrameRx, MAX_EAPOL_LEN};
use crate::handshake::{Exchange, Update};
use crate::{Association, Cipher, InstallKey, KeyType};
use alloc::collections::VecDeque;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Absolute authentication budget, including reassociation during a roam.
/// Neither reassociation confirmation nor retries extend it.
pub const AUTH_TIMEOUT_MS: u64 = 6000;
/// Maximum wait for a driver action to be confirmed, in milliseconds.
pub const CONFIRM_TIMEOUT_MS: u64 = 1000;
/// Delay in milliseconds from M2 confirmation to the next retry.
pub const RETRY_MS: u64 = 1000;
/// Association hold in milliseconds from the last applicable TKIP failure.
pub const MIC_HOLD_MS: u64 = 60_000;
/// Maximum number of EAPOL frames deferred during reassociation or driver work.
pub const RX_CAPACITY: usize = 4;
// f33 EssSa::push_updates counts the original M2 as attempt one.
const MAX_KEY_FRAME_ATTEMPTS: u8 = 3;

/// The platform could not supply a fresh nonce.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("could not generate a fresh nonce")]
pub struct EntropyError;

/// A platform CSPRNG. Fill the entire nonce with fresh random bytes or fail.
/// No clock, MAC address or deterministic fallback is used.
pub trait NonceSource {
    /// Fill every byte of the station nonce with fresh randomness.
    ///
    /// # Errors
    ///
    /// Return [`EntropyError`] if the source cannot fill the entire buffer.
    fn fill_nonce(&mut self, nonce: &mut [u8; 32]) -> Result<(), EntropyError>;
}

impl<F: FnMut(&mut [u8; 32]) -> Result<(), EntropyError>> NonceSource for F {
    fn fill_nonce(&mut self, nonce: &mut [u8; 32]) -> Result<(), EntropyError> {
        self(nonce)
    }
}

/// Identifies one association within a single [`Supplicant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AssociationId(u64);

/// Identifies one driver request for [`Supplicant::confirm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ActionId {
    association: AssociationId,
    sequence: u64,
}

/// A borrowed request. Only one request may be in flight.
pub enum Action<'a> {
    /// Submit the complete EAPOL PDU to the associated peer.
    Transmit(&'a [u8]),
    /// Install the key and perform any required driver synchronization.
    Install(&'a InstallKey),
}

/// Report actual submission, including any required driver synchronization.
/// A local enqueue alone is insufficient. No over-air ACK is assumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submission {
    /// The driver completed the requested operation.
    Submitted,
    /// The operation failed and the link must be torn down.
    Failed,
}

/// How [`Supplicant::receive`] handled a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// The frame was ignored without advancing the handshake.
    Discarded,
    /// The frame was copied for later processing. Authentication is still pending.
    Queued,
    /// The frame produced new work for [`Supplicant::pending`].
    Accepted,
}

/// Backported from Fuchsia 500aa049525. A report still needs TX confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MichaelMicFailureOutcome {
    /// A signed report was queued for transmission.
    Reported,
    /// No applicable TKIP key was installed or a report was already pending.
    Ignored,
}

/// Protocol state. Use [`Supplicant::ready`] to gate ordinary traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// No association is active.
    Idle,
    /// Awaiting [`Supplicant::confirm_roam`]. Early EAPOL is queued.
    Roaming,
    /// Waiting for the initial key exchanges to finish.
    Authenticating,
    /// The protocol has the required keys. Check [`Supplicant::ready`] separately.
    Established,
    /// A signed TKIP failure report is pending.
    ReportingMicFailure,
    /// The session ended with the indicated failure.
    Failed(Failure),
}

/// The association is invalid. Close the data path, clear driver keys and
/// unwind the link before another attempt.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Failure {
    /// The nonce source failed or returned an unusable station nonce.
    #[error("could not obtain a valid SNonce")]
    Entropy,
    /// Authenticated security elements differ from the AP advertisement.
    #[error("authenticated AP security parameters changed")]
    ProtectionMismatch,
    /// The driver reported reassociation with a different BSSID.
    #[error("reassociated with an unexpected BSSID")]
    UnexpectedBssid,
    /// A fresh M1 arrived after pairwise key installation.
    #[error("pairwise rekeying is unsupported")]
    PairwiseRekey,
    /// Another distinct GTK would exceed the installation history.
    #[error("no space left in GTK history")]
    HistoryFull,
    /// No room remains for another deferred frame.
    #[error("deferred receive queue full")]
    RxQueueFull,
    /// The driver failed to submit an EAPOL frame.
    #[error("failed to submit EAPOL frame")]
    Transmit,
    /// The driver failed to install a key.
    #[error("failed to install key")]
    KeyInstallation,
    /// The overall deadline expired before authorization.
    #[error("authentication timed out")]
    AuthenticationTimeout,
    /// An outstanding driver operation reached its deadline.
    #[error("driver confirmation timed out")]
    ConfirmationTimeout,
    /// A new identifier or report counter would wrap.
    #[error("protocol counter exhausted")]
    CounterExhausted,
    /// An event used a timestamp older than the previous one.
    #[error("monotonic clock went backwards")]
    ClockWentBack,
    /// The signed TKIP failure report was submitted and the link must close.
    #[error("reported a Michael MIC failure")]
    MichaelMicFailure,
}

/// An operation failed. Only [`Self::Recovery`] invalidates the association.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The deferred receive queue could not be reserved.
    #[error("could not reserve the receive queue")]
    Allocation,
    /// An association is already active.
    #[error("association already active")]
    AlreadyAssociated,
    /// Roaming requires a ready link with no outstanding driver work.
    #[error("link is not ready to roam")]
    NotReady,
    /// Both PMKs must be bound to the same SSID. The station and negotiated
    /// mode must remain unchanged and the new BSSID must differ.
    #[error("incompatible roam target")]
    InvalidRoamTarget,
    /// The event does not match the current association or pending operation.
    #[error("stale association or action event")]
    StaleEvent,
    /// TKIP countermeasures block association until this clock time in milliseconds.
    #[error("association on hold until {0} ms")]
    HoldUntil(u64),
    /// The supplicant discarded its session. Clear driver keys and unwind the link.
    #[error("association invalidated, recovery required")]
    Recovery(#[source] Failure),
}

struct Packet {
    bytes: Zeroizing<[u8; MAX_EAPOL_LEN]>,
    len: usize,
}

enum Command {
    Tx(KeyFrameBuf),
    Key(InstallKey),
}

struct Retry {
    frame: KeyFrameBuf,
    attempts: u8,
    since: u64,
}

#[derive(PartialEq, Eq)]
enum Phase {
    Roaming,
    Authenticating,
    Authorized,
}

struct Session {
    id: AssociationId,
    exchange: Exchange,
    started: u64,
    phase: Phase,
    pairwise_submitted: bool,
    reporting: bool,
    sequence: u64,
    pending_since: u64,
    commands: [Option<Command>; 3],
    retry: Option<Retry>,
}

impl Session {
    fn pending(&self) -> Option<(ActionId, Action<'_>)> {
        let action = match self.commands[0].as_ref()? {
            Command::Tx(frame) => Action::Transmit(frame.as_bytes()),
            Command::Key(key) => Action::Install(key),
        };
        Some((
            ActionId {
                association: self.id,
                sequence: self.sequence,
            },
            action,
        ))
    }

    fn process(
        &mut self,
        frame: &KeyFrameRx<'_>,
        source: &mut impl NonceSource,
        now: u64,
    ) -> Result<Disposition, Failure> {
        debug_assert!(self.commands[0].is_none());
        let Some(update) = self.exchange.on_eapol_key_frame(frame, source)? else {
            return Ok(Disposition::Discarded);
        };
        self.retry = None;
        self.pending_since = now;
        // All actions for one input fit statically. M4 precedes pairwise
        // installation. Renewals install the GTK before the group response.
        self.commands = match update {
            Update::Message2(frame) => {
                self.retry = Some(Retry {
                    frame: frame.clone(),
                    attempts: 1,
                    since: now,
                });
                [Some(Command::Tx(frame)), None, None]
            }
            Update::Message4 {
                reply,
                pairwise,
                group,
            } => [
                Some(Command::Tx(reply)),
                pairwise.map(Command::Key),
                group.map(Command::Key),
            ],
            Update::Group {
                reply,
                key: Some(key),
            } => [Some(Command::Key(key)), Some(Command::Tx(reply)), None],
            Update::Group { reply, key: None } => [Some(Command::Tx(reply)), None, None],
        };
        Ok(Disposition::Accepted)
    }

    fn confirm(&mut self, result: Submission, now: u64) -> Result<(), Failure> {
        let current = self.commands[0].as_ref().expect("action token checked");
        if result == Submission::Failed {
            return Err(match current {
                Command::Key(_) => Failure::KeyInstallation,
                Command::Tx(_) => Failure::Transmit,
            });
        }
        if let Command::Key(key) = current
            && key.kind == KeyType::Pairwise
        {
            self.pairwise_submitted = true;
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Failure::CounterExhausted)?;
        // Drop the completed command in place so its buffer is scrubbed
        // before advancing the queue.
        self.commands[0] = None;
        self.commands.rotate_left(1);
        self.pending_since = now;
        if let Some(retry) = &mut self.retry {
            retry.since = now;
        }
        if self.reporting && self.commands[0].is_none() {
            return Err(Failure::MichaelMicFailure);
        }
        Ok(())
    }
}

/// Single-owner event loop. Keep this object and its monotonic millisecond
/// clock across reconnects so that tokens and TKIP countermeasures persist.
pub struct Supplicant<R> {
    source: R,
    rx: VecDeque<Packet>,
    session: Option<Session>,
    generation: u64,
    now: u64,
    last_mic_failure: Option<u64>,
    failure: Option<Failure>,
}

impl<R: NonceSource> Supplicant<R> {
    /// Reserve all RX storage up front. Processing events never grows a buffer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Allocation`] if the deferred frame queue cannot be reserved.
    pub fn new(source: R) -> Result<Self, Error> {
        let mut rx = VecDeque::new();
        rx.try_reserve_exact(RX_CAPACITY)
            .map_err(|_| Error::Allocation)?;
        Ok(Self {
            source,
            rx,
            session: None,
            generation: 0,
            now: 0,
            last_mic_failure: None,
            failure: None,
        })
    }

    /// Start after association. Tag RX and disconnect events with this ID.
    ///
    /// # Errors
    ///
    /// Returns [`Error::AlreadyAssociated`] for an active link, [`Error::HoldUntil`]
    /// during a TKIP hold, or [`Error::Recovery`] on clock or counter failure.
    pub fn start(&mut self, config: Association, now: u64) -> Result<AssociationId, Error> {
        if self.session.is_some() {
            return Err(Error::AlreadyAssociated);
        }
        self.check_start(now)?;
        self.new_session(config, Phase::Authenticating)
    }

    /// Commit to an ordinary roam before requesting reassociation.
    ///
    /// Build `target` with the new AP's IEs and the same network credential
    /// using [`crate::Pmk::for_ssid`]. Both associations need an SSID binding.
    ///
    /// Success closes the data gate, drops the old keys and invalidates `id`.
    /// Clear driver keys and stop old traffic. Tag only the target AP's events
    /// with the new ID. [`Self::receive`] can queue them until [`Self::confirm_roam`].
    /// If reassociation fails, call [`Self::cancel`] with the new ID. There is
    /// no rollback to the old keys.
    ///
    /// # Errors
    ///
    /// An expired ID, unready link, active hold or incompatible target leaves
    /// the current link intact. Cancel it if the radio already left that AP.
    /// Clock, deadline or counter failures return [`Error::Recovery`].
    pub fn begin_roam(
        &mut self,
        id: AssociationId,
        target: Association,
        now: u64,
    ) -> Result<AssociationId, Error> {
        let valid_target = self.check_id(id)?.exchange.can_roam_to(&target);
        self.check_start(now)?;
        if !self.ready() {
            return Err(Error::NotReady);
        }
        if !valid_target {
            return Err(Error::InvalidRoamTarget);
        }
        self.new_session(target, Phase::Roaming)
    }

    /// Report a successful reassociation with the BSSID supplied by the driver.
    /// A mismatch forces recovery. A match starts the fresh handshake and
    /// processes queued EAPOL. Service [`Self::pending`] before waiting again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleEvent`] unless this handoff is pending. A BSSID
    /// mismatch, timing failure or fatal queued frame returns [`Error::Recovery`].
    pub fn confirm_roam(
        &mut self,
        id: AssociationId,
        bssid: [u8; 6],
        now: u64,
    ) -> Result<(), Error> {
        if self.check_id(id)?.phase != Phase::Roaming {
            return Err(Error::StaleEvent);
        }
        self.advance(now)?;
        let s = self.session.as_mut().ok_or(Error::StaleEvent)?;
        if s.exchange.bssid() != bssid {
            return self.fail(Failure::UnexpectedBssid);
        }
        s.phase = Phase::Authenticating;
        self.drain_rx()
    }

    fn check_start(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        if let Some(until) = self.hold_until_ms() {
            return Err(Error::HoldUntil(until));
        }
        Ok(())
    }

    fn new_session(&mut self, config: Association, phase: Phase) -> Result<AssociationId, Error> {
        // A ready link has no deferred work. Neither keys nor replay state
        // cross the boundary, even when the two APs use the same PMK.
        debug_assert!(self.rx.is_empty());
        let Some(generation) = self.generation.checked_add(1) else {
            return self.fail(Failure::CounterExhausted);
        };
        self.generation = generation;
        let id = AssociationId(generation);
        self.failure = None;
        self.session = Some(Session {
            id,
            exchange: Exchange::new(config),
            started: self.now,
            phase,
            pairwise_submitted: false,
            reporting: false,
            sequence: 0,
            pending_since: self.now,
            commands: [None, None, None],
            retry: None,
        });
        Ok(id)
    }

    /// Return the protocol state, including failures that ended the last session.
    #[must_use]
    pub fn status(&self) -> Status {
        match &self.session {
            Some(s) if s.reporting => Status::ReportingMicFailure,
            Some(s) if s.phase == Phase::Roaming => Status::Roaming,
            Some(s) if s.exchange.established() => Status::Established,
            Some(_) => Status::Authenticating,
            None => self.failure.map_or(Status::Idle, Status::Failed),
        }
    }

    /// True only after both keys, all submissions, and deferred RX have cleared.
    /// Conservatively close this gate during any subsequent key transaction.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.session.as_ref().is_some_and(|s| {
            s.phase == Phase::Authorized && !s.reporting && s.commands[0].is_none()
        }) && self.rx.is_empty()
    }

    /// Borrow the current request until its transport operation completes.
    /// Repeated calls before confirmation return the same request and ID.
    #[must_use]
    pub fn pending(&self) -> Option<(ActionId, Action<'_>)> {
        self.session.as_ref()?.pending()
    }

    /// Drop all work and key state on cancellation, disconnect or association loss.
    /// The countermeasure deadline survives cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleEvent`] if `id` is no longer active.
    pub fn cancel(&mut self, id: AssociationId) -> Result<(), Error> {
        self.check_id(id)?;
        self.session = None;
        self.rx.clear();
        Ok(())
    }

    /// Process one EAPOL PDU after the caller verifies its sender.
    ///
    /// Malformed and oversized frames are [`discarded`](Disposition::Discarded).
    /// Reassociation and pending driver work defer processing of eligible frames.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleEvent`] for an inactive ID or [`Error::Recovery`]
    /// on a timing failure, a full receive queue or a fatal handshake error.
    pub fn receive(
        &mut self,
        id: AssociationId,
        bytes: &[u8],
        now: u64,
    ) -> Result<Disposition, Error> {
        self.check_id(id)?;
        self.advance(now)?;
        let s = self.session.as_mut().ok_or(Error::StaleEvent)?;
        if s.reporting {
            return Ok(Disposition::Discarded);
        }
        let Some(frame) = KeyFrameRx::parse(bytes) else {
            return Ok(Disposition::Discarded);
        };
        if s.phase == Phase::Roaming || s.commands[0].is_some() {
            if frame.validate(s.exchange.mode).is_none() {
                return Ok(Disposition::Discarded);
            }
            if self.rx.len() == RX_CAPACITY {
                return self.fail(Failure::RxQueueFull);
            }
            let mut packet = Packet {
                bytes: Zeroizing::new([0; MAX_EAPOL_LEN]),
                len: bytes.len(),
            };
            packet.bytes[..bytes.len()].copy_from_slice(bytes);
            self.rx.push_back(packet);
            return Ok(Disposition::Queued);
        }
        match s.process(&frame, &mut self.source, now) {
            Ok(d) => Ok(d),
            Err(f) => self.fail(f),
        }
    }

    /// Complete exactly the outstanding action. Late or duplicate confirmations
    /// cannot complete a different action, including after re-association.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleEvent`] for an unmatched action. Failed or timed-out
    /// submissions, fatal queued frames and completed Michael reports require
    /// [`Error::Recovery`].
    pub fn confirm(&mut self, id: ActionId, result: Submission, now: u64) -> Result<(), Error> {
        if self.pending().map(|(token, _)| token) != Some(id) {
            return Err(Error::StaleEvent);
        }
        self.advance(now)?;
        let s = self.session.as_mut().ok_or(Error::StaleEvent)?;
        if let Err(f) = s.confirm(result, now) {
            return self.fail(f);
        }
        self.drain_rx()
    }

    // Both reassociation and submission confirmation can release queued RX.
    fn drain_rx(&mut self) -> Result<(), Error> {
        let s = self.session.as_mut().ok_or(Error::StaleEvent)?;
        debug_assert!(s.phase != Phase::Roaming);
        while s.commands[0].is_none() {
            let Some(packet) = self.rx.front_mut() else {
                if s.exchange.established() {
                    s.phase = Phase::Authorized;
                }
                break;
            };
            let frame =
                KeyFrameRx::parse(&packet.bytes[..packet.len]).expect("queued packet was parsed");
            let outcome = s.process(&frame, &mut self.source, self.now);
            packet.bytes.zeroize();
            self.rx.pop_front();
            if let Err(f) = outcome {
                return self.fail(f);
            }
        }
        Ok(())
    }

    /// Poll even while waiting for credits or confirmations. Each accepted M1
    /// permits one M2 and two retries. A missing confirmation fails the link.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Recovery`] if the clock regresses or a deadline expires.
    pub fn tick(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        if let Some(s) = &mut self.session
            && s.commands[0].is_none()
            && let Some(retry) = &mut s.retry
            && retry.attempts < MAX_KEY_FRAME_ATTEMPTS
            && now - retry.since >= RETRY_MS
        {
            retry.attempts += 1;
            s.commands[0] = Some(Command::Tx(retry.frame.clone()));
            s.pending_since = now;
        }
        Ok(())
    }

    /// One TKIP Michael failure closes the gate immediately. Submit the signed
    /// report behind any in-flight request, then recover even on success.
    /// Reporting is a backport. The one-failure hold is local policy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleEvent`] for an inactive ID or [`Error::Recovery`]
    /// for a timing failure or an exhausted report counter. An applicable
    /// failure starts the hold even if the report cannot be sent.
    pub fn michael_mic_failure(
        &mut self,
        id: AssociationId,
        kind: KeyType,
        now: u64,
    ) -> Result<MichaelMicFailureOutcome, Error> {
        let s = self.check_id(id)?;
        let applicable = s.pairwise_submitted && s.exchange.mode.cipher() == Cipher::Tkip;
        if applicable {
            // Establish the hold even if this event coincides with a timeout,
            // a second failure, or exhaustion of the report counter.
            self.last_mic_failure = Some(now.max(self.now));
        }
        self.advance(now)?;
        let s = self.session.as_mut().ok_or(Error::StaleEvent)?;
        if !applicable || s.reporting {
            return Ok(MichaelMicFailureOutcome::Ignored);
        }
        let report = match s.exchange.mic_failure(kind) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(MichaelMicFailureOutcome::Ignored),
            Err(f) => return self.fail(f),
        };
        s.reporting = true;
        self.rx.clear();
        if s.commands[0].is_some() {
            s.commands[1] = Some(Command::Tx(report));
            s.commands[2] = None;
        } else {
            s.commands[0] = Some(Command::Tx(report));
            s.pending_since = now;
        }
        Ok(MichaelMicFailureOutcome::Reported)
    }

    /// Return the active TKIP hold deadline on the caller's millisecond clock.
    #[must_use]
    pub fn hold_until_ms(&self) -> Option<u64> {
        let last = self.last_mic_failure?;
        (self.now.saturating_sub(last) < MIC_HOLD_MS).then(|| last.saturating_add(MIC_HOLD_MS))
    }

    // Reject late events before they can advance the active session's clock.
    fn check_id(&self, id: AssociationId) -> Result<&Session, Error> {
        self.session
            .as_ref()
            .filter(|s| s.id == id)
            .ok_or(Error::StaleEvent)
    }

    fn fail<T>(&mut self, reason: Failure) -> Result<T, Error> {
        self.session = None;
        self.rx.clear();
        self.failure = Some(reason);
        Err(Error::Recovery(reason))
    }

    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            return self.fail(Failure::ClockWentBack);
        }
        self.now = now;
        if let Some(s) = &self.session {
            if s.phase != Phase::Authorized && now - s.started >= AUTH_TIMEOUT_MS {
                return self.fail(Failure::AuthenticationTimeout);
            }
            if s.commands[0].is_some() && now - s.pending_since >= CONFIRM_TIMEOUT_MS {
                return self.fail(Failure::ConfirmationTimeout);
            }
        }
        Ok(())
    }
}
