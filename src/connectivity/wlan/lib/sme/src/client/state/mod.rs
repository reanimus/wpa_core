// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// The caller supplies the selected BSS and reports the driver's result.
// Keep the old link intact until the candidate passes all preflight checks.
use super::{Association, AssociationId, Error, Failure, NonceSource, Phase, Supplicant};

impl<R: NonceSource> Supplicant<R> {
    /// Commit to an ordinary roam before requesting reassociation.
    ///
    /// Build `target` with the new AP's IEs and the same network credential
    /// using [`crate::Pmk::for_ssid`] or the target's own SAE result. Both associations
    /// need an SSID binding and the same mode, including the SAE password
    /// element method when applicable.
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
        let current = &self.check_id(id)?.supplicant;
        let cfg = current.config();
        let next = target.ptksa.config();
        let valid_target = cfg.protection == next.protection
            && cfg.s_protection == next.s_protection
            && cfg.s_addr == next.s_addr
            && cfg.a_addr != next.a_addr
            && current.ssid.is_some()
            && current.ssid == target.ssid;
        self.check_start(now)?;
        if !self.ready() {
            return Err(Error::NotReady);
        }
        if !valid_target {
            return Err(Error::InvalidRoamTarget);
        }
        // Reassociation is imminent. The selected BSS needs a fresh ESS-SA
        // and replay counter per IEEE 802.11-2016 12.7.2.
        self.new_session(target, Phase::Roaming)
    }

    /// Start a roam when the driver can report its SAE key only during
    /// reassociation. Use the returned ID for [`Self::on_pmk_available`] before
    /// [`Self::confirm_roam`]. Both events share the normal roam deadline.
    /// Discard frames received before the driver supplies the PMK.
    ///
    /// # Errors
    ///
    /// Same preflight and recovery rules as [`Self::begin_roam`].
    #[cfg(feature = "wpa3")]
    pub fn begin_driver_sae_roam(
        &mut self,
        id: AssociationId,
        target: crate::DriverSae,
        now: u64,
    ) -> Result<AssociationId, Error> {
        self.begin_roam(id, target.association, now)
    }

    /// Supply the target driver's PMK and PMKID once during a pending
    /// [`Self::begin_driver_sae_roam`]. Returns the expected station elements
    /// after firmware insertion. For a connection or a key available before
    /// roaming, use [`crate::DriverSae::on_pmk_available`] instead.
    ///
    /// # Errors
    ///
    /// [`Error::StaleEvent`] rejects a different ID, a duplicate callback or a
    /// link that did not request a key. Timing failures require [`Error::Recovery`].
    #[cfg(feature = "wpa3")]
    pub fn on_pmk_available(
        &mut self,
        id: AssociationId,
        pmk: &[u8; 32],
        pmkid: &[u8; 16],
        now: u64,
    ) -> Result<&[u8], Error> {
        let s = self.check_id(id)?;
        if s.phase != Phase::Roaming || !s.supplicant.awaiting_pmk() {
            return Err(Error::StaleEvent);
        }
        self.advance(now)?;
        let s = self.session.as_mut().ok_or(Error::StaleEvent)?;
        Ok(s.supplicant.on_pmk_available(pmk, pmkid))
    }

    /// Report a successful reassociation with the BSSID supplied by the driver.
    /// A mismatch forces recovery. A match starts the fresh handshake and
    /// processes queued EAPOL. Service [`Self::pending`] before waiting again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StaleEvent`] unless this handoff is pending. A BSSID
    /// mismatch, timing failure or fatal queued frame returns [`Error::Recovery`].
    /// [`Error::NotReady`] means a driver SAE roam still needs the target key.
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
        if s.supplicant.config().a_addr != bssid {
            return self.fail(Failure::UnexpectedBssid);
        }
        #[cfg(feature = "wpa3")]
        if s.supplicant.awaiting_pmk() {
            return Err(Error::NotReady);
        }
        s.phase = Phase::Authenticating;
        self.drain_rx()
    }
}
