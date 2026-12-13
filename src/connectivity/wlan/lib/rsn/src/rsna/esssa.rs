// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::eapol;
use crate::key::Tk;
use crate::key::exchange::handshake::fourway::{Fourway, FourwayHandshakeFrame};
use crate::key::exchange::handshake::group_key::{self, GroupKeyHandshakeFrame};
use crate::key::exchange::{Key, compute_mic_from_buf};
use crate::key::gtk::GtkIdentity;
use crate::rsna::{Dot11VerifiedKeyFrame, SecAssocUpdate, UpdateSink};
use crate::wlan_rsn::Error;
use crate::{Failure, GTK_HISTORY_CAPACITY, InstallKey, KeyType, NonceSource, Submission};
use arrayvec::ArrayVec;
use zerocopy::SplitByteSlice;

const MAX_KEY_FRAME_RETRIES: u32 = 3;

pub enum Command {
    Tx(eapol::KeyFrameBuf),
    Key(InstallKey),
}

// The application supplies the PMK, so the pairwise exchange can start
// immediately. A group exchange borrows its KCK and KEK from that exchange.
pub(crate) struct EssSa {
    // The last authenticated counter, including zero.
    key_replay_counter: Option<u64>,
    // A retry counter and key frame to resend if a timeout is received while waiting for a response.
    last_key_frame_buf: Option<(u32, eapol::KeyFrameBuf)>,
    // EAPOL and key installation share one serialized driver queue.
    updates_awaiting_confirm: [Option<Command>; 3],
    pub pairwise_submitted: bool,

    // Individual Security Associations.
    pub ptksa: Fourway,
    gtksa: ArrayVec<GtkIdentity, GTK_HISTORY_CAPACITY>,
}

// IEEE Std 802.11-2016, 12.6.1.3.2
impl EssSa {
    pub fn new(ptksa: Fourway) -> Self {
        Self {
            key_replay_counter: None,
            last_key_frame_buf: None,
            updates_awaiting_confirm: [None, None, None],
            pairwise_submitted: false,
            ptksa,
            gtksa: ArrayVec::new(),
        }
    }

    pub fn is_established(&self) -> bool {
        self.ptksa.ptk().is_some() && !self.gtksa.is_empty()
    }

    fn on_key_confirmed(&mut self, key: Key) -> Result<Option<InstallKey>, Error> {
        match key {
            Key::Ptk(key) => Ok(Some(key)),
            Key::Gtk(gtk) => {
                if self.gtksa.contains(&gtk.identity) {
                    return Ok(None);
                }
                // Never evict: a valid later exchange can repeat any old GTK.
                // Keep the very first entry for comparison with retransmitted M3.
                let key = InstallKey::new(
                    KeyType::Group,
                    self.ptksa.cfg.s_protection.cipher(),
                    gtk.key_id(),
                    gtk.key_rsc(),
                    gtk.identity.tk(),
                );
                self.gtksa.try_push(gtk.identity).map_err(|_| Failure::HistoryFull)?;
                Ok(Some(key))
            }
        }
    }

    pub fn pending(&self) -> Option<&Command> {
        self.updates_awaiting_confirm[0].as_ref()
    }

    fn push_updates(&mut self, new_updates: UpdateSink) -> Result<(), Error> {
        // RX is deferred until the previous batch has been confirmed. Preserve
        // the order selected by the handshake, filtering repeated GTKs.
        debug_assert!(self.pending().is_none());
        let mut next = 0;
        for update in new_updates {
            let command = match update {
                SecAssocUpdate::Key(key) => {
                    let Some(key) = self.on_key_confirmed(key)? else {
                        continue;
                    };
                    Command::Key(key)
                }
                SecAssocUpdate::TxEapolKeyFrame { frame, expect_response } => {
                    if expect_response {
                        self.last_key_frame_buf = Some((1, frame.clone()));
                    } else {
                        // We don't expect a response, so we don't need to keep the frame around.
                        self.last_key_frame_buf = None;
                    }
                    Command::Tx(frame)
                }
            };
            self.updates_awaiting_confirm[next] = Some(command);
            next += 1;
        }
        Ok(())
    }

    // A matching action token and deadline were checked by the driver adapter.
    pub fn on_eapol_conf(&mut self, result: Submission) -> Result<(), Failure> {
        let current = self.pending().expect("action token checked");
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
        // Scrub the completed command in place before advancing the queue.
        self.updates_awaiting_confirm[0] = None;
        self.updates_awaiting_confirm.rotate_left(1);
        Ok(())
    }

    pub fn on_rsna_retransmission_timeout(&mut self) -> bool {
        // The adapter enforces a separate deadline for each outstanding confirm.
        debug_assert!(self.pending().is_none());
        // Resend the last key frame if appropriate. The initial M2 counts as
        // attempt one. Another accepted M1 starts a fresh three-attempt budget.
        if let Some((attempt, key_frame)) = self.last_key_frame_buf.as_mut() {
            if *attempt >= MAX_KEY_FRAME_RETRIES {
                return false;
            }
            *attempt += 1;
            self.updates_awaiting_confirm[0] = Some(Command::Tx(key_frame.clone()));
            return true;
        }
        false
    }

    pub fn on_eapol_frame<B: SplitByteSlice>(
        &mut self,
        frame: eapol::KeyFrameRx<B>,
        source: &mut impl NonceSource,
    ) -> Result<(), Error> {
        let mut on_eapol_key_frame_updates = UpdateSink::default();
        self.on_eapol_key_frame(&mut on_eapol_key_frame_updates, frame, source)?;
        self.push_updates(on_eapol_key_frame_updates)
    }

    // Check structure before using a deferred RX slot. Replay and ANonce
    // depend on earlier queued frames, so check both only at processing time.
    pub fn validate_for_queue<B: SplitByteSlice>(
        &self,
        frame: eapol::KeyFrameRx<B>,
    ) -> Result<(), Error> {
        let protection = &self.ptksa.cfg.protection;
        let verified_frame = Dot11VerifiedKeyFrame::from_frame(frame, protection, None)?;
        match verified_frame.unsafe_get_raw().key_frame_fields.key_info().key_type() {
            eapol::KeyType::PAIRWISE => {
                FourwayHandshakeFrame::from_verified(verified_frame, None)?;
            }
            eapol::KeyType::GROUP_SMK => {
                GroupKeyHandshakeFrame::from_verified(verified_frame, protection)?;
            }
        }
        Ok(())
    }

    fn on_eapol_key_frame<B: SplitByteSlice>(
        &mut self,
        update_sink: &mut UpdateSink,
        frame: eapol::KeyFrameRx<B>,
        source: &mut impl NonceSource,
    ) -> Result<(), Error> {
        // Verify the frame complies with IEEE Std 802.11-2016, 12.7.2.
        let protection = &self.ptksa.cfg.protection;
        let verified_frame =
            Dot11VerifiedKeyFrame::from_frame(frame, protection, self.key_replay_counter)?;

        // Safe: frame was just verified.
        let raw_frame = verified_frame.unsafe_get_raw();
        let frame_has_mic = raw_frame.key_frame_fields.key_info().key_mic();
        let frame_key_replay_counter = raw_frame.key_frame_fields.key_replay_counter.get();

        // Forward frame to correct security association.
        // IEEE Std 802.11-2016, 12.7.2 b.2)
        match raw_frame.key_frame_fields.key_info().key_type() {
            eapol::KeyType::PAIRWISE => {
                let frame =
                    FourwayHandshakeFrame::from_verified(verified_frame, self.ptksa.anonce())?;
                self.ptksa.on_eapol_key_frame(update_sink, frame, source, self.gtksa.first())?;
            }
            eapol::KeyType::GROUP_SMK => {
                let frame = GroupKeyHandshakeFrame::from_verified(verified_frame, protection)?;
                let ptk = self.ptksa.ptk().ok_or(Error::UnexpectedMic)?;
                let method = group_key::Supplicant {
                    cfg: group_key::Config {
                        protection,
                        a_protection: &self.ptksa.cfg.a_protection,
                    },
                    kck: ptk.kck(),
                    kek: ptk.kek(),
                };
                method.on_eapol_key_frame(update_sink, frame)?;
            }
        }

        // IEEE Std 802.11-2016, 12.7.2, d)
        // Update the replay counter only after successful MIC and key data
        // verification. M1 never advances the authenticated counter.
        if frame_has_mic {
            self.key_replay_counter = Some(frame_key_replay_counter);
        }
        Ok(())
    }

    // Fuchsia a1aa892e05a backport, IEEE 802.11-2020 12.7.2 and 12.5.2.4.
    // The adapter permits only one report before tearing down the association.
    pub fn on_michael_mic_failure(&mut self, kind: KeyType) -> Result<(), Failure> {
        let protection = &self.ptksa.cfg.protection;
        let ptk = self.ptksa.ptk().expect("a submitted pairwise key requires an installed PTK");
        let next = self
            .key_replay_counter
            .unwrap_or_default()
            .checked_add(1)
            .ok_or(Failure::CounterExhausted)?;
        let key_info = eapol::KeyInformation(0)
            .with_key_descriptor_version(protection.key_descriptor_version())
            .with_key_type(match kind {
                KeyType::Pairwise => eapol::KeyType::PAIRWISE,
                KeyType::Group => eapol::KeyType::GROUP_SMK,
            })
            .with_key_mic(true)
            .with_secure(true)
            .with_error(true)
            .with_request(true);
        let report = eapol::KeyFrameTx::new(
            eapol::ProtocolVersion::IEEE802DOT1X2001,
            eapol::KeyFrameFields::new(
                protection.key_descriptor(),
                key_info,
                0,
                next,
                [0; 32],
                [0; 16],
                0,
            ),
            &[],
            usize::from(protection.mic_size),
        )
        .serialize()
        .map_err(|_| Failure::Transmit)?;
        let mic = compute_mic_from_buf(ptk.kck(), protection, report.unfinalized_buf())
            .map_err(|_| Failure::Transmit)?;
        let report = report.finalize_with_mic(&mic).map_err(|_| Failure::Transmit)?;
        // Preserve exactly the in-flight command, superseding all later work.
        let next = usize::from(self.pending().is_some());
        self.updates_awaiting_confirm[next] = Some(Command::Tx(report));
        self.updates_awaiting_confirm[next + 1..].fill_with(|| None);
        Ok(())
    }
}
