// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Adapted from wlan-rsn's fourway and group_key supplicants. In this port
// the coordinator serializes whole exchanges behind driver confirmations.
use crate::crypto::{Ptk, Ssid};
use crate::eapol::{KeyFrameBuf, KeyFrameRx, MAX_DATA, Message};
use crate::ie::{Gtk, KeyDataError, Protection};
use crate::keywrap::{unwrap_aes, unwrap_rc4};
use crate::{Association, Cipher, Failure, Mode, NonceSource};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Maximum distinct group keys remembered per association to prevent reinstallation.
pub const GTK_HISTORY_CAPACITY: usize = 16;

/// The traffic protected by a key or affected by a Michael MIC failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    /// Unicast traffic between the station and its AP.
    Pairwise,
    /// Broadcast and multicast traffic from the AP.
    Group,
}

/// Borrowed from a pending installation. The RSC is in EAPOL wire order.
pub struct InstallKey {
    /// Which traffic this key protects.
    pub kind: KeyType,
    /// The cipher negotiated during association.
    pub cipher: Cipher,
    /// Driver key slot. Pairwise keys always use zero.
    pub index: u8,
    /// Initial receive sequence counter in EAPOL wire order.
    pub rsc: [u8; 8],
    material: Zeroizing<[u8; 32]>,
}

impl InstallKey {
    /// Temporal key followed, for TKIP only, by station Tx MIC and station Rx MIC.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.material[..self.cipher.key_len()]
    }

    fn new(kind: KeyType, cipher: Cipher, index: u8, rsc: [u8; 8], key: &[u8]) -> Self {
        let mut material = Zeroizing::new([0; 32]);
        material[..key.len()].copy_from_slice(key);
        if cipher == Cipher::Tkip {
            // The PRF output and the GTK are both in authenticator order.
            material[16..].rotate_left(8);
        }
        Self {
            kind,
            cipher,
            index,
            rsc,
            material,
        }
    }
}

struct GtkIdentity {
    index: u8,
    bytes: Zeroizing<[u8; 32]>,
}

impl GtkIdentity {
    // The negotiated cipher fixes key length. RSC must never enter equality.
    fn matches(&self, gtk: &Gtk<'_>) -> bool {
        self.index == gtk.index && bool::from(self.bytes[..gtk.bytes.len()].ct_eq(gtk.bytes))
    }
}

struct History {
    entries: [Option<GtkIdentity>; GTK_HISTORY_CAPACITY],
    len: usize,
}

impl History {
    fn install(
        &mut self,
        cipher: Cipher,
        gtk: &Gtk<'_>,
        rsc: [u8; 8],
    ) -> Result<Option<InstallKey>, Failure> {
        if self.entries.iter().flatten().any(|old| old.matches(gtk)) {
            return Ok(None);
        }
        // Never evict: an old GTK can be replayed in a new, authenticated
        // group handshake. If submission fails, the entire association dies.
        let entry = self.entries.get_mut(self.len).ok_or(Failure::HistoryFull)?;
        let mut bytes = Zeroizing::new([0; 32]);
        bytes[..gtk.bytes.len()].copy_from_slice(gtk.bytes);
        *entry = Some(GtkIdentity {
            index: gtk.index,
            bytes,
        });
        self.len += 1;
        Ok(Some(InstallKey::new(
            KeyType::Group,
            cipher,
            gtk.index,
            rsc,
            gtk.bytes,
        )))
    }
}

type Nonce = Zeroizing<[u8; 32]>;

enum State {
    AwaitingMsg1,
    AwaitingMsg3 {
        ptk: Ptk,
        snonce: Nonce,
        anonce: Nonce,
    },
    KeysInstalled {
        ptk: Ptk,
        anonce: Nonce,
    },
}

pub(crate) enum Update {
    Message2(KeyFrameBuf),
    Message4 {
        reply: KeyFrameBuf,
        pairwise: Option<InstallKey>,
        group: Option<InstallKey>,
    },
    Group {
        reply: KeyFrameBuf,
        key: Option<InstallKey>,
    },
}

pub(crate) struct Exchange {
    pub mode: Mode,
    station: [u8; 6],
    ap: [u8; 6],
    // Keep the network identity after dropping the association's PMK at M3.
    ssid: Option<Ssid>,
    pmk: Option<Zeroizing<[u8; 32]>>,
    protection: Protection,
    state: State,
    // None distinguishes an initial zero from an authenticated zero.
    replay: Option<u64>,
    history: History,
}

impl Exchange {
    pub fn new(config: Association) -> Self {
        let Association {
            mode,
            station,
            ap,
            pmk,
            protection,
        } = config;
        Self {
            mode,
            station,
            ap,
            ssid: pmk.ssid,
            pmk: Some(pmk.key),
            protection,
            state: State::AwaitingMsg1,
            replay: None,
            history: History {
                entries: [const { None }; GTK_HISTORY_CAPACITY],
                len: 0,
            },
        }
    }

    pub fn established(&self) -> bool {
        matches!(self.state, State::KeysInstalled { .. }) && self.history.len > 0
    }

    pub fn bssid(&self) -> [u8; 6] {
        self.ap
    }

    // f33 SME compares negotiated protection. PSK is the only AKM here,
    // and Mode fixes the protocol and both ciphers. AP advertisements may
    // differ, so the new M3 must be checked against the target's own IEs.
    pub fn can_roam_to(&self, target: &Association) -> bool {
        self.mode == target.mode
            && self.station == target.station
            && self.ap != target.ap
            && self.ssid.is_some()
            && self.ssid == target.pmk.ssid
    }

    pub fn on_eapol_key_frame(
        &mut self,
        frame: &KeyFrameRx<'_>,
        source: &mut impl NonceSource,
    ) -> Result<Option<Update>, Failure> {
        let Some(message) = frame.validate(self.mode) else {
            return Ok(None);
        };
        if self.replay.is_some_and(|last| frame.replay <= last) {
            return Ok(None);
        }
        let kind = match message {
            // Never advance authenticated replay state based on M1.
            Message::One => return self.handle_message_1(frame, source).map(Some),
            Message::Three => KeyType::Pairwise,
            Message::Group => KeyType::Group,
        };
        let (ptk, anonce) = match &self.state {
            State::AwaitingMsg1 => return Ok(None),
            State::AwaitingMsg3 { .. } if kind == KeyType::Group => return Ok(None),
            State::AwaitingMsg3 { ptk, anonce, .. } | State::KeysInstalled { ptk, anonce } => {
                (ptk, anonce)
            }
        };
        if kind == KeyType::Pairwise && frame.nonce != &**anonce {
            return Ok(None);
        }
        // Fuchsia f4a27ce7735 backport. A dropped M3 leaves AwaitingMsg3
        // intact. Keep the expected ANonce both for a valid retransmission
        // and to detect a changed ANonce if the AP starts over with M1.
        if !frame.verify_mic(ptk) {
            return Ok(None);
        }

        let mut scratch = Zeroizing::new([0; MAX_DATA]);
        let gtk = match self.extract_key_data(frame, kind, ptk, &mut scratch[..]) {
            Ok(gtk) => gtk,
            Err(KeyDataError::Malformed) => return Ok(None),
            Err(KeyDataError::Mismatch) => return Err(Failure::ProtectionMismatch),
        };

        let update = if kind == KeyType::Pairwise {
            let reply = frame.message_4(self.mode, ptk);
            if matches!(self.state, State::KeysInstalled { .. }) {
                // A repeated M3 must carry the original GTK, even following
                // a group rotation. Respond without reinstalling either key.
                if let Some(gtk) = gtk
                    && !self.history.entries[0]
                        .as_ref()
                        .is_some_and(|original| original.matches(&gtk))
                {
                    return Ok(None);
                }
                Update::Message4 {
                    reply,
                    pairwise: None,
                    group: None,
                }
            } else {
                let rsc = if self.mode.legacy() {
                    frame.rsc
                } else {
                    [0; 8]
                };
                let key = InstallKey::new(KeyType::Pairwise, self.mode.cipher(), 0, rsc, ptk.tk());
                let group = match gtk {
                    Some(gtk) => self.history.install(self.mode.cipher(), &gtk, frame.rsc)?,
                    None => None,
                };
                let State::AwaitingMsg3 {
                    mut ptk, anonce, ..
                } = core::mem::replace(&mut self.state, State::AwaitingMsg1)
                else {
                    unreachable!("a verified first M3 requires a pending PTK")
                };
                // Future exchanges need only the KCK and KEK. The queued
                // pairwise installation now owns the temporal key.
                ptk.clear_tk();
                self.state = State::KeysInstalled { ptk, anonce };
                self.pmk = None;
                Update::Message4 {
                    reply,
                    pairwise: Some(key),
                    group,
                }
            }
        } else {
            let Some(gtk) = gtk else { return Ok(None) };
            let key = self.history.install(self.mode.cipher(), &gtk, frame.rsc)?;
            Update::Group {
                reply: frame.group_reply(self.mode, ptk),
                key,
            }
        };
        self.replay = Some(frame.replay);
        Ok(Some(update))
    }

    // As in f33's group_key supplicant, extract key data only after MIC verification.
    fn extract_key_data<'a>(
        &self,
        frame: &KeyFrameRx<'a>,
        kind: KeyType,
        ptk: &Ptk,
        scratch: &'a mut [u8],
    ) -> Result<Option<Gtk<'a>>, KeyDataError> {
        // WPA1 M3 is plaintext. WPA1 group data is encrypted even though
        // the Encrypted Key Data bit is clear.
        let plain = if self.mode.legacy() && kind == KeyType::Pairwise {
            frame.data
        } else {
            match self.mode.cipher() {
                Cipher::Ccmp128 => unwrap_aes(ptk.kek(), frame.data, scratch),
                Cipher::Tkip => unwrap_rc4(ptk.kek(), frame.iv, frame.data, scratch),
            }
            .ok_or(KeyDataError::Malformed)?
        };

        if self.mode.legacy() && kind == KeyType::Group {
            if plain.len() != self.mode.cipher().key_len() {
                return Err(KeyDataError::Malformed);
            }
            return Ok(Some(Gtk {
                index: frame.key_index(),
                bytes: plain,
            }));
        }
        self.protection.extract(self.mode, plain, kind)
    }

    // IEEE 802.11-2016 12.7.6.2–3. Some APs expect the old SNonce when
    // they resend the same ANonce before any key has been installed.
    fn handle_message_1(
        &mut self,
        frame: &KeyFrameRx<'_>,
        source: &mut impl NonceSource,
    ) -> Result<Update, Failure> {
        match &self.state {
            State::KeysInstalled { .. } => return Err(Failure::PairwiseRekey),
            State::AwaitingMsg3 {
                anonce,
                snonce,
                ptk,
            } if frame.nonce == &**anonce => {
                return Ok(Update::Message2(frame.message_2(self.mode, ptk, snonce)));
            }
            _ => (),
        }
        let mut snonce = Zeroizing::new([0u8; 32]);
        source
            .fill_nonce(&mut snonce)
            .map_err(|_| Failure::Entropy)?;
        if *snonce == [0; 32]
            || *snonce == *frame.nonce
            || matches!(&self.state, State::AwaitingMsg3 {snonce: old,..} if old == &snonce)
        {
            return Err(Failure::Entropy);
        }
        let pmk = self.pmk.as_ref().expect("PMK retained until M3");
        let ptk = Ptk::new(
            pmk,
            &self.ap,
            &self.station,
            frame.nonce,
            &snonce,
            self.mode.cipher(),
        );
        let msg2 = frame.message_2(self.mode, &ptk, &snonce);
        self.state = State::AwaitingMsg3 {
            ptk,
            snonce,
            anonce: Zeroizing::new(*frame.nonce),
        };
        Ok(Update::Message2(msg2))
    }

    pub fn mic_failure(&self, kind: KeyType) -> Result<Option<KeyFrameBuf>, Failure> {
        let State::KeysInstalled { ptk, .. } = &self.state else {
            return Ok(None);
        };
        if self.mode.cipher() != Cipher::Tkip {
            return Ok(None);
        }
        // One report per association: the coordinator always unwinds afterward.
        let next = self
            .replay
            .unwrap_or_default()
            .checked_add(1)
            .ok_or(Failure::CounterExhausted)?;
        Ok(Some(KeyFrameBuf::michael_failure(
            self.mode, ptk, kind, next,
        )))
    }
}
