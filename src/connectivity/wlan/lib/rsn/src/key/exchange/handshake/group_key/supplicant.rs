// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::KeyType;
use crate::eapol::{self, KeyFrameBuf};
use crate::key::exchange::handshake::group_key::{Config, GroupKeyHandshakeFrame};
use crate::key::exchange::{Key, compute_mic_from_buf};
use crate::key::gtk::Gtk;
use crate::rsna::{
    Dot11VerifiedKeyFrame, ProtectionType, SecAssocUpdate, UnverifiedKeyData, UpdateSink,
};
use crate::wlan_rsn::{Error, key_data};
use zerocopy::SplitByteSlice;
use zeroize::Zeroizing;

/// Implementation of 802.11's Group Key Handshake for the Supplicant role.
pub struct Supplicant<'a> {
    pub cfg: Config<'a>,
    pub kck: &'a [u8],
    pub kek: &'a [u8; 16],
}

impl Supplicant<'_> {
    // IEEE Std 802.11-2016, 12.7.7.2
    pub fn on_eapol_key_frame<B: SplitByteSlice>(
        &self,
        update_sink: &mut UpdateSink,
        msg1: GroupKeyHandshakeFrame<B>,
    ) -> Result<(), Error> {
        let mut scratch = Zeroizing::new([0; eapol::MAX_KEY_DATA_LEN]);
        let (frame, key_data) = match msg1.get() {
            Dot11VerifiedKeyFrame::WithUnverifiedMic(unverified_mic) => {
                match unverified_mic.verify_mic(self.kck, self.cfg.protection)? {
                    UnverifiedKeyData::Encrypted(encrypted) => {
                        encrypted.decrypt(self.kek, self.cfg.protection, &mut scratch[..])?
                    }
                    UnverifiedKeyData::NotEncrypted(keyframe) => {
                        match self.cfg.protection.protection_type {
                            ProtectionType::LegacyWpa1 => {
                                // WFA, WPA1 Spec. 3.1, Chapter 2.2.4
                                // WPA1 GTK is encrypted but does not set the encrypted bit, so we
                                // handle it as a special case.
                                let algorithm = self.cfg.protection.keywrap_algorithm()?;
                                let key_data = algorithm.unwrap_key(
                                    self.kek,
                                    &keyframe.key_frame_fields.key_iv,
                                    &keyframe.key_data[..],
                                    &mut scratch[..],
                                )?;
                                (keyframe, key_data)
                            }
                            ProtectionType::Rsne => return Err(Error::InvalidKeyDataContent),
                        }
                    }
                }
            }
            Dot11VerifiedKeyFrame::WithoutMic(_) => return Err(Error::InvalidMic),
        };

        // Construct the reply before publishing either update. The driver
        // installs a new group key before sending the group acknowledgement.
        let gtk = self.extract_key_data(&frame, key_data)?;
        let msg2 = self.create_message_2(&frame)?;
        update_sink.push(SecAssocUpdate::Key(Key::Gtk(gtk)));
        update_sink.push(SecAssocUpdate::TxEapolKeyFrame { frame: msg2, expect_response: false });

        Ok(())
    }

    fn extract_key_data<B: SplitByteSlice>(
        &self,
        frame: &eapol::KeyFrameRx<B>,
        key_data: &[u8],
    ) -> Result<Gtk, Error> {
        let (key_id, bytes) = match self.cfg.protection.protection_type {
            ProtectionType::LegacyWpa1 => {
                let key_id = u8::try_from(frame.key_frame_fields.key_info().legacy_wpa1_key_id())
                    .map_err(|_| Error::InvalidKeyDataContent)?;
                (key_id, key_data)
            }
            ProtectionType::Rsne => {
                let gtk = key_data::extract_gtk(
                    key_data,
                    self.cfg.protection,
                    self.cfg.a_protection,
                    KeyType::Group,
                )?
                .ok_or(Error::InvalidKeyDataContent)?;
                (gtk.info.key_id(), gtk.gtk)
            }
        };

        let key_rsc = frame.key_frame_fields.key_rsc.get();
        Gtk::from_bytes(bytes, self.cfg.protection.group_data, key_id, key_rsc)
    }

    // IEEE Std 802.11-2016, 12.7.7.3
    fn create_message_2<B: SplitByteSlice>(
        &self,
        msg1: &eapol::KeyFrameRx<B>,
    ) -> Result<KeyFrameBuf, Error> {
        let mut key_info = eapol::KeyInformation(0)
            .with_key_descriptor_version(msg1.key_frame_fields.key_info().key_descriptor_version())
            .with_key_type(msg1.key_frame_fields.key_info().key_type())
            .with_key_mic(true)
            .with_secure(true);

        if msg1.key_frame_fields.descriptor_type == eapol::KeyDescriptor::LEGACY_WPA1 {
            key_info = key_info
                .with_legacy_wpa1_key_id(msg1.key_frame_fields.key_info().legacy_wpa1_key_id());
        }

        let msg2 = eapol::KeyFrameTx::new(
            msg1.eapol_fields.version,
            eapol::KeyFrameFields::new(
                msg1.key_frame_fields.descriptor_type,
                key_info,
                self.cfg.protection.reply_key_len(msg1.key_frame_fields.key_len.get()),
                msg1.key_frame_fields.key_replay_counter.get(),
                [0u8; 32], // nonce
                [0u8; 16], // IV
                0,         // RSC
            ),
            &[],
            self.cfg.protection.akm.mic_bytes().ok_or(Error::UnsupportedAkmSuite)? as usize,
        )
        .serialize()?;
        let mic = compute_mic_from_buf(self.kck, self.cfg.protection, msg2.unfinalized_buf())?;
        msg2.finalize_with_mic(&mic[..]).map_err(Error::from)
    }
}
