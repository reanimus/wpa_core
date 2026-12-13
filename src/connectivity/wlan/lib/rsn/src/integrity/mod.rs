// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

pub mod hmac_md5;
pub mod hmac_sha1;

use self::hmac_md5::HmacMd5;
use self::hmac_sha1::HmacSha1;
use crate::eapol::MIC_LEN;
use crate::ie::rsn::akm;
use subtle::ConstantTimeEq;

pub trait Algorithm {
    // PSK uses an exact 128-bit MIC for both descriptor versions.
    fn verify(&self, key: &[u8], data: &[u8], expected: &[u8]) -> bool {
        expected.len() == MIC_LEN && bool::from(self.compute(key, data).ct_eq(expected))
    }

    fn compute(&self, key: &[u8], data: &[u8]) -> [u8; MIC_LEN];
}

/// IEEE Std 802.11-2024, 12.7.2 b.1)
pub fn integrity_algorithm(
    key_descriptor_version: u16,
    akm: &akm::Akm,
) -> Option<&'static dyn Algorithm> {
    match key_descriptor_version {
        1 if akm.has_known_algorithm() => Some(&HmacMd5),
        2 if akm.has_known_algorithm() => Some(&HmacSha1),
        _ => None,
    }
}
