// Copyright 2018, 2019 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// PSK-only adaptations of wlan-rsn keywrap/{aes,rc4}.rs.
use aes_kw::{IV_LEN, KeyInit, KwAes128};
use rc4::{Rc4, StreamCipher};
use zeroize::{Zeroize, Zeroizing};

// RFC 3394 requires at least two 64-bit data blocks in addition to the IV.
// The caller owns zeroizing scratch space for the authenticated plaintext.
pub(crate) fn unwrap_aes<'a>(
    kek: &[u8; 16],
    wrapped: &[u8],
    out: &'a mut [u8],
) -> Option<&'a [u8]> {
    if wrapped.len() < 3 * IV_LEN || KwAes128::new(kek.into()).unwrap_key(wrapped, out).is_err() {
        out.zeroize();
        return None;
    }
    Some(&out[..wrapped.len() - IV_LEN])
}

// Legacy descriptor version 1 only. Use IV || KEK as the RC4 seed, and
// discard 256 bytes of stream before processing the encrypted key data.
// This private routine runs only on MIC-verified packets.
pub(crate) fn unwrap_rc4<'a>(
    kek: &[u8; 16],
    iv: &[u8; 16],
    wrapped: &[u8],
    out: &'a mut [u8],
) -> Option<&'a [u8]> {
    let out = out.get_mut(..wrapped.len())?;
    let mut seed = Zeroizing::new([0; 32]);
    seed[..16].copy_from_slice(iv);
    seed[16..].copy_from_slice(kek);
    let mut rc4 = Rc4::new((&*seed).into());
    // Reuse the seed buffer so the discard doesn't cost 256 bytes of stack.
    for _ in 0..256 / seed.len() {
        rc4.write_keystream(&mut seed[..]);
    }
    rc4.try_apply_keystream_b2b(wrapped, out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::FromHex;

    #[test]
    fn cipher_states_are_wiped_on_drop() {
        fn check<T: zeroize::ZeroizeOnDrop>() {}
        check::<KwAes128>();
        check::<Rc4>();
    }

    // RFC 3394 section 4.1.
    #[test]
    fn test_128_data_128_kek() {
        let kek = <[u8; 16]>::from_hex("000102030405060708090A0B0C0D0E0F").unwrap();
        let mut wrapped = hex::decode("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5").unwrap();
        let mut out = [0xff; 32];
        assert_eq!(
            unwrap_aes(&kek, &wrapped, &mut out).unwrap(),
            hex::decode("00112233445566778899AABBCCDDEEFF").unwrap()
        );
        wrapped[0] ^= 1;
        assert!(unwrap_aes(&kek, &wrapped, &mut out).is_none());
        assert_eq!(out, [0; 32]);
    }

    #[test]
    fn invalid_wrapped_lengths_and_short_buffers_are_rejected() {
        let mut out = [0xff; 32];
        for len in (0..24).chain(25..32) {
            out.fill(0xff);
            assert!(unwrap_aes(&[0; 16], &[0xa6; 32][..len], &mut out).is_none());
            assert_eq!(out, [0; 32]);
        }
        assert!(unwrap_aes(&[0; 16], &[0; 24], &mut out[..15]).is_none());
        assert!(unwrap_rc4(&[0; 16], &[0; 16], &[0; 16], &mut out[..15]).is_none());
    }

    // RFC 6229, 256-bit key 1, offset 0x100.
    #[test]
    fn test_iv_kek_concatenation_and_skip() {
        let iv = <[u8; 16]>::from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();
        let kek = <[u8; 16]>::from_hex("1112131415161718191a1b1c1d1e1f20").unwrap();
        let mut out = [0xff; 32];
        let data = unwrap_rc4(&kek, &iv, &[0; 16], &mut out).unwrap();
        assert_eq!(hex::encode(data), "02e1e7056b0f623900496422943e97b6");
    }
}
