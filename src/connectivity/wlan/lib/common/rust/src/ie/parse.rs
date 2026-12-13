// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::fields::RsnxeView;
use crate::buffer_reader::BufferReader;
use zerocopy::SplitByteSlice;

pub fn parse_rsnxe<B: SplitByteSlice>(raw_body: B) -> RsnxeView<B> {
    let mut reader = BufferReader::new(raw_body);
    let rsnxe_octet_1 = reader.read();
    RsnxeView { rsnxe_octet_1, remaining: reader.into_remaining() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;

    #[test]
    fn rsnxe_ok() {
        let data = [0b0010_0001, 0x00, 0x00, 0x40];
        let rsnxe = parse_rsnxe(&data[..]);
        assert_matches!(rsnxe.rsnxe_octet_1, Some(oct1) => {
            assert_eq!(oct1.field_length(), 1);
            assert!(!oct1.protected_twt_operations_support());
            assert!(oct1.sae_hash_to_element());
        });
        assert_eq!(rsnxe.remaining, &[0x00, 0x00, 0x40]);
    }
}
