// Copyright 2019 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use core::mem::size_of;
use zerocopy::{FromBytes, Immutable, KnownLayout, Ref, SplitByteSlice, Unaligned};

pub struct BufferReader<B> {
    buffer: Option<B>,
}

impl<B: SplitByteSlice> BufferReader<B> {
    pub fn new(bytes: B) -> Self {
        BufferReader { buffer: Some(bytes) }
    }

    pub fn read<T>(&mut self) -> Option<Ref<B, T>>
    where
        T: Unaligned + KnownLayout + Immutable + FromBytes,
    {
        Ref::from_bytes(self.read_bytes(size_of::<T>())?).ok()
    }

    pub fn read_bytes(&mut self, len: usize) -> Option<B> {
        if self.bytes_remaining() >= len {
            let (head, tail) = self.buffer.take()?.split_at(len).ok()?;
            self.buffer = Some(tail);
            Some(head)
        } else {
            None
        }
    }

    pub fn bytes_remaining(&self) -> usize {
        self.buffer.as_ref().map_or(0, |b| b.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerocopy::{Immutable, IntoBytes};

    #[repr(C, packed)]
    #[derive(IntoBytes, KnownLayout, FromBytes, Immutable, Unaligned)]
    struct Foo {
        x: u8,
        y: u16,
    }

    #[test]
    pub fn read() {
        let mut data = [1u8, 2, 3, 4, 5, 6, 7];
        let mut reader = BufferReader::new(&mut data[..]);
        let foo = reader.read::<Foo>().expect("expected a Foo to be read");
        assert_eq!(1, foo.x);
        let y = foo.y;
        assert_eq!(u16::from_ne_bytes([2, 3]), y);

        assert_eq!(4, reader.bytes_remaining());

        let bytes = reader.read_bytes(2).expect("expected 2 bytes to be read");
        assert_eq!(&[4, 5], bytes);

        assert_eq!(2, reader.bytes_remaining());

        assert!(reader.read::<Foo>().is_none());

        let rest = reader.read_bytes(2).unwrap();
        assert_eq!(&[6, 7], rest);
    }
}
