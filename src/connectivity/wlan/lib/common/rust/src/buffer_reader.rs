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

    /// Copy a value from the wire without requiring aligned input.
    #[cfg(any(feature = "wpa3", test))]
    pub fn read_value<T>(&mut self) -> Option<T>
    where
        T: FromBytes + Immutable + Copy,
    {
        T::read_from_bytes(&self.read_bytes(size_of::<T>())?).ok()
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

    pub fn into_remaining(self) -> B {
        self.buffer.expect("the reader retains the unconsumed slice")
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

        let rest = reader.into_remaining();
        assert_eq!(&[6, 7], rest);
    }

    #[test]
    pub fn read_value() {
        let mut data = [1u8, 2, 3, 4];
        let mut reader = BufferReader::new(&mut data[1..]);

        assert_eq!(Some(u16::from_ne_bytes([2, 3])), reader.read_value::<u16>());
        assert_eq!(1, reader.bytes_remaining());
        assert_eq!(None, reader.read_value::<u16>());
        assert_eq!(reader.into_remaining(), &[4]);
    }
}
