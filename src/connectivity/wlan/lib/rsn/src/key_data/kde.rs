// Copyright 2018 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::Element;
use crate::ie::wpa;
use crate::organization::Oui;
use nom::bytes::complete::take;
use nom::combinator::{map, rest, verify};
use nom::error::{Error, ErrorKind};
use nom::number::complete::le_u8;
use nom::{IResult, Parser};

pub const TYPE: u8 = 0xDD;
const PADDING_DATA_LEN: u8 = 0;

// IEEE Std 802.11-2016 Table 12.6
const GTK_DATA_TYPE: u8 = 1;
const IGTK_DATA_TYPE: u8 = 9;
const BIGTK_DATA_TYPE: u8 = 11;

// IEEE Std 802.11-2016, 12.7.2, Figure 12-34
#[derive(Default, Debug, PartialEq)]
pub struct Header {
    pub type_: u8,
    pub len: u8,
    pub oui: Oui,
    pub data_type: u8,
}

impl Header {
    pub fn new(type_: u8, len: u8, oui: &[u8], data_type: u8) -> Header {
        let mut oui_buf = [0u8; 3];
        oui_buf.copy_from_slice(oui);
        Header { type_, len, data_type, oui: Oui::new(oui_buf) }
    }
}

#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct GtkInfo(u8);

impl GtkInfo {
    // Only the two low bits are the key ID. The Tx bit does not authorize
    // group transmission by this station.
    pub fn key_id(&self) -> u8 {
        self.0 & 3
    }
}

/// GTK KDE:
/// IEEE Std 802.11-2016, 12.7.2, Figure 12-35
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct Gtk<'a> {
    pub info: GtkInfo,
    // 1 byte reserved.
    pub gtk: &'a [u8],
}

pub fn parse(i0: &[u8]) -> IResult<&[u8], Element<'_>> {
    // Check whether parsing is finished.
    if i0.len() <= 1 {
        return Ok((&i0[i0.len()..], Element::Padding));
    }

    // Check whether the remaining data is padding.
    let data_len = i0[1];
    if data_len == PADDING_DATA_LEN {
        return parse_padding(&i0[1..]);
    }

    // Limit the header itself to this element. A truncated KDE cannot
    // consume the OUI, selector or GTK from a subsequent element.
    let (i2, element) = take(2 + usize::from(data_len)).parse(i0)?;
    let (bytes, hdr) = parse_header(element)?;
    match hdr.oui {
        Oui::DOT11 => match hdr.data_type {
            GTK_DATA_TYPE => {
                let (_, gtk) = parse_gtk(bytes)?;
                Ok((i2, Element::Gtk(gtk)))
            }
            IGTK_DATA_TYPE | BIGTK_DATA_TYPE => {
                Err(nom::Err::Error(Error::new(bytes, ErrorKind::Verify)))
            }
            _ => Ok((i2, Element::UnsupportedKde)),
        },
        // The WPA1 IE uses the same vendor IE format as a KDE, so we handle it here as a special
        // case.
        Oui::MSFT if hdr.data_type == wpa::VENDOR_SPECIFIC_TYPE => {
            Ok((i2, Element::LegacyWpa1(element)))
        }
        _ => Ok((i2, Element::UnsupportedKde)),
    }
}

fn parse_header(input: &[u8]) -> IResult<&[u8], Header> {
    map((le_u8, le_u8, take(3usize), le_u8), |(header_type, length, oui, data_type)| {
        Header::new(header_type, length, oui, data_type)
    })
    .parse(input)
}

fn parse_padding(input: &[u8]) -> IResult<&[u8], Element<'_>> {
    if input.iter().all(|&x| x == 0) {
        Ok((&[], Element::Padding))
    } else {
        // Return ErrorKind::Eof to indicate that we expected that the remaining input should have
        // been all padding bytes.
        Err(nom::Err::Error(Error::new(input, ErrorKind::Eof)))
    }
}

fn parse_gtk(input: &[u8]) -> IResult<&[u8], Gtk<'_>> {
    map(
        (
            map(verify(le_u8, |&info| info & !7 == 0), GtkInfo),
            /* 1 byte reserved */ verify(le_u8, |&reserved| reserved == 0),
            rest,
        ),
        |(info, _reserved, gtk)| Gtk { info, gtk },
    )
    .parse(input)
}
