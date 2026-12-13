// Copyright 2026 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::sae::{AuthError, SaeParameters};
use p256::Scalar;
use zeroize::{Zeroize, Zeroizing};

/// IEEE 802.11-2016 12.4.4
/// SAE may use many different finite cyclic groups (FCGs) to compute the various values used
/// during the handshake. This trait allows our SAE implementation to seamlessly handle
/// different classes of FCG. IEEE 802.11-2016 defines support for both elliptic curve groups
/// and finite field cryptography groups.
pub trait FiniteCyclicGroup {
    type Element: Zeroize;

    fn group_id(&self) -> u16;

    /// IEEE 802.11-2016 12.4.3
    /// Generates a new password element, a secret value shared by the two peers in SAE.
    fn generate_pwe(
        &self,
        params: &SaeParameters<'_>,
    ) -> Result<Zeroizing<Self::Element>, AuthError>;

    /// IEEE 12.4.4.1
    /// These three operators are used to manipulate FCG elements for the purposes of the
    /// Diffie-Hellman key exchange used by protocols like SAE and OWE.
    fn scalar_op(&self, scalar: &Scalar, element: &Self::Element) -> Self::Element;
    fn elem_op(&self, element1: &Self::Element, element2: &Self::Element) -> Self::Element;
    fn inverse_op(&self, element: Self::Element) -> Self::Element;

    /// IEEE 802.11-2016 12.4.5.4
    /// The identity element does not yield a shared secret.
    fn map_to_secret_value(&self, element: &Self::Element) -> Option<Zeroizing<[u8; 32]>>;
    /// IEEE 802.11-2016 12.4.2: The FCG Element must convert into an octet string such
    /// that it may be included in the confirmation hash when completing SAE.
    fn element_to_octets(&self, element: &Self::Element) -> [u8; 64];
    /// Convert octets into an element. Returns None if the given octet string does not
    /// contain a valid element for this group.
    fn element_from_octets(&self, octets: &[u8]) -> Option<Self::Element>;
}
