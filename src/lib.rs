//! A portable WPA/WPA2-Personal supplicant that follows upstream Fuchsia releases.
//!
//! The protocol baseline is [Fuchsia f33](https://fuchsia.googlesource.com/fuchsia/+/08effcaa9f747b896c2a78b44aa2c939e53297c9/src/connectivity/wlan/lib/).
//! See `UPSTREAM.md` in the crate for the port's adaptations and backports.
//!
//! Keep a single [`Supplicant`] for the lifetime of the event loop. Use
//! [`Mode::station_ie`] during association, then pass the negotiated parameters
//! to [`Supplicant::start`]. The caller must check that RX is from the associated
//! peer and keep EAPOL reachable while the ordinary data path is closed.
//!
//! Process each pending action once, with a bounded deadline. For example, a
//! synchronous adapter can use the following loop after a receive or timer event.
//!
//! ```
//! use wpa_core::{Action, Error, NonceSource, Submission, Supplicant};
//!
//! fn submit_pending(
//!     core: &mut Supplicant<impl NonceSource>,
//!     mut submit: impl FnMut(Action<'_>) -> Submission,
//!     mut clock_ms: impl FnMut() -> u64,
//! ) -> Result<bool, Error> {
//!     while let Some((id, request)) = core.pending() {
//!         let result = submit(request);
//!         core.confirm(id, result, clock_ms())?;
//!     }
//!     Ok(core.ready())
//! }
//! ```
//!
//! For asynchronous transport, retain the action ID until completion. Deliver
//! [`Supplicant::tick`] even while waiting. On [`Error::Recovery`], close the
//! data path, discard external work, remove driver keys and unwind the link.
//! On external link loss or cancellation, also call [`Supplicant::cancel`].
//!
//! # Reusing a PMK and roaming
//!
//! Keep a [`Pmk`] in the application's network profile. Derive it once with
//! [`Pmk::derive`] or [`Pmk::derive_while`]. For a raw PSK, bind the imported
//! key with `Pmk::new(key).for_ssid(ssid)?`. Pass the exact SSID bytes from
//! the selected network to [`Pmk::for_ssid`] for each association to skip
//! repeated PBKDF2 work. Drop the profile key when credentials change.
//! The core discards its copy after accepting M3, so it cannot compare the
//! new credential with the old one. Each AP must prove possession of the
//! supplied key in a fresh handshake. PMKSA caching and 802.11r are outside
//! this API.
//!
//! The application selects the target AP. Build an [`Association`] for each
//! candidate using its own advertised elements and the same network profile.
//! For example, a WPA2-CCMP profile can use this helper for both APs.
//!
//! ```
//! use wpa_core::{Association, Cipher, ConfigError, Mode, Pmk};
//!
//! fn candidate(
//!     pmk: &Pmk,
//!     station: [u8; 6],
//!     ssid: &[u8],
//!     bssid: [u8; 6],
//!     rsne: &[u8],
//!     rsnxe: Option<&[u8]>,
//! ) -> Result<Association, ConfigError> {
//!     let mode = Mode::Wpa2(Cipher::Ccmp128);
//!     Association::new(mode, station, bssid, pmk.for_ssid(ssid)?, rsne, rsnxe)
//! }
//! ```
//!
//! 1. Start the first association with [`Supplicant::start`]. Once the link
//!    is [`ready`](Supplicant::ready), call [`Supplicant::begin_roam`] before
//!    requesting reassociation. The checks require a different BSSID with
//!    the same SSID, station, protocol and ciphers.
//! 2. On success, stop ordinary traffic, remove the old keys from the driver and use
//!    the new [`AssociationId`] for the target only. Keep checking the sender
//!    address before [`Supplicant::receive`]. Early EAPOL frames share the
//!    bounded receive queue. Keep polling [`Supplicant::tick`].
//! 3. On driver success, call [`Supplicant::confirm_roam`] with the actual
//!    BSSID. Service [`Supplicant::pending`] immediately and wait for
//!    [`Supplicant::ready`] before resuming traffic. On driver failure, cancel
//!    the new ID and clear the link. Returning to the first AP requires a
//!    fresh association.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[path = "connectivity/wlan/lib/common/rust/src/organization.rs"]
mod organization;
#[path = "connectivity/wlan/lib/sme/src/client/protection.rs"]
mod protection;
#[path = "connectivity/wlan/lib/rsn/src/lib.rs"]
mod wlan_rsn;
use wlan_rsn::{key, rsna};

#[path = "connectivity/wlan/lib/common/rust/src/append.rs"]
mod append;
#[path = "connectivity/wlan/lib/common/rust/src/buffer_reader.rs"]
mod buffer_reader;
#[path = "connectivity/wlan/lib/common/rust/src/buffer_writer.rs"]
mod buffer_writer;
mod driver;
#[path = "connectivity/wlan/lib/eapol/src/lib.rs"]
mod eapol;
mod ie;
mod install;

pub use driver::{
    AUTH_TIMEOUT_MS, Action, ActionId, AssociationId, CONFIRM_TIMEOUT_MS, Disposition,
    EntropyError, Error, Failure, MIC_HOLD_MS, MichaelMicFailureOutcome, NonceSource, RETRY_MS,
    RX_CAPACITY, Status, Submission, Supplicant,
};
pub use eapol::MAX_EAPOL_LEN;
pub use ie::{Cipher, ConfigError, Mode};
pub use install::{GTK_HISTORY_CAPACITY, InstallKey, KeyType};
pub use key::Pmk;
pub use protection::Association;
