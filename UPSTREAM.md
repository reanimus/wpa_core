# Upstream tracking

wpa_core follows numbered upstream Fuchsia releases. Its baseline is
[Fuchsia f33](https://fuchsia.googlesource.com/fuchsia/+/08effcaa9f747b896c2a78b44aa2c939e53297c9/src/connectivity/wlan/lib/),
branch `releases/f33`, commit `08effcaa9f747b896c2a78b44aa2c939e53297c9`.
The release and exact revision are pinned in `[package.metadata.fuchsia]`
in `Cargo.toml`.

## Origin and local changes

The Fuchsia files under [src/connectivity/wlan/lib](src/connectivity/wlan/lib)
keep their upstream paths and copyright notices. They were imported verbatim
from the pinned release, then adapted in place. The build uses these modules
directly. [PORTING.md](PORTING.md) maps them to the public API and tests.
Fuchsia code and adapted tests retain the [BSD-2-Clause terms](LICENSE).
[PATENTS](PATENTS) reproduces Fuchsia's grant with its original scope.
Paths beginning with `common/`, `eapol/`, `rsn/` or `sme/` below are
relative to `src/connectivity/wlan/lib/`.

The core uses RustCrypto and `zeroize` from crates.io. Like f33's `wlan-rsn`
and `wlan-eapol`, it derives errors with `thiserror`. Default features are
disabled on each direct runtime dependency. `zerocopy` supplies the
typed EAPOL fields, `nom` parses information elements and `arrayvec`
bounds suite lists, key history and handshake updates. The AES, RC4, HMAC
and hash implementations enable zeroization. AES-128 unwrap follows RFC 3394.
RC4 uses the IV followed by the KEK and discards 256 stream bytes. Its table
accesses depend on key material. Only legacy descriptor version 1 uses RC4.

`Pmk::derive` uses `pbkdf2::pbkdf2_hmac` with SHA-1 and 4,096 rounds. The
one-shot API has no progress callback, so `Pmk::derive_while` schedules the
RustCrypto HMAC rounds locally to support cancellation every 64 rounds.
Both paths share credential validation and are checked against each other
and the IEEE examples.

## PMK reuse and roaming

In f33, `rsn/src/rsna/esssa.rs` can retain the PMK across a reset.
`sme/src/client/protection.rs` disables PMKSA caching for both PSK modes.
Here the application owns the reusable `Pmk`. Its `for_ssid` method issues
a zeroizing copy bound to the exact binary SSID. The handshake discards
that copy at M3. The core retains the SSID to check a subsequent roam.

`begin_roam` and `confirm_roam` adapt the SME's `roam_internal` and
`roam_handle_result` for ordinary reassociation. The local API checks
the target while the original link is still ready. A rejected candidate
leaves that link intact. An accepted candidate retires the old association
and starts a new six-second budget covering reassociation and authentication.
The target must preserve the SSID, station address and negotiated PSK mode.
Its own advertised elements are checked against its authenticated M3.
Early frames share the four-packet receive queue. A failed handoff leaves
the data gate closed. The application handles scanning and driver cleanup.

## Release behavior and backports

The f33 `EssSa` counts the first M2 as attempt one. Each accepted M1
permits three M2 transmissions in total.
The tests in `tests/cases/lifecycle.rs` cover the two retries, a renewed
budget after M1 and the required confirmation of the last attempt. The
six-second overall deadline is local and never restarts on M1.

Two protocol changes from after f33 are carried as backports. They use the
same license as the release. Neither needs an additional checkout.

1. **Recovery after a rejected M3** comes from
   [Fuchsia f4a27ce7735](https://fuchsia.googlesource.com/fuchsia/+/f4a27ce7735a88a8c0af14f36b64dd4bc7515145).
   In f33 an M3 with a bad MIC returns the station to `AwaitingMsg1`.
   `rsn/src/key/exchange/handshake/fourway/supplicant.rs` retains the
   pending PTK and expected ANonce. A valid M3 can still complete the
   handshake. A replacement M1 with a changed ANonce requires a fresh
   SNonce. A rejected M3 advances no replay counter and installs no keys.
   See `invalid_mic_msg3_does_not_abort_or_advance`
   and `changed_anonce_after_invalid_msg3_regenerates_snonce`.
2. **Signed Michael MIC failure reports** come from
   [Fuchsia a1aa892e05a](https://fuchsia.googlesource.com/fuchsia/+/a1aa892e05abf9392ea2767f4cbe81fcbf51cc60)
   with the reported/ignored result from
   [500aa049525](https://fuchsia.googlesource.com/fuchsia/+/500aa049525d25b2e170ffe472e5e22d3c4b7518).
   f33 has no such supplicant API. `rsn/src/rsna/esssa.rs` queues a
   KCK-signed request for a submitted TKIP PTK. CCMP never sends one.
   `src/driver.rs` enforces the one-report limit. Recovery after the first
   failure and the 60-second hold across associations are local policy. See
   `signed_report_and_hold_survive_success_failure_and_cancel` and the
   counter exhaustion, timeout and ignored-report tests in `lifecycle.rs`.

The port also retains its checked buffers and cleanup rules. These address
issues fixed upstream after f33 without importing the later parsers or SME.

- The declared EAPOL length bounds all key fields. Link-layer padding is
  excluded and the validator requires an exact key data length. Each KDE
  is sliced to its declared size before reading its fields. See upstream
  [EAPOL length checking](https://fuchsia.googlesource.com/fuchsia/+/2efc3674ed157bfed1f89e5a90ef48b2f6f7d1cf)
  and [truncated KDE handling](https://fuchsia.googlesource.com/fuchsia/+/637cafb9e4877931192f1dc745e0b8d838648282).
- Cancellation and recovery discard all queued work, retry frames and
  pending confirmations, corresponding to the upstream
  [reset fix](https://fuchsia.googlesource.com/fuchsia/+/d491cfed079ee6ec941a638b3eb7715eed5de990).
- The station always builds a PSK-only IE with its own capabilities.
  It never copies the AP's [OCVC bit](https://fuchsia.googlesource.com/fuchsia/+/0cf3fa0457a23559cd750a4803fcefbcff509e23)
  or appends an SAE extension to M2. Comparing the AP's RSNXE in M3 is
  a local check. The later SAE, WPA3 and OWE changes are outside this port.

## Test data boundary

`tools/vectors.py` generates `tests/vectors.txt` solely from this project's
own synthetic addresses, fixed test inputs and domain-separated SHAKE-256
samples, using Python's hashlib, hmac and cryptography. The generator and
its outputs use this project's BSD-2-Clause license. Separate Rust unit tests
use the IEEE 802.11-2016 J.3, J.4, J.6 and J.7 examples and the RFC 2202,
3394 and 6229 cases included with the Fuchsia sources. No platform firmware,
private network data or external test-vector checkout is required.

## Following a Fuchsia release

With Python 3.11+ and Git, run `python3 tools/check_upstream.py CHECKOUT`.
Replace `CHECKOUT` with the root of the Fuchsia Git checkout. The path
is required. The checker does not search for a checkout or print local
paths, changed filenames or the revision of a mismatched checkout.
It verifies the exact revision, membership in the release branch, clean
WLAN source directories and byte-identical notices. A detached checkout
works if the release branch exists locally or as a remote-tracking ref.
The check is read-only and optional. Builds and tests use no reference tree.

1. Choose a numbered `releases/fNN` branch and record its exact commit.
   Compare the old and new commits for the [ported paths](PORTING.md),
   including tests, `LICENSE` and `PATENTS`.
2. Reconcile validation, replay, key lifetimes and local differences.
   Retire backport entries when the release includes them. Keep the tests.
3. Update the Cargo metadata, README, crate docs and this record together.
   Verify the pin, run the locked host suite, vector check, mutation campaign,
   lint and bare-metal builds, then inspect the packaged crate. Crate versions
   follow Cargo semantic versioning independently.
