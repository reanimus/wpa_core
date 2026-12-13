# wpa_core

**wpa_core** is a pure-Rust WPA/WPA2-Personal supplicant derived from Fuchsia's
wireless stack. Unlike the upstream stack, this crate is designed to be
used in `no_std` environments (though `alloc` is still required).

**wpa_core follows upstream Fuchsia releases.** The current baseline is
[Fuchsia f33](UPSTREAM.md), with documented backports. The crate uses the
same [BSD-2-Clause license](LICENSE). See [upstream tracking](UPSTREAM.md)
for more information on the source upstream release and porting information.

This crate is mainly intended to be used in an embedded environment (though
any changes to support other environments are welcome).

## Supported configurations

| Explicit mode | Pairwise and group cipher | Initial key delivery |
| --- | --- | --- |
| `Mode::Wpa2(Cipher::Ccmp128)` | CCMP-128 | Four-way handshake |
| `Mode::Wpa2(Cipher::Tkip)` | TKIP | Four-way handshake |
| `Mode::Wpa1(Cipher::Ccmp128)` | CCMP-128 | Four-way then group handshake |
| `Mode::Wpa1(Cipher::Tkip)` | TKIP | Four-way then group handshake |

The caller selects one PSK mode. There is no fallback. WPA1 and TKIP are
legacy compatibility options.

## Not implemented

The crate currently does not support WPA3/PMF/PMKSA caching due to a lack of
compatible hardware to test WPA3 with. 802.11r is not supported.

## Not planned

AP service and Enterprise WPA/WPA2/WPA3 are not planned in scope. This is
focused on personal wireless clients.

## Integration contract

This crate only provides the core event-driven WPA/WPA2 supplicant logic.
Applications are expected to provide the required interface with hardware,
packet encryption, and things normally provided by the OS like an allocator,
entropy source, and monotonic clock. 

1. Create one `Supplicant::new(source)` for the event loop. Implement
   `NonceSource` with a fallible platform CSPRNG. Keep the same instance and
   monotonic `u64` millisecond clock across reconnects. IDs are local to that
   instance.
2. Select the AP and reject duplicate or truncated security elements during
   scan parsing. Use `Mode::validate_ap` on its full WPA IE or RSNE and optional
   full RSNXE, including ID and length. Send `Mode::station_ie()` in the
   association request. The core sends the same station element in M2 and
   checks M3 against the AP advertisement, including RSNXE presence and bytes.
3. Provide a 32-byte `Pmk::new` or use `Pmk::derive` with a 1–32 byte binary
   SSID and 8–63 printable ASCII passphrase bytes. `derive_while` permits
   cancellation every 64 PBKDF2 rounds. Construct `Association::new` with
   the selected mode, station address, AP address, PMK and AP elements.
4. On association call `start`. Tag received EAPOL and disconnect events with
   the returned `AssociationId`. Validate the transport envelope and peer
   before calling `receive` with an EAPOL PDU. Keep EAPOL flowing before
   authorization. Poll `tick` regularly, including while waiting for transport.
5. Execute each `pending()` action exactly once. It remains borrowed from
   the core until `confirm` receives the matching `ActionId`. Report
   `Submission::Submitted` after actual transmission submission or after the
   key operation and its required synchronization succeed. Queue acceptance
   alone is insufficient. No over-air acknowledgment is assumed. On transport
   or key failure report `Submission::Failed`. Serialize all event delivery.
6. Gate ordinary traffic on association **and** `ready()`. `Status::Established`
   can precede completion of driver work. Initial actions are M4, pairwise
   install and (for WPA2) group install. For WPA1's initial group exchange
   and every renewal, the group install precedes the reply. The gate closes
   while a key transaction is pending. See the example in the crate docs.
7. Call `cancel(id)` on disconnect or cancellation. On any `Error::Recovery`,
   the core has already invalidated the association. In both cases stop
   traffic, cancel external work and clear driver keys. Late confirmations
   return `Error::StaleEvent`. Never carry work between supplicant instances.

## Security and resource limits

- Only authenticated, accepted M3 or group frames advance replay state. An
  initial authenticated counter of zero is valid, even following a higher M1.
  Subsequent counters must strictly increase. A bad M3 MIC leaves the
  station waiting for a valid M3. A repeated M1 with the same
  ANonce before M3 reuses the SNonce. A different ANonce needs fresh entropy.
  After PTK installation, a fresh M1 triggers recovery for unsupported PTK0
  rekey. A permitted M3 repeat must match the original ANonce and GTK and
  produces only M4.
- Each association retains 16 distinct GTK identities across both exchanges.
  Identity includes key bytes and slot, excluding RSC. New material in a
  previously used slot is valid. At capacity, a new identity forces recovery
  and reassociation, which can interrupt long sessions. No history is evicted.
  Pairwise slot is zero. Group slots 0–3 are accepted. RSC is in wire order.
  TKIP key bytes are temporal key, station transmit MIC, station receive MIC.
- Frames over 512 bytes, non-Key frames, bad MICs and malformed input are
  discarded. An authenticated AP security mismatch requires recovery.
  The core reserves four deferred RX packets with a fallible allocation
  during construction. Queue overflow aborts the association. At most three
  actions are held inline. No subsequent protocol allocation is needed.
- The initial deadline is 6 seconds. A confirmation is due within 1 second.
  As in f33, each accepted M1 allows three M2 transmissions in total, the
  original and up to two retries. Retries are 1 second apart. A new M1
  resets that budget without extending the deadline. All platform calls
  must also have bounded waits. A clock regression requires recovery.
- Report local TKIP errors with `michael_mic_failure`. A single applicable
  failure closes the gate and queues a signed report. Recovery follows even
  if the report succeeds. The 60-second hold survives cancellation, errors
  and timeouts, and a further failure extends it. Honor `hold_until_ms()`.
- Secret-bearing types have no public Debug output. Owned credentials,
  nonces, key material, decrypted buffers, deferred frames and commands use
  `zeroize`. Callers must scrub their own input and transport copies. This
  does not guarantee erasure of compiler temporaries, registers or crash dumps.

## Build and verify

The build uses the crates.io dependencies in `Cargo.lock`. Neither the build
nor the tests require a reference checkout. Run these commands from the
project root with Rust, Cargo, rustfmt and Clippy installed.

```sh
cargo fetch --locked
cargo build --release --locked --lib
cargo test --locked
cargo test --release --locked
cargo test --release --locked --test resources -- --nocapture
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo tree --locked -e normal,features
cargo package --locked --list
WPA_CORE_MUTATIONS=50000 cargo test --release --locked --test host -- malformed::seeded_mutations --exact --nocapture
```

`tests/vectors.txt` is generated from this project's own deterministic
inputs and distributed under BSD-2-Clause. To verify it independently, run
`python3 tools/vectors.py` with Python 3 and `cryptography` 46 or later.
Pass `--write` to regenerate it. The mutation harness uses a fixed seed and
runs the requested count per mode.

## Portable diagnostics

In the source checkout, `cargo test --workspace --locked` also runs the
12 cases in `diagnostics/` twice. This unpublished `no_std` test crate
feeds the public API synthetic EAPOL frames and checks every transmitted
byte, key command and readiness transition along the tested paths. Its
fixed test nonce and credentials must never reach a real network.

An external test runner can depend on `diagnostics/` and iterate over
`wpa_core_diagnostics::CASES` once its allocator is ready. Each case has
a `label` and a `run()` method returning `Result<(), &'static str>`.
The runner chooses how to report the result.
