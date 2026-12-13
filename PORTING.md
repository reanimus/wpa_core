# Porting wpa_core

The [release pin and backports](UPSTREAM.md) apply to the Rust sources in
`src/connectivity/wlan/lib/`. Paths in the table are relative to that directory.
The portable crate wires the subtrees together with `#[path]` in `src/lib.rs`,
`src/ie.rs` and `src/driver.rs`. It needs no Fuchsia build tools or checkout.

## Source and API map

| Fuchsia module | Public entry points and local changes |
| --- | --- |
| `common/rust/src/ie/{rsn,wpa}/`, `sme/src/client/protection.rs` | `Mode::validate_ap` and `Association::new` require the selected PSK mode and up to 16 entries per suite list. `Mode::station_ie` in `src/ie.rs` supplies the same station bytes for association and M2. |
| `rsn/src/auth/psk.rs`, `rsn/src/key/pmk.rs` | `Pmk::new`, `derive`, `derive_while` and `for_ssid` import, derive and bind a 32-byte PSK. Passphrases use printable ASCII. |
| `eapol/src/lib.rs`, `common/rust/src/{append,buffer_reader,buffer_writer,organization}.rs` | `Supplicant::receive` parses up to `MAX_EAPOL_LEN` bytes. RX borrows the declared body. Replies use fixed buffers. |
| `rsn/src/rsna/mod.rs`, `rsn/src/key/exchange/handshake/` | The client validates only AP messages. `NonceSource` supplies the SNonce. Four-way and group handshakes share the verified-frame types. |
| `rsn/src/{prf.rs,integrity/,keywrap/,key_data/,key/}` | RustCrypto replaces native crypto. MIC verification precedes unwrap and exact comparison of the AP elements. `src/install.rs` exposes `InstallKey` with TKIP MIC keys in station order. |
| `rsn/src/lib.rs`, `rsn/src/rsna/esssa.rs` | `Supplicant::start`, `receive`, `pending`, `confirm`, `tick` and `cancel` in `src/driver.rs` adapt one ESS-SA to a monotonic clock and a single outstanding driver operation. `status` reports protocol progress and `ready` gates traffic. |
| `sme/src/client/state/mod.rs` | `begin_roam` and `confirm_roam` keep the SME's negotiated-protection and BSSID checks. The application selects the AP and handles the radio. |

## Backporting a change

1. Set `CHECKOUT` to a Fuchsia checkout at the pin and `NEW` to the
   candidate revision. Compare the release change and the local edits
   using the same relative path in both repositories. For example, for
   the four-way handshake, run these commands from the crate root.

   ~~~sh
   python3 tools/check_upstream.py "$CHECKOUT"
   OLD=$(git -C "$CHECKOUT" rev-parse HEAD)
   file=src/connectivity/wlan/lib/rsn/src/key/exchange/handshake/fourway/supplicant.rs
   git -C "$CHECKOUT" diff --function-context "$OLD" "$NEW" -- "$file"
   git diff --no-index -- "$CHECKOUT/$file" "$file"
   ~~~

   The last command returns 1 when the files differ. Both comparisons are
   read-only. Matching paths help locate changes, but Fuchsia patches
   often touch omitted tests, platform code or behavior already backported.

2. Check [the two backports](UPSTREAM.md#release-behavior-and-backports)
   for overlap. Apply the relevant changes and their tests in place.
   Omit AP service, FIDL, SAE, OWE and other unused paths. Keep the local
   bounds and secret cleanup. Update the pin only when adopting a numbered
   release.
3. Preserve interoperability cases. M1 may carry unused MIC bytes. M3
   accepts a nonzero IV with 802.1X-2001 and 2004. WPA1 replies carry the
   negotiated key length. GTK slot zero is valid. Group rekeys install
   before the reply, while the initial M4 precedes installation.

## Verification

Parser, PRF, key hierarchy, HMAC and unwrap examples live beside the ported
functions. The Fuchsia authenticator and SME test infrastructure are omitted.
The public tests in `tests/cases/protocol.rs` cover replay, nonce, IV and
key identity cases. `lifecycle.rs` covers confirmations, retries and Michael
reports. `malformed.rs` covers parser limits and mutations. `roaming.rs`
covers handoffs. `tests/resources.rs` checks the allocation contract.

Run `cargo test --workspace --locked` in debug and release, then follow the
[build and verification commands](README.md#build-and-verify). The portable
diagnostics use the same synthetic fixtures.
