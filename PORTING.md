# Porting wpa_core

The [release pin and backports](UPSTREAM.md) apply to the Rust sources in
`src/connectivity/wlan/lib/`. Paths in the table are relative to that directory.
The portable crate wires the subtrees together with `#[path]` in `src/lib.rs`,
`src/ie.rs` and `src/driver.rs`. It needs no Fuchsia build tools or checkout.

## Source and API map

| Fuchsia module | Public entry points and local changes |
| --- | --- |
| `common/rust/src/ie/{rsn,wpa}/`, `sme/src/client/protection.rs` | `Mode::validate_ap` checks the selected mode and up to 16 entries per suite list. `Mode::station_ies` supplies the base elements. `Association::station_ies` includes any driver PMKID. `Association::new` accepts PSK modes only. |
| `rsn/src/auth/psk.rs`, `rsn/src/key/pmk.rs` | `Pmk::new`, `derive`, `derive_while` and `for_ssid` import, derive and bind a 32-byte PSK. Passphrases use printable ASCII. |
| `fcg-crypto/src/{ecc,fcg,hmac_utils}.rs` | Group 19 uses RustCrypto P-256 and SHA-256. The SHA-256 KDF also serves PSK-SHA256. |
| `fcg-crypto/src/sae/`, `rsn/src/auth/mod.rs` | `Sae` adapts the f33 Commit, Confirm, anti-clogging and timer state machine. `SaeUpdates` carries bounded frames and expiring timer tokens. `take_association` transfers the PMK and PMKID once. |
| `rsn/src/auth/mod.rs`, `rsn/src/rsna/esssa.rs`, `common/rust/src/ie/rsn/{pmkid,rsne}.rs` | `DriverSae::on_pmk_available` adapts `Method::DriverSae`. `Ptksa::initialize` applies `fourway::Config::pmksa_caching_supported` and `Rsne::write_into` writes the station PMKID list. The driver owns the cache. |
| `eapol/src/lib.rs`, `common/rust/src/{append,buffer_reader,buffer_writer,organization}.rs` | `Supplicant::receive` parses up to `MAX_EAPOL_LEN` bytes. RX borrows the declared body. Replies use fixed buffers. |
| `rsn/src/rsna/mod.rs`, `rsn/src/key/exchange/handshake/` | The client validates only AP messages. `NonceSource` supplies the SNonce. Four-way and group handshakes share the verified-frame types. |
| `rsn/src/{prf.rs,integrity/,keywrap/,key_data/,key/}` | RustCrypto replaces native crypto. MIC verification precedes unwrap and exact comparison of the AP elements. `src/install.rs` exposes `InstallKey` with TKIP MIC keys in station order. `key/igtk.rs` supplies `Igtk` for BIP-CMAC-128. |
| `rsn/src/lib.rs`, `rsn/src/rsna/esssa.rs` | `Supplicant::start`, `receive`, `pending`, `confirm`, `tick` and `cancel` in `src/driver.rs` adapt one ESS-SA to a monotonic clock and a single outstanding driver operation. `status` reports protocol progress and `ready` gates traffic. |
| `sme/src/client/state/mod.rs` | `begin_roam` and `confirm_roam` keep the SME's negotiated-protection and BSSID checks. `begin_driver_sae_roam` accepts a pending target and `on_pmk_available` binds the event to its new ID. |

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

   To preview a three-way merge for that file, compare the port, f33 and
   the candidate in that order. The following optional preview skips only
   standalone `result_large_err` allowances already removed in the port.
   Inspect the unfiltered diff above first. A clean text merge still
   requires review of the protocol behavior and tests.

   ~~~sh
   (
     set -eu
     tmp=$(mktemp -d)
     trap 'rm -f "$tmp/base" "$tmp/candidate" "$tmp/filtered" && rmdir "$tmp"' EXIT
     git -C "$CHECKOUT" show "$NEW:$file" > "$tmp/candidate"
     omit='/^[[:space:]]*#\[allow(clippy::result_large_err, reason = "[^"]*")\]$/d'
     sed "$omit" "$CHECKOUT/$file" > "$tmp/base"
     sed "$omit" "$tmp/candidate" > "$tmp/filtered"
     git merge-file -p --diff3 -L port -L base -L candidate "$file" "$tmp/base" "$tmp/filtered"
   )
   ~~~

   The preview writes the proposed source to stdout and returns a nonzero
   status for conflicts. It leaves both worktrees unchanged.

2. Check [the backports](UPSTREAM.md#backports)
   for overlap. Apply the relevant changes and their tests in place.
   Omit AP service, FIDL, OWE and other unused paths. Keep the local
   bounds and secret cleanup. Update the pin only when adopting a numbered
   release.
3. Preserve interoperability cases. M1 may carry unused MIC bytes. M3
   accepts a nonzero IV with 802.1X-2001 and 2004. WPA1 replies carry the
   negotiated key length. GTK slot zero is valid. Group rekeys install
   before the reply, while the initial M4 precedes installation. PMF adds a
   separately confirmed IGTK. Verify both SAE methods, PMKID matching, the
   driver caching flag in both states and the station RSNXE in H2E M2.
   Check defaults and each feature separately to catch changes that
   accidentally couple PSK to the P-256 backend.

## Updating the release pin

Compare the ported paths, tests, `LICENSE` and `PATENTS` against the new
`releases/fNN` revision. Remove backport entries covered by the release
and keep their regression tests. Update `[package.metadata.fuchsia]` in
`Cargo.toml`, the README, the crate docs and [UPSTREAM.md](UPSTREAM.md)
together. Run `python3 tools/check_upstream.py "$CHECKOUT"` against the
new checkout to verify the revision, release branch, sources and notices.

## Verification

Parser, PRF, key hierarchy, HMAC and unwrap examples live beside the ported
functions. The Fuchsia authenticator and SME test infrastructure are omitted.
The public tests in `tests/cases/protocol.rs` cover replay, nonce, IV and
key identity cases. `lifecycle.rs` covers confirmations, retries and Michael
reports. `malformed.rs` covers parser limits and mutations. `roaming.rs`
covers handoffs. `pmf.rs` tests management key delivery, rotation and
history. `wpa3.rs` covers both SAE methods through EAPOL and roaming.
`tests/resources.rs` checks the allocation contract.

The f33 tests `driver_sae_handles_pmk`, `supplicant_driver_sae_on_pmk_available`
and `test_write_until_pmkids` live beside their respective modules. The
driver tests in `wpa3.rs` adapt the SME's connecting and roaming events
to the public API and compare complete signed frames with independent
fixtures. The `driver_sae_rejects_sme_sae_calls` example checks at compile
time that software SAE cannot be started on a `DriverSae` request.

Run `cargo test --workspace --locked --all-features` in debug and release,
then follow the [verification commands](README.md#build-and-verify).
The portable diagnostics use the same synthetic fixtures.
