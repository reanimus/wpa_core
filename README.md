# wpa_core

**wpa_core** is a pure-Rust Personal Wi-Fi supplicant based off of Fuchsia's
wireless stack. It has been modified to support `no_std` environments with
`alloc` support and uses only Rust-native dependencies.

## Using wpa_core

The application/device platform handles access point scanning/association and
packet encryption/transmission after installing keys. `wpa_core` runs the
authentication and key exchanges and indicates when the link is ready.

Start with the [WPA2 walkthrough](INTEGRATION.md). It shows how to prepare
an association, handle driver requests and decide when to allow traffic.
The guide also covers [roaming](INTEGRATION.md#roaming),
[protected management frames](INTEGRATION.md#protected-management-frames)
and [WPA3 authentication](INTEGRATION.md#wpa3-authentication).

## Supported configurations

| Cargo feature | Personal authentication | Data cipher |
| --- | --- | --- |
| Default | WPA or WPA2 with a pre-shared key (PSK) | CCMP-128 or TKIP |
| `pmf` | WPA2 with PSK or PSK-SHA256 and required PMF | CCMP-128 |
| `wpa3` | WPA3 with SAE group 19 and required PMF | CCMP-128 |

Choose one mode per connection. There is no automatic fallback on transition
networks. WPA1 and TKIP are available for legacy compatibility.

**PMF and WPA3 have yet to be tested.** Both require a driver that enforces
management frame protection. `wpa3` includes `pmf` and requires a 32-bit or
64-bit target for P-256.

The client supports ordinary reassociation. With `wpa3`, a driver can
[supply a cached SAE key](INTEGRATION.md#driver-managed-sae-and-pmksa-caching)
that it owns.

## Out of scope

This crate does not implement 802.11r as upstream does not.

Enterprise authentication, AP service, and OWE are currently not ported.
Enterprise authentication and AP service are not a priority as this crate
is largely client focused at the moment.

## Build and verify

Build and test the default configuration from the project root. Cargo uses
the dependencies in `Cargo.lock`. No Fuchsia checkout is required.

```sh
cargo fetch --locked
cargo build --release --locked --lib
cargo test --workspace --locked
```

## Optional features, resource limits and packaging

These additional checks use rustfmt and Clippy.

```sh
cargo test --workspace --locked --features pmf
cargo test --workspace --locked --all-features
cargo test --workspace --release --locked --all-features
cargo test --release --locked --all-features --test resources -- --nocapture
cargo fmt --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo tree --locked -e normal,features
cargo package --locked --list
WPA_CORE_MUTATIONS=50000 cargo test --release --locked --all-features \
    --test host -- malformed::seeded_mutations --exact --nocapture
```

`tests/vectors.txt` is generated from this project's own deterministic
inputs and distributed under BSD-2-Clause. To verify it independently, use
`python3 tools/vectors.py`.

## Portable diagnostics

The source checkout includes `wpa_core_diagnostics`, an unpublished
`no_std` crate for [testing a target without a radio](INTEGRATION.md#portable-diagnostics).
The workspace tests run each case twice. There are 12 default cases, 14
with `pmf` and 16 with `wpa3`. Its fixed nonces and synthetic credentials
must never reach a real network.

## Releases

**wpa_core follows upstream Fuchsia releases.** The current baseline is
[Fuchsia f33](UPSTREAM.md), with documented backports. The crate uses the
same [BSD-2-Clause license](LICENSE). See [PORTING.md](PORTING.md) for the
source layout and the release update procedure.
