//! Portable regression checks for the public `wpa_core` API.
//!
//! This test-only crate handles public synthetic credentials and an in-memory
//! peer. It neither connects to a network nor provides production entropy.
//! Run one case at a time on any host or target with an initialized allocator.
//!
//! ```
//! for case in wpa_core_diagnostics::CASES {
//!     assert_eq!(case.run(), Ok(()), "{}", case.label);
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]

use wpa_core::{
    Action, Association, AssociationId, CONFIRM_TIMEOUT_MS, Cipher, ConfigError, Disposition,
    EntropyError, Error, Failure, KeyType, MIC_HOLD_MS, MichaelMicFailureOutcome, Mode,
    NonceSource, Pmk, Status, Submission, Supplicant,
};

/// A short, non-secret failure location for the caller to report.
pub type Outcome = Result<(), &'static str>;

/// A repeatable diagnostic using synthetic inputs.
#[derive(Debug)]
pub struct Case {
    /// Short name suitable for a runner's progress display.
    pub label: &'static str,
    run: fn() -> Outcome,
}

impl Case {
    /// Run the diagnostic with a fresh supplicant.
    ///
    /// # Errors
    ///
    /// Returns the name of the first step that failed.
    pub fn run(&self) -> Outcome {
        (self.run)()
    }
}

/// All portable diagnostics in execution order.
pub const CASES: &[Case] = &[
    Case {
        label: "WPA2 CCMP",
        run: || exchange(&CCMP, &CCMP_ROAM, &raw()),
    },
    Case {
        label: "WPA2 TKIP",
        run: || exchange(&RSN_TKIP, &RSN_TKIP_ROAM, &raw()),
    },
    Case {
        label: "WPA1 CCMP",
        run: || exchange(&WPA_CCMP, &WPA_CCMP_ROAM, &raw()),
    },
    Case {
        label: "WPA1 TKIP",
        run: || exchange(&WPA_TKIP, &WPA_TKIP_ROAM, &raw()),
    },
    Case {
        label: "PBKDF2",
        run: passphrase,
    },
    Case {
        label: "Bad MIC / replay",
        run: reject_and_retry,
    },
    Case {
        label: "Queued RX",
        run: deferred_rx,
    },
    Case {
        label: "Install failure",
        run: failed_install,
    },
    Case {
        label: "Timeout / reset",
        run: timeout_and_reset,
    },
    Case {
        label: "TKIP hold",
        run: michael,
    },
    Case {
        label: "Entropy failure",
        run: no_entropy,
    },
    Case {
        label: "PTK0 denial",
        run: refuse_rekey,
    },
    #[cfg(feature = "pmf")]
    Case {
        label: "WPA2 PMF",
        run: protected::psk,
    },
    #[cfg(feature = "pmf")]
    Case {
        label: "WPA2 PSK-SHA256",
        run: protected::psk_sha256,
    },
    #[cfg(feature = "wpa3")]
    Case {
        label: "WPA3 SAE loop",
        run: protected::sae_loop,
    },
    #[cfg(feature = "wpa3")]
    Case {
        label: "WPA3 SAE H2E",
        run: protected::sae_h2e,
    },
    #[cfg(feature = "owe")]
    Case {
        label: "Enhanced Open OWE",
        run: protected::owe,
    },
];

const STA: [u8; 6] = [0x02, 0xca, 0x11, 0xab, 0x1e, 0x01];
const AP: [u8; 6] = [0x06, 0xde, 0xca, 0xfb, 0xad, 0x02];

macro_rules! vector {
    ($($part:literal),+) => {
        include_bytes!(env!(concat!("WPA_TEST_", $($part),+)))
    };
}

struct Trace {
    mode: Mode,
    ie: &'static [u8],
    m1: &'static [u8],
    m2: &'static [u8],
    m3: &'static [u8],
    m4: &'static [u8],
    ptk: &'static [u8],
    gtk: &'static [u8],
    group: Option<(&'static [u8], &'static [u8])>,
    rekey: &'static [u8],
    rekey_reply: &'static [u8],
    new_gtk: &'static [u8],
}

macro_rules! trace {
    ($name:literal, $mode:expr, $group:expr) => {
        Trace {
            mode: $mode,
            ie: vector!($name, "_ie"),
            m1: vector!($name, "_m1"),
            m2: vector!($name, "_m2"),
            m3: vector!($name, "_m3"),
            m4: vector!($name, "_m4"),
            ptk: vector!($name, "_ptk"),
            gtk: vector!($name, "_gtk"),
            group: $group,
            rekey: vector!($name, "_rekey"),
            rekey_reply: vector!($name, "_rekey_reply"),
            new_gtk: vector!($name, "_newgtk"),
        }
    };
    ($name:literal, $cipher:expr) => {
        trace!(
            $name,
            Mode::Wpa1($cipher),
            Some((vector!($name, "_group"), vector!($name, "_group_reply")))
        )
    };
}

#[cfg(feature = "pmf")]
mod protected;

static CCMP: Trace = trace!("ccmp", Mode::Wpa2(Cipher::Ccmp128), None);
static RSN_TKIP: Trace = trace!("rsn_tkip", Mode::Wpa2(Cipher::Tkip), None);
static WPA_CCMP: Trace = trace!("wpa_ccmp", Cipher::Ccmp128);
static WPA_TKIP: Trace = trace!("wpa_tkip", Cipher::Tkip);
static DERIVED: Trace = trace!("derived", Mode::Wpa2(Cipher::Ccmp128), None);
static CCMP_ROAM: Trace = trace!("ccmp_roam", Mode::Wpa2(Cipher::Ccmp128), None);
static RSN_TKIP_ROAM: Trace = trace!("rsn_tkip_roam", Mode::Wpa2(Cipher::Tkip), None);
static WPA_CCMP_ROAM: Trace = trace!("wpa_ccmp_roam", Cipher::Ccmp128);
static WPA_TKIP_ROAM: Trace = trace!("wpa_tkip_roam", Cipher::Tkip);
static DERIVED_ROAM: Trace = trace!("derived_roam", Mode::Wpa2(Cipher::Ccmp128), None);

fn raw() -> Pmk {
    Pmk::new(*vector!("pmk"))
}

struct TestNonce(u8);

impl NonceSource for TestNonce {
    fn fill_nonce(&mut self, nonce: &mut [u8; 32]) -> Result<(), EntropyError> {
        *nonce = *vector!("snonce");
        nonce[0] ^= self.0;
        self.0 = self.0.checked_add(1).ok_or(EntropyError)?;
        Ok(())
    }
}

fn check(passed: bool, stage: &'static str) -> Outcome {
    if passed { Ok(()) } else { Err(stage) }
}

fn config(t: &Trace, pmk: Pmk) -> Result<Association, &'static str> {
    Association::new(t.mode, STA, AP, pmk, t.ie, None).map_err(|_| "AP credentials")
}

fn target(t: &Trace, pmk: Pmk) -> Result<Association, &'static str> {
    let xe = matches!(t.mode, Mode::Wpa2(_)).then_some(&vector!("roam_rsnxe")[..]);
    Association::new(t.mode, STA, *vector!("roam_ap"), pmk, t.ie, xe)
        .map_err(|_| "roam credentials")
}

struct Driver {
    core: Supplicant<TestNonce>,
    id: AssociationId,
    cipher: Cipher,
}

impl Driver {
    fn start(t: &Trace, pmk: Pmk) -> Result<Self, &'static str> {
        Self::with_association(t, config(t, pmk)?)
    }

    fn with_association(t: &Trace, association: Association) -> Result<Self, &'static str> {
        let mut core = Supplicant::new(TestNonce(0)).map_err(|_| "RX allocation")?;
        let id = core.start(association, 0).map_err(|_| "start")?;
        Ok(Self {
            core,
            id,
            cipher: t.mode.cipher(),
        })
    }

    fn rx(&mut self, bytes: &[u8], expected: Disposition, stage: &'static str) -> Outcome {
        check(self.core.receive(self.id, bytes, 0) == Ok(expected), stage)
    }

    fn tx(&mut self, bytes: &[u8], stage: &'static str) -> Outcome {
        let Some((token, Action::Transmit(actual))) = self.core.pending() else {
            return Err(stage);
        };
        check(!self.core.ready() && bytes == actual, stage)?;
        self.core
            .confirm(token, Submission::Submitted, 0)
            .map_err(|_| stage)
    }

    fn install(&mut self, kind: KeyType, index: u8, rsc: [u8; 8], bytes: &[u8]) -> Outcome {
        let Some((token, Action::Install(key))) = self.core.pending() else {
            return Err("missing key");
        };
        check(!self.core.ready(), "early gate")?;
        check(
            key.cipher == self.cipher && key.kind == kind && key.index == index,
            "key slot",
        )?;
        check(key.rsc == rsc, "key RSC")?;
        let actual = key.bytes();
        check(
            actual.len() == bytes.len() && actual[..16] == bytes[..16],
            "temporal key",
        )?;
        if self.cipher == Cipher::Tkip {
            // Fixture keys are authenticator-oriented. The station driver
            // needs its transmit MIC key first, for both PTK and GTK.
            check(
                actual[16..24] == bytes[24..] && actual[24..] == bytes[16..24],
                "MIC order",
            )?;
        }
        self.core
            .confirm(token, Submission::Submitted, 0)
            .map_err(|_| "key confirm")
    }

    fn initial_keys(&mut self, t: &Trace) -> Outcome {
        self.tx(t.m4, "M4")?;
        let rsc = *vector!("initial_rsc");
        let pairwise_rsc = if t.group.is_some() { rsc } else { [0; 8] };
        self.install(KeyType::Pairwise, 0, pairwise_rsc, &t.ptk[32..])?;
        if let Some((group, _)) = t.group {
            check(
                !self.core.ready() && self.core.pending().is_none(),
                "WPA1 gate",
            )?;
            self.rx(group, Disposition::Accepted, "initial GTK")?;
        }
        self.install(KeyType::Group, 1, rsc, t.gtk)?;
        if let Some((_, reply)) = t.group {
            self.tx(reply, "group reply")?;
        }
        Ok(())
    }

    fn finish_renewal(&mut self, t: &Trace) -> Outcome {
        self.install(KeyType::Group, 2, *vector!("rotated_rsc"), t.new_gtk)?;
        self.tx(t.rekey_reply, "rekey reply")?;
        check(
            self.core.ready() && self.core.pending().is_none(),
            "rekey gate",
        )
    }

    fn renew(&mut self, t: &Trace) -> Outcome {
        self.rx(t.rekey, Disposition::Accepted, "rekey")?;
        self.finish_renewal(t)?;
        self.rx(t.rekey, Disposition::Discarded, "replay")?;
        check(
            self.core.ready() && self.core.pending().is_none(),
            "reinstall",
        )
    }
}

fn established(t: &Trace, pmk: Pmk) -> Result<Driver, &'static str> {
    let mut d = Driver::start(t, pmk)?;
    d.rx(t.m1, Disposition::Accepted, "M1")?;
    d.tx(t.m2, "M2")?;
    d.rx(t.m3, Disposition::Accepted, "M3")?;
    d.initial_keys(t)?;
    check(
        d.core.ready() && d.core.status() == Status::Established,
        "initial gate",
    )?;
    Ok(d)
}

fn exchange(t: &Trace, next: &Trace, pmk: &Pmk) -> Outcome {
    let key = || pmk.for_ssid(b"IEEE").map_err(|_| "SSID");
    let mut d = established(t, key()?)?;
    d.renew(t)?;
    let old = d.id;
    d.id = d
        .core
        .begin_roam(old, target(next, key()?)?, 0)
        .map_err(|_| "begin roam")?;
    check(d.core.cancel(old) == Err(Error::StaleEvent), "old AP")?;
    d.rx(next.m1, Disposition::Queued, "early M1")?;
    check(!d.core.ready() && d.core.pending().is_none(), "roam gate")?;
    d.core
        .confirm_roam(d.id, *vector!("roam_ap"), 0)
        .map_err(|_| "confirm roam")?;
    d.tx(next.m2, "roam M2")?;
    d.rx(next.m3, Disposition::Accepted, "roam M3")?;
    d.initial_keys(next)?;
    check(d.core.ready(), "roam keys")?;
    d.renew(next)?;
    d.core.cancel(d.id).map_err(|_| "cancel")?;
    check(
        !d.core.ready() && d.core.status() == Status::Idle,
        "cleanup",
    )
}

fn passphrase() -> Outcome {
    check(
        matches!(
            Pmk::derive_while(b"password", b"IEEE", || false),
            Err(ConfigError::Cancelled)
        ),
        "KDF cancel",
    )?;
    let pmk = Pmk::derive(b"password", b"IEEE").map_err(|_| "derive")?;
    exchange(&DERIVED, &DERIVED_ROAM, &pmk)
}

fn reject_and_retry() -> Outcome {
    let mut d = Driver::start(&CCMP, raw())?;
    d.rx(CCMP.m1, Disposition::Accepted, "M1")?;
    d.tx(CCMP.m2, "M2")?;
    let mut bad = *vector!("ccmp_m3");
    bad[81] ^= 1;
    d.rx(&bad, Disposition::Discarded, "bad MIC")?;
    check(!d.core.ready() && d.core.pending().is_none(), "MIC gate")?;
    d.rx(CCMP.m3, Disposition::Accepted, "valid M3")?;
    d.initial_keys(&CCMP)?;
    d.rx(CCMP.m3, Disposition::Discarded, "M3 replay")?;
    check(
        d.core.ready() && d.core.pending().is_none(),
        "PTK reinstall",
    )?;
    // A new authenticated group frame repeats the M3 key in the same
    // slot with a different RSC. Only a reply is permitted.
    d.rx(
        vector!("ccmp_same_initial"),
        Disposition::Accepted,
        "repeat GTK",
    )?;
    d.tx(CCMP.rekey_reply, "GTK reinstall")?;
    check(d.core.ready() && d.core.pending().is_none(), "GTK gate")
}

fn deferred_rx() -> Outcome {
    let mut d = Driver::start(&CCMP, raw())?;
    d.rx(CCMP.m1, Disposition::Accepted, "M1")?;
    d.rx(CCMP.m3, Disposition::Queued, "queue M3")?;
    d.rx(CCMP.rekey, Disposition::Queued, "queue rekey")?;
    d.tx(CCMP.m2, "M2")?;
    d.initial_keys(&CCMP)?;
    d.finish_renewal(&CCMP)
}

fn failed_install() -> Outcome {
    let mut d = established(&CCMP, raw())?;
    d.rx(CCMP.rekey, Disposition::Accepted, "rekey")?;
    let Some((token, Action::Install(_))) = d.core.pending() else {
        return Err("rekey action");
    };
    check(
        d.core.confirm(token, Submission::Failed, 1)
            == Err(Error::Recovery(Failure::KeyInstallation)),
        "key failure",
    )?;
    check(
        !d.core.ready() && d.core.pending().is_none(),
        "failure gate",
    )
}

fn no_entropy() -> Outcome {
    let mut core =
        Supplicant::new(|_: &mut [u8; 32]| Err(EntropyError)).map_err(|_| "RX allocation")?;
    let id = core.start(config(&CCMP, raw())?, 0).map_err(|_| "start")?;
    check(
        core.receive(id, CCMP.m1, 1) == Err(Error::Recovery(Failure::Entropy)),
        "entropy",
    )?;
    check(core.pending().is_none() && !core.ready(), "sent M2")
}

fn refuse_rekey() -> Outcome {
    let mut d = established(&CCMP, raw())?;
    d.rx(CCMP.m1, Disposition::Discarded, "replayed M1")?;
    check(d.core.ready(), "replay gate")?;
    let mut fresh = *vector!("ccmp_m1");
    fresh[9..17].copy_from_slice(&8u64.to_be_bytes());
    check(
        d.core.receive(d.id, &fresh, 1) == Err(Error::Recovery(Failure::PairwiseRekey)),
        "PTK0 allowed",
    )?;
    check(!d.core.ready() && d.core.pending().is_none(), "PTK0 gate")
}

fn timeout_and_reset() -> Outcome {
    let mut d = Driver::start(&CCMP, raw())?;
    d.rx(CCMP.m1, Disposition::Accepted, "M1")?;
    let (old, _) = d.core.pending().ok_or("missing M2")?;
    let now = CONFIRM_TIMEOUT_MS;
    check(
        d.core.tick(now) == Err(Error::Recovery(Failure::ConfirmationTimeout)),
        "deadline",
    )?;
    let fresh = d
        .core
        .start(target(&CCMP_ROAM, raw())?, now)
        .map_err(|_| "restart")?;
    check(
        d.core.receive(fresh, CCMP_ROAM.m1, now) == Ok(Disposition::Accepted),
        "new M1",
    )?;
    check(
        d.core.confirm(old, Submission::Submitted, now) == Err(Error::StaleEvent),
        "stale",
    )?;
    let Some((current, Action::Transmit(bytes))) = d.core.pending() else {
        return Err("M2 lost");
    };
    check(bytes == CCMP_ROAM.m2 && current != old, "fresh M2")?;
    d.core.cancel(fresh).map_err(|_| "cancel")?;
    check(!d.core.ready() && d.core.pending().is_none(), "cancel gate")?;
    check(
        d.core.confirm(current, Submission::Submitted, now) == Err(Error::StaleEvent),
        "late TX",
    )
}

fn michael() -> Outcome {
    let mut d = established(&WPA_TKIP, raw())?;
    check(
        d.core.michael_mic_failure(d.id, KeyType::Group, 1)
            == Ok(MichaelMicFailureOutcome::Reported),
        "MIC event",
    )?;
    let Some((token, Action::Transmit(report))) = d.core.pending() else {
        return Err("no MIC report");
    };
    check(
        !d.core.ready() && report == vector!("wpa_tkip_michael"),
        "MIC report",
    )?;
    check(
        d.core.confirm(token, Submission::Submitted, 2)
            == Err(Error::Recovery(Failure::MichaelMicFailure)),
        "MIC recovery",
    )?;
    let until = 1 + MIC_HOLD_MS;
    check(
        d.core.start(config(&WPA_TKIP, raw())?, until - 1) == Err(Error::HoldUntil(until)),
        "hold",
    )?;
    d.core
        .start(config(&WPA_TKIP, raw())?, until)
        .map_err(|_| "hold end")?;
    check(
        !d.core.ready() && d.core.hold_until_ms().is_none(),
        "restart gate",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_all_cases_twice() {
        for _ in 0..2 {
            for case in CASES {
                assert_eq!(case.run(), Ok(()), "{}", case.label);
            }
        }
    }
}
