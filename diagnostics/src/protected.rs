//! PMF, SAE and OWE exchanges against the synthetic peer in tools/vectors.py.
use super::*;
#[cfg(feature = "wpa3")]
use wpa_core::{AuthFrameRx, DriverSae, PmksaCaching, PweMethod, Sae, SaeStatus};

struct Protected {
    trace: Trace,
    station: &'static [u8],
    missing: &'static [u8],
    igtk: &'static [u8; 16],
    ipn: &'static [u8; 6],
    new_igtk: &'static [u8; 16],
    new_ipn: &'static [u8; 6],
}

macro_rules! protected {
    ($name:literal, $mode:expr) => {
        Protected {
            trace: trace!($name, $mode, None),
            station: vector!($name, "_station"),
            missing: vector!($name, "_missing"),
            igtk: vector!($name, "_igtk"),
            ipn: vector!($name, "_ipn"),
            new_igtk: vector!($name, "_newigtk"),
            new_ipn: vector!($name, "_newipn"),
        }
    };
}

pub(super) fn psk() -> Outcome {
    static T: Protected = protected!("pmf", Mode::Wpa2Pmf);
    exchange(&T, config(&T.trace, raw())?)
}

pub(super) fn psk_sha256() -> Outcome {
    static T: Protected = protected!("psk256", Mode::Wpa2PmfSha256);
    exchange(&T, config(&T.trace, raw())?)
}

#[cfg(feature = "owe")]
pub(super) fn owe() -> Outcome {
    static T: Protected = protected!("owe", Mode::Owe);
    let mut source = |out: &mut [u8; 32]| {
        *out = *vector!("owe_private");
        Ok(())
    };
    let request = wpa_core::Owe::new(STA, AP, b"Enhanced\0Open", T.trace.ie, None, &mut source)
        .map_err(|_| "OWE setup")?;
    check(
        request.association_ies() == vector!("owe_request"),
        "OWE public key",
    )?;
    let association = request
        .on_association_response(AP, vector!("owe_response"))
        .map_err(|_| "OWE response")?;
    exchange(&T, association)
}

fn install_igtk(d: &mut Driver, slot: u16, ipn: &[u8; 6], bytes: &[u8; 16]) -> Outcome {
    let Some((token, Action::InstallIgtk(key))) = d.core.pending() else {
        return Err("missing IGTK");
    };
    check(!d.core.ready(), "early PMF gate")?;
    check(key.key_id == slot && &key.ipn == ipn, "IGTK slot/IPN")?;
    check(key.bytes() == bytes, "IGTK value")?;
    d.core
        .confirm(token, Submission::Submitted, 0)
        .map_err(|_| "IGTK confirm")
}

fn exchange(case: &Protected, association: Association) -> Outcome {
    check(association.station_ies() == case.station, "station IEs")?;
    handshake(case, association, case.trace.m2)
}

fn handshake(case: &Protected, association: Association, m2: &[u8]) -> Outcome {
    let t = &case.trace;
    let mut d = Driver::with_association(t, association)?;
    d.rx(t.m1, Disposition::Accepted, "M1")?;
    d.tx(m2, "M2")?;
    d.rx(case.missing, Disposition::Discarded, "no IGTK")?;
    check(
        !d.core.ready() && d.core.pending().is_none(),
        "partial install",
    )?;
    d.rx(t.m3, Disposition::Accepted, "M3")?;
    d.initial_keys(t)?;
    install_igtk(&mut d, 4, case.ipn, case.igtk)?;
    check(d.core.ready(), "PMF gate")?;
    d.rx(t.rekey, Disposition::Accepted, "rekey")?;
    d.install(KeyType::Group, 2, *vector!("rotated_rsc"), t.new_gtk)?;
    install_igtk(&mut d, 5, case.new_ipn, case.new_igtk)?;
    d.tx(t.rekey_reply, "rekey reply")?;
    d.rx(t.rekey, Disposition::Discarded, "PMF replay")?;
    check(
        d.core.ready() && d.core.pending().is_none(),
        "PMF reinstall",
    )
}

#[cfg(feature = "wpa3")]
struct SaeTrace {
    protected: Protected,
    ssid: &'static [u8],
    password: &'static [u8],
    rand: &'static [u8; 32],
    mask: &'static [u8; 32],
    commit: &'static [u8],
    peer_commit: &'static [u8],
    confirm: &'static [u8],
    peer_confirm: &'static [u8],
    pmk: &'static [u8; 32],
    pmkid: &'static [u8; 16],
    cached_station: &'static [u8],
    cached_m2: &'static [u8],
}

#[cfg(feature = "wpa3")]
macro_rules! sae_trace {
    ($name:literal, $method:expr) => {
        SaeTrace {
            protected: protected!($name, Mode::Wpa3($method)),
            ssid: vector!($name, "_ssid"),
            password: vector!($name, "_password"),
            rand: vector!($name, "_sta_rand"),
            mask: vector!($name, "_sta_mask"),
            commit: vector!($name, "_sta_commit"),
            peer_commit: vector!($name, "_ap_commit"),
            confirm: vector!($name, "_sta_confirm"),
            peer_confirm: vector!($name, "_ap_confirm"),
            pmk: vector!($name, "_pmk"),
            pmkid: vector!($name, "_pmkid"),
            cached_station: vector!($name, "_cached_station"),
            cached_m2: vector!($name, "_cached_m2"),
        }
    };
}

#[cfg(feature = "wpa3")]
pub(super) fn sae_loop() -> Outcome {
    static T: SaeTrace = sae_trace!("sae", PweMethod::Loop);
    sae(&T, None, 0)
}

#[cfg(feature = "wpa3")]
pub(super) fn sae_h2e() -> Outcome {
    static T: SaeTrace = sae_trace!("h2e", PweMethod::Direct);
    sae(&T, Some(&[244, 1, 32]), 126)
}

#[cfg(feature = "wpa3")]
fn sae(t: &SaeTrace, xe: Option<&[u8]>, code: u16) -> Outcome {
    exchange(&t.protected, authenticate(t, xe, code)?)?;
    let driver = DriverSae::new(
        STA,
        AP,
        t.ssid,
        t.protected.trace.ie,
        xe,
        PmksaCaching::Enabled,
    )
    .map_err(|_| "driver SAE setup")?;
    let cached = driver.on_pmk_available(t.pmk, t.pmkid);
    check(cached.station_ies() == t.cached_station, "PMKID in RSNE")?;
    handshake(&t.protected, cached, t.cached_m2)
}

#[cfg(feature = "wpa3")]
fn authenticate(t: &SaeTrace, xe: Option<&[u8]>, code: u16) -> Result<Association, &'static str> {
    let mut samples = [t.rand, t.mask].into_iter();
    let mut source = |out: &mut [u8; 32]| {
        *out = *samples.next().ok_or(EntropyError)?;
        Ok(())
    };
    let mut sae = Sae::new(
        STA,
        AP,
        t.ssid,
        t.password,
        t.protected.trace.ie,
        xe,
        &mut source,
    )
    .map_err(|_| "SAE setup")?;
    check(sae.mode() == t.protected.trace.mode, "PWE method")?;
    let first = sae.initiate_sae();
    let [commit] = first.frames() else {
        return Err("no commit");
    };
    check(
        commit.seq == 1 && commit.status_code == code && commit.body() == t.commit,
        "SAE commit",
    )?;
    let reply = sae.handle_frame(
        AP,
        AuthFrameRx {
            seq: 1,
            status_code: code,
            body: t.peer_commit,
        },
    );
    let [confirm] = reply.frames() else {
        return Err("no confirm");
    };
    check(
        confirm.seq == 2 && confirm.status_code == 0 && confirm.body() == t.confirm,
        "SAE confirm",
    )?;
    check(sae.take_association().is_none(), "early PMK")?;
    let success = sae.handle_frame(
        AP,
        AuthFrameRx {
            seq: 2,
            status_code: 0,
            body: t.peer_confirm,
        },
    );
    check(
        success.status == SaeStatus::Accepted && success.frames().is_empty(),
        "peer confirm",
    )?;
    sae.take_association().ok_or("SAE key")
}
