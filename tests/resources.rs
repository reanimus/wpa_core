// Host-only instrumentation. Independent of the production allocator.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use wpa_core::{
    Association, Disposition, EntropyError, Error, MAX_EAPOL_LEN, Mode, Pmk, RX_CAPACITY, Status,
    Submission, Supplicant,
};

mod common;
use common::{AP, MODES, STA, fixture, raw_pmk, roam_ap, vector};

#[derive(Clone, Copy, Default)]
struct Counts {
    enabled: bool,
    deny: bool,
    allocated: usize,
    freed: usize,
}

thread_local! {
    static STATS: Cell<Counts> = const { Cell::new(Counts {
        enabled: false, deny: false, allocated: 0, freed: 0
    }) };
}

struct CountingAllocator;

// SAFETY: each successful allocation and its matching deallocation go to
// System with the same unmodified layout. The test counters use no heap.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let deny = STATS.with(|cell| {
            let mut c = cell.get();
            if c.enabled {
                c.allocated += layout.size();
                cell.set(c);
            }
            c.deny
        });
        if deny {
            return std::ptr::null_mut();
        }
        // SAFETY: forwarded directly from GlobalAlloc.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        STATS.with(|cell| {
            let mut c = cell.get();
            if c.enabled {
                c.freed += layout.size();
                cell.set(c);
            }
        });
        // SAFETY: ptr was returned by System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn reservation_failure_is_recoverable() {
    STATS.set(Counts {
        enabled: true,
        deny: true,
        ..Counts::default()
    });
    let failed = Supplicant::new(|_: &mut [u8; 32]| Err(EntropyError));
    STATS.set(Counts::default());
    assert!(matches!(failed, Err(Error::Allocation)));
    let recovered = Supplicant::new(|_: &mut [u8; 32]| Err(EntropyError)).unwrap();
    assert_eq!(recovered.status(), Status::Idle);
    assert!(!recovered.ready());
}

#[test]
fn deriving_credentials_needs_no_heap() {
    STATS.set(Counts {
        enabled: true,
        ..Counts::default()
    });
    let pmk = Pmk::derive(b"password", b"IEEE").unwrap();
    let polled = Pmk::derive_while(b"password", b"IEEE", || true).unwrap();
    let first = pmk.for_ssid(b"IEEE").unwrap();
    let second = polled.for_ssid(b"IEEE").unwrap();
    drop((pmk, polled, first, second));
    let counts = STATS.replace(Counts::default());
    assert_eq!(counts.allocated, 0);
    assert_eq!(counts.freed, 0);
}

#[test]
fn session_footprint_for_all_modes() {
    for mode in MODES {
        measure_session(mode);
    }
}

fn measure_session(mode: Mode) {
    // Decode the test inputs before counting allocations in the core.
    let mut nonce: [u8; 32] = vector("snonce").try_into().unwrap();
    let source = |out: &mut [u8; 32]| {
        *out = nonce;
        nonce[0] ^= 1;
        Ok(())
    };
    let ie = fixture(mode, "ie");
    let m1 = fixture(mode, "m1");
    let m3 = fixture(mode, "m3");
    let initial_group = matches!(mode, Mode::Wpa1(_)).then(|| fixture(mode, "group"));
    let rekey = fixture(mode, "rekey");
    let bssid = roam_ap();
    let target_ie = fixture(mode, "roam_ie");
    let target_rsnxe = matches!(mode, Mode::Wpa2(_)).then(|| vector("roam_rsnxe"));
    let target_m1 = fixture(mode, "roam_m1");
    let target_m3 = fixture(mode, "roam_m3");
    let target_group = initial_group.as_ref().map(|_| fixture(mode, "roam_group"));
    let target_rekey = fixture(mode, "roam_rekey");
    let pmk = raw_pmk();

    STATS.set(Counts {
        enabled: true,
        ..Counts::default()
    });
    let mut core = Supplicant::new(source).unwrap();
    let reserved = STATS.get().allocated;
    let inline = std::mem::size_of_val(&core);
    let key = || pmk.for_ssid(b"profile").unwrap();
    let config = Association::new(mode, STA, AP, key(), &ie, None).unwrap();
    let id = core.start(config, 0).unwrap();
    assert_eq!(core.receive(id, &m1, 0), Ok(Disposition::Accepted));
    assert_eq!(core.receive(id, &m3, 0), Ok(Disposition::Queued));
    if let Some(group) = &initial_group {
        assert_eq!(core.receive(id, group, 0), Ok(Disposition::Queued));
    }
    assert_eq!(core.receive(id, &rekey, 0), Ok(Disposition::Queued));
    let mut actions = 0;
    while let Some((token, _)) = core.pending() {
        core.confirm(token, Submission::Submitted, 1).unwrap();
        actions += 1;
    }
    assert!(core.ready());
    assert_eq!(actions, if initial_group.is_some() { 7 } else { 6 });

    let target =
        Association::new(mode, STA, bssid, key(), &target_ie, target_rsnxe.as_deref()).unwrap();
    let next = core.begin_roam(id, target, 2).unwrap();
    assert_eq!(core.receive(next, &target_m1, 2), Ok(Disposition::Queued));
    assert_eq!(core.receive(next, &target_m3, 2), Ok(Disposition::Queued));
    if let Some(group) = target_group.as_ref() {
        assert_eq!(core.receive(next, group, 2), Ok(Disposition::Queued));
    }
    assert_eq!(
        core.receive(next, &target_rekey, 2),
        Ok(Disposition::Queued)
    );
    assert!(core.pending().is_none());
    core.confirm_roam(next, bssid, 3).unwrap();
    let mut target_actions = 0;
    while let Some((token, _)) = core.pending() {
        core.confirm(token, Submission::Submitted, 4).unwrap();
        target_actions += 1;
    }
    assert!(core.ready());
    assert_eq!(target_actions, actions);
    core.cancel(next).unwrap();
    drop(core);
    drop(pmk);
    let counts = STATS.replace(Counts::default());
    assert!(reserved >= RX_CAPACITY * MAX_EAPOL_LEN);
    assert_eq!(counts.allocated, reserved);
    assert_eq!(counts.freed, reserved);
    println!(
        "{mode:?} with test nonce source {inline} bytes inline, {reserved} bytes reserved on heap, no event allocations"
    );
}
