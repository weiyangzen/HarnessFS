use hfs_community_reproduce::{PrebuiltSeccompFilter, SeccompArch};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct TrackingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOCATION_COUNT: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOCATION_COUNT.with(|count| count.set(count.get() + 1));
            }
        });
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOCATION_COUNT.with(|count| count.set(count.get() + 1));
            }
        });
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOCATION_COUNT.with(|count| count.set(count.get() + 1));
            }
        });
        System.realloc(ptr, layout, new_size)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static GLOBAL: TrackingAllocator = TrackingAllocator;

fn count_heap_allocations<R>(f: impl FnOnce() -> R) -> (R, usize) {
    ALLOCATION_COUNT.with(|c| c.set(0));
    COUNTING_ENABLED.with(|e| e.set(true));
    let out = f();
    COUNTING_ENABLED.with(|e| e.set(false));
    let count = ALLOCATION_COUNT.with(|c| c.get());
    (out, count)
}

#[test]
fn prebuilt_seccomp_pre_exec_performs_zero_heap_allocations() {
    for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
        // Pre-build BEFORE fork():
        let prebuilt = PrebuiltSeccompFilter::build(arch).unwrap();

        // 1. Success path inside simulated forked child pre_exec:
        let mut calls = 0usize;
        let (ok_res, ok_allocs) = count_heap_allocations(|| {
            prebuilt.install_with(|opt, arg2, arg3| {
                calls += 1;
                if calls == 1 {
                    assert_eq!(opt, 38);
                    assert_eq!(arg2, 1);
                    0
                } else {
                    assert_eq!(opt, 22);
                    assert_eq!(arg2, 2);
                    assert_ne!(arg3, 0);
                    0
                }
            })
        });
        assert!(ok_res.is_ok());
        assert_eq!(calls, 2);
        assert_eq!(
            ok_allocs, 0,
            "pre_exec success path allocated {ok_allocs} times on heap for {arch:?}"
        );

        // 2. Failure path (PR_SET_SECCOMP error) inside simulated forked child pre_exec:
        let (err_res, err_allocs) = count_heap_allocations(|| {
            prebuilt.install_with(|opt, _, _| if opt == 38 { 0 } else { -1 })
        });
        assert!(err_res.is_err());
        assert_eq!(
            err_allocs, 0,
            "pre_exec error path allocated {err_allocs} times on heap for {arch:?}"
        );
    }
}
