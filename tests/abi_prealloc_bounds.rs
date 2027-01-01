// Copyright (C) 2026 quip.network
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Regression tests ensuring ABI array decoders validate the declared array
//! length against the remaining input buffer before pre-allocating `Vec`s.

use hashsigs_rs::profile::Profile;
use hashsigs_rs::profiles::selected::SelectedProfile;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

struct TrackingAllocator;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: every method delegates directly to `System`, so this allocator
// upholds the `GlobalAlloc` contract exactly as `System` does.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::SeqCst);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::SeqCst);
        unsafe { System.alloc_zeroed(layout) }
    }
}

#[global_allocator]
static GLOBAL: TrackingAllocator = TrackingAllocator;

static MEASURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn measured<T>(f: impl FnOnce() -> T) -> (T, u64, u64) {
    let count_before = ALLOC_COUNT.load(Ordering::SeqCst);
    let bytes_before = ALLOC_BYTES.load(Ordering::SeqCst);
    let result = f();
    let count = ALLOC_COUNT.load(Ordering::SeqCst) - count_before;
    let bytes = ALLOC_BYTES.load(Ordering::SeqCst) - bytes_before;
    (result, count, bytes)
}

fn word_from_usize(value: usize) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&(value as u64).to_be_bytes());
    word
}

#[test]
fn truncated_stateful_signature_does_not_preallocate_auth_path() {
    let _guard = MEASURE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Build a 224-byte truncated `SHRINCS.Signature`:
    //   [0..32]    outer offset -> 32
    //   [32..64]   randomizer
    //   [64..96]   counter = 0
    //   [96..128]  chains offset (rel to body) = 128 -> [160..192]
    //   [128..160] auth_path offset (rel to body) = 160 -> [192..224]
    //   [160..192] chains.len = 0
    //   [192..224] auth_path.len = 4096 (MAX_STATEFUL_SIGNATURES_LIMIT), 0 element bytes follow
    let mut data = Vec::with_capacity(224);
    data.extend_from_slice(&word_from_usize(32)); // outer offset
    data.extend_from_slice(&[0u8; 32]); // randomizer
    data.extend_from_slice(&word_from_usize(0)); // counter
    data.extend_from_slice(&word_from_usize(128)); // chains offset
    data.extend_from_slice(&word_from_usize(160)); // auth_path offset
    data.extend_from_slice(&word_from_usize(0)); // chains.len = 0
    data.extend_from_slice(&word_from_usize(4096)); // auth_path.len = 4096 (truncated!)

    let (decoded, allocs, bytes) =
        measured(|| hashsigs_rs::shrincs::Signature::from_bytes::<SelectedProfile>(&data));

    assert!(decoded.is_none(), "truncated signature must be rejected");
    assert_eq!(
        allocs, 0,
        "decode_array_bytes32 must not pre-allocate before bounds check (allocated {allocs}x / {bytes} bytes)"
    );
}

#[test]
fn truncated_stateless_signature_does_not_preallocate_fors_entries() {
    let _guard = MEASURE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Build a truncated `SPHINCSPlusC.Signature` whose `fors.entries` claims
    // `SelectedProfile::NUM_FORS_TREES` entries with zero offset-table bytes:
    //   [0..32]    outer offset -> 32
    //   [32..64]   fors offset (rel to body) = 64 -> [96..]
    //   [64..96]   hypertree offset (unused)
    //   [96..128]  fors.randomizer offset (rel to fors) = 96 -> [192..256]
    //   [128..160] fors.counter = 0
    //   [160..192] fors.entries offset (rel to fors) = 160 -> [256..288]
    //   [192..224] fors.randomizer len = 32
    //   [224..256] fors.randomizer bytes (32 bytes)
    //   [256..288] fors.entries.len = NUM_FORS_TREES (no offset table follows!)
    let mut data = Vec::with_capacity(288);
    data.extend_from_slice(&word_from_usize(32)); // outer offset
    data.extend_from_slice(&word_from_usize(64)); // fors offset
    data.extend_from_slice(&word_from_usize(0)); // hypertree offset
    data.extend_from_slice(&word_from_usize(96)); // fors.randomizer offset
    data.extend_from_slice(&word_from_usize(0)); // fors.counter
    data.extend_from_slice(&word_from_usize(160)); // fors.entries offset
    data.extend_from_slice(&word_from_usize(32)); // fors.randomizer len
    data.extend_from_slice(&[0u8; 32]); // fors.randomizer bytes
    data.extend_from_slice(&word_from_usize(SelectedProfile::NUM_FORS_TREES as usize)); // truncated!

    let (decoded, allocs, bytes) =
        measured(|| hashsigs_rs::sphincs_plus_c::Signature::from_bytes::<SelectedProfile>(&data));

    assert!(decoded.is_none(), "truncated signature must be rejected");
    // Only the 32-byte `fors.randomizer` temporary Vec may allocate (1 alloc, 32 bytes).
    // `decode_dynamic_array` must NOT allocate `starts` before checking offset_table_end.
    assert!(
        allocs <= 1 && bytes <= 32,
        "decode_dynamic_array must not pre-allocate before bounds check (allocated {allocs}x / {bytes} bytes)"
    );
}
