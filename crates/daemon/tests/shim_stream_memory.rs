//! `ShimStream` memory is bounded by one frame, whatever one `push` delivers.
//! A counting allocator measures what `push` allocates on the calling thread.

use daemon::request_actor::{ShimEvent, ShimStream};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATED.try_with(|c| c.set(c.get() + layout.size()));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = ALLOCATED.try_with(|c| c.set(c.get() + new_size));
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const IID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const ONE_MIB: usize = 1 << 20;

/// Bytes allocated on this thread while `f` runs.
fn allocated<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCATED.with(|c| c.get());
    let out = f();
    (out, ALLOCATED.with(|c| c.get()) - before)
}

/// A COMMIT frame for IID (§3.2: magic, version 3, type 0x04, flags, ipc_id, len 0).
fn commit() -> Vec<u8> {
    let mut f = b"PPAM".to_vec();
    f.extend_from_slice(&[3, 0x04, 0, 0]);
    f.extend_from_slice(&IID);
    f.extend_from_slice(&[0, 0]);
    f
}

#[test]
fn garbage_is_refused_at_its_header_without_buffering_it() {
    let input = vec![0xAA; ONE_MIB];
    let mut s = ShimStream::new(IID);
    let (events, bytes) = allocated(|| s.push(&input).expect("push"));
    assert_eq!(events, vec![ShimEvent::Other]);
    assert!(bytes < 1024, "push allocated {bytes} bytes for 1 MiB of garbage");
    let (more, bytes) = allocated(|| s.push(&input).expect("push"));
    assert!(more.is_empty() && bytes == 0, "the stream ended; allocated {bytes}");
}

#[test]
fn a_frame_body_is_never_read_past_its_header_limit() {
    // A header announcing a 582-byte BEGIN body, then 1 MiB: the BEGIN (a
    // second BEGIN is Other) ends the stream after exactly one frame.
    let mut begin = b"PPAM".to_vec();
    begin.extend_from_slice(&[3, 0x01, 0, 0]);
    begin.extend_from_slice(&IID);
    begin.extend_from_slice(&582u16.to_be_bytes());
    begin.resize(ONE_MIB, b'a');
    let mut s = ShimStream::new(IID);
    let (events, bytes) = allocated(|| s.push(&begin).expect("push"));
    assert_eq!(events, vec![ShimEvent::Other]);
    assert!(bytes < 1024, "push allocated {bytes} bytes");
}

#[test]
fn many_frames_in_one_push_cost_only_their_events() {
    let one = commit();
    let n = ONE_MIB / one.len();
    let input: Vec<u8> = one.iter().copied().cycle().take(n * one.len()).collect();
    let mut s = ShimStream::new(IID);
    let (events, bytes) = allocated(|| s.push(&input).expect("push"));
    assert_eq!(events.len(), n);
    assert!(events.iter().all(|e| *e == ShimEvent::Commit));
    // The event vector (one byte per event, grown by doubling) and nothing
    // proportional to the input bytes themselves.
    assert!(bytes <= 4 * n, "push allocated {bytes} bytes for {n} events");
}
