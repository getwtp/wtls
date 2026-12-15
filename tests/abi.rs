//! The boundary the worker calls, exercised natively: the same exports, the
//! same pointer arithmetic, so a broken edge shows up here and not in Chrome.

use wtls::abi::{
    wts_alloc, wts_dealloc, wts_error, wts_feed, wts_free, wts_new, wts_state, wts_take,
    BAD_ARGUMENT, FAILED, HANDSHAKING,
};

fn open(host: &str) -> u32 {
    unsafe { wts_new(host.as_ptr(), host.len()) }
}

#[test]
fn a_new_session_hands_out_a_client_hello() {
    let handle = open("localhost");
    assert_ne!(handle, 0, "a usable host has to get a handle");
    assert_eq!(wts_state(handle), HANDSHAKING);

    let out = wts_alloc(16384);
    assert!(!out.is_null());
    let n = unsafe { wts_take(handle, out, 16384) };
    assert!(n > 0, "the handshake wants to send something");
    let hello = unsafe { std::slice::from_raw_parts(out, n as usize) };
    assert_eq!(hello[0], 22, "a handshake record");
    assert_eq!(hello[5], 1, "a ClientHello");

    wts_free(handle);
    unsafe { wts_dealloc(out, 16384) };
}

#[test]
fn a_small_buffer_is_slow_rather_than_lossy() {
    let mut handle = open("localhost");
    let small = wts_alloc(16);
    let mut total = 0usize;
    loop {
        let n = unsafe { wts_take(handle, small, 16) };
        if n == 0 {
            break;
        }
        assert!(n <= 16, "a take never overruns the buffer");
        total += n as usize;
    }

    let whole = wts_alloc(16384);
    let one_go = unsafe { wts_take(handle, whole, 16384) };
    assert_eq!(one_go, 0, "the queue is empty once it has been drained");
    wts_free(handle);

    // A second session produces the same size ClientHello, so the fragments
    // have to add up to it.
    handle = open("localhost");
    let n = unsafe { wts_take(handle, whole, 16384) };
    assert_eq!(total, n as usize);
    assert!(total > 0);

    wts_free(handle);
    unsafe {
        wts_dealloc(small, 16);
        wts_dealloc(whole, 16384);
    }
}

#[test]
fn a_fatal_alert_fails_the_session_with_a_reason() {
    let handle = open("localhost");
    // A fatal alert (level 2, handshake_failure) while the handshake is still
    // running: the module has to report it, not swallow it.
    let garbage = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    let result = unsafe { wts_feed(handle, garbage.as_ptr(), garbage.len()) };
    assert_eq!(result, BAD_ARGUMENT);
    assert_eq!(wts_state(handle), FAILED);

    let out = wts_alloc(256);
    let n = unsafe { wts_error(handle, out, 256) };
    assert!(n > 0, "a failed session says why");
    let text = std::str::from_utf8(unsafe { std::slice::from_raw_parts(out, n as usize) }).unwrap();
    assert!(!text.is_empty());

    wts_free(handle);
    unsafe { wts_dealloc(out, 256) };
}

#[test]
fn a_host_name_the_host_cannot_supply_gets_no_handle() {
    assert_eq!(open(""), 0);
    assert_eq!(unsafe { wts_new(std::ptr::null(), 4) }, 0);
}

#[test]
fn a_freed_handle_is_not_a_session() {
    let handle = open("localhost");
    wts_free(handle);
    assert_eq!(wts_state(handle), FAILED);
    let out = wts_alloc(16);
    assert!(unsafe { wts_take(handle, out, 16) } < 0);
    unsafe { wts_dealloc(out, 16) };
}
