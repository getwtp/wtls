//! The WASM boundary, in the translator's shape: integers and pointers into
//! linear memory, no Rust types across it, no panics that can be avoided.
//!
//! The host pattern:
//!
//! ```ignore
//! let out = wts_alloc(16384);          // ciphertext comes out here
//! let h = wts_new(host_ptr, host_len);  // 0 when the host is unusable
//! // handshake: take what it wants to send, feed what arrives
//! while wts_state(h) == 0 {
//!     let n = wts_take(h, out, 16384);       // send memory[out..out+n]
//!     let got = read_from_wtp(...);
//!     wts_feed(h, got_ptr, got_len);
//! }
//! wts_write(h, request_ptr, request_len);    // then take and send
//! let n = wts_read(h, out, 16384);           // plaintext
//! ```
//!
//! `wts_take` and `wts_read` never truncate a record: they copy what fits and
//! leave the rest queued, so a caller with a small buffer is slow, not wrong.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::roots::Roots;
use crate::{Client, Config, Source, State};

/// What `wts_state` reports.
pub const HANDSHAKING: i32 = 0;
pub const ESTABLISHED: i32 = 1;
pub const CLOSED: i32 = 2;
pub const FAILED: i32 = 3;

/// The host asked for something this module cannot do: input the protocol
/// refused, or an error string that does not fit the buffer it was given.
pub const BAD_ARGUMENT: i32 = -1;
/// The handle is not a live session.
pub const NO_HANDLE: i32 = -2;

struct Session {
    client: Client,
    /// Ciphertext the client has produced but the host has not taken yet.
    out: Vec<u8>,
    /// Plaintext the client has decrypted but the host has not taken yet.
    plain: Vec<u8>,
    error: Option<String>,
}

impl Session {
    fn sync(&mut self) {
        self.out.extend_from_slice(&self.client.take_output());
        self.plain.extend_from_slice(&self.client.take_app());
        if let Some(error) = self.client.error() {
            self.error = Some(error.message.to_string());
        }
    }
}

static SESSIONS: Mutex<BTreeMap<u32, Session>> = Mutex::new(BTreeMap::new());
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

fn sessions() -> std::sync::MutexGuard<'static, BTreeMap<u32, Session>> {
    SESSIONS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Where randomness and the clock come from in the browser: two imports the
/// worker provides. A host that refuses randomness gets no handshake at all,
/// because a predictable "random" is worse than a failure.
struct Host;

impl Source for Host {
    #[cfg(target_arch = "wasm32")]
    fn fill(&self, buf: &mut [u8]) {
        if buf.is_empty() {
            return;
        }
        let filled = unsafe { wts_random(buf.as_mut_ptr(), buf.len()) };
        assert!(filled == 0, "the host refused randomness");
    }

    #[cfg(target_arch = "wasm32")]
    fn now_millis(&self) -> u64 {
        unsafe { wts_now_millis() as u64 }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn fill(&self, buf: &mut [u8]) {
        // The native build exists for tests and for the ABI's own checks.
        for chunk in buf.chunks_mut(8) {
            let bytes = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                .to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn now_millis(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
}

// The two imports, named as imports. The linker has to be told these are
// satisfied at instantiation time and not by this crate: a bare `extern` block
// leaves them undefined symbols, which a current `rust-lld` refuses outright.
#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    fn wts_random(ptr: *mut u8, len: usize) -> i32;
    fn wts_now_millis() -> f64;
}

fn roots() -> Arc<Roots> {
    static ROOTS: OnceLock<Arc<Roots>> = OnceLock::new();
    ROOTS.get_or_init(|| Arc::new(Roots::webpki())).clone()
}

unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

#[no_mangle]
pub extern "C" fn wts_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    unsafe { std::alloc::alloc(std::alloc::Layout::from_size_align_unchecked(len, 1)) }
}

/// # Safety
///
/// `ptr` and `len` have to be the pair `wts_alloc` returned: this is the
/// layout the allocator is given back, and the wrong one corrupts the heap.
#[no_mangle]
pub unsafe extern "C" fn wts_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    std::alloc::dealloc(ptr, std::alloc::Layout::from_size_align_unchecked(len, 1));
}

/// # Safety
///
/// Both the host and the key material must be buffers in this module's memory.
#[no_mangle]
pub unsafe extern "C" fn wts_new(host: *const u8, host_len: usize) -> u32 {
    let Ok(name) = std::str::from_utf8(bytes(host, host_len)) else {
        return 0;
    };
    if name.is_empty() {
        return 0;
    }
    let client = Client::new(Config::new(name, Arc::new(Host), roots()));
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let mut session = Session {
        client,
        out: Vec::new(),
        plain: Vec::new(),
        error: None,
    };
    session.sync();
    sessions().insert(handle, session);
    handle
}

#[no_mangle]
pub extern "C" fn wts_free(handle: u32) {
    sessions().remove(&handle);
}

#[no_mangle]
pub extern "C" fn wts_state(handle: u32) -> i32 {
    let sessions = sessions();
    let Some(session) = sessions.get(&handle) else {
        return FAILED;
    };
    match session.client.state() {
        State::Handshaking => HANDSHAKING,
        State::Established => ESTABLISHED,
        State::Closed => CLOSED,
        State::Failed => FAILED,
    }
}

/// # Safety
///
/// `out` must have room for `cap` bytes in this module's memory.
#[no_mangle]
pub unsafe extern "C" fn wts_take(handle: u32, out: *mut u8, cap: usize) -> i32 {
    let mut sessions = sessions();
    let Some(session) = sessions.get_mut(&handle) else {
        return NO_HANDLE;
    };
    session.sync();
    drain(&mut session.out, out, cap)
}

/// # Safety
///
/// `in_ptr` must hold `in_len` bytes in this module's memory.
#[no_mangle]
pub unsafe extern "C" fn wts_feed(handle: u32, in_ptr: *const u8, in_len: usize) -> i32 {
    let input = bytes(in_ptr, in_len);
    let mut sessions = sessions();
    let Some(session) = sessions.get_mut(&handle) else {
        return NO_HANDLE;
    };
    let result = session.client.feed(input);
    session.sync();
    match result {
        Ok(()) => in_len as i32,
        Err(_) => BAD_ARGUMENT,
    }
}

/// # Safety
///
/// `in_ptr` must hold `in_len` bytes in this module's memory.
#[no_mangle]
pub unsafe extern "C" fn wts_write(handle: u32, in_ptr: *const u8, in_len: usize) -> i32 {
    let input = bytes(in_ptr, in_len);
    let mut sessions = sessions();
    let Some(session) = sessions.get_mut(&handle) else {
        return NO_HANDLE;
    };
    let result = session.client.write(input);
    session.sync();
    match result {
        Ok(()) => in_len as i32,
        Err(_) => BAD_ARGUMENT,
    }
}

/// # Safety
///
/// `out` must have room for `cap` bytes in this module's memory.
#[no_mangle]
pub unsafe extern "C" fn wts_read(handle: u32, out: *mut u8, cap: usize) -> i32 {
    let mut sessions = sessions();
    let Some(session) = sessions.get_mut(&handle) else {
        return NO_HANDLE;
    };
    session.sync();
    drain(&mut session.plain, out, cap)
}

/// Sends a close_notify, which the host takes and forwards.
#[no_mangle]
pub extern "C" fn wts_close(handle: u32) {
    let mut sessions = sessions();
    if let Some(session) = sessions.get_mut(&handle) {
        session.client.close();
        session.sync();
    }
}

/// # Safety
///
/// `out` must have room for `cap` bytes in this module's memory.
#[no_mangle]
pub unsafe extern "C" fn wts_error(handle: u32, out: *mut u8, cap: usize) -> i32 {
    let sessions = sessions();
    let Some(session) = sessions.get(&handle) else {
        return NO_HANDLE;
    };
    match &session.error {
        Some(error) => {
            let bytes = error.as_bytes();
            if out.is_null() || bytes.len() > cap {
                return BAD_ARGUMENT;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
            bytes.len() as i32
        }
        None => 0,
    }
}

/// Copies what fits and keeps the rest, so a small buffer is slow, not lossy.
unsafe fn drain(queue: &mut Vec<u8>, out: *mut u8, cap: usize) -> i32 {
    if out.is_null() || cap == 0 || queue.is_empty() {
        return 0;
    }
    let take = queue.len().min(cap);
    std::ptr::copy_nonoverlapping(queue.as_ptr(), out, take);
    queue.drain(..take);
    take as i32
}
