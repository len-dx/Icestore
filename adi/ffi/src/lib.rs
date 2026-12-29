//! What the native app has instead of programs and Python packages: one C function for the cryptography and one for
//! CoreADI. Both take bytes and write their answer into the caller's buffer.
//!
//! Build it with the profile `app`: a panic then becomes an error instead of the end of the app.

use std::panic::catch_unwind;

const INPUT: i64 = -1;
const ROOM: i64 = -3;
const PANIC: i64 = -4;

/// Returns the answer's length, or a negative number.
///
/// # Safety
/// `input` holds `len` bytes, and `out` has room for `room`.
unsafe fn exchange(input: *const u8, len: usize, out: *mut u8, room: usize, work: impl FnOnce(&[u8]) -> Result<Vec<u8>, i64>
                   + std::panic::UnwindSafe) -> i64 {
    if input.is_null() || out.is_null() {
        return INPUT;
    }
    // SAFETY: the caller promises it.
    let input = unsafe { std::slice::from_raw_parts(input, len) };
    match catch_unwind(|| work(input)) {
        Err(_) => PANIC,
        Ok(Err(code)) => code,
        Ok(Ok(answer)) if answer.len() > room => ROOM,
        Ok(Ok(answer)) => {
            // SAFETY: there is room for it, and it is a buffer of our own.
            unsafe { std::ptr::copy_nonoverlapping(answer.as_ptr(), out, answer.len()) };
            answer.len() as i64
        }
    }
}

/// See icecrypto.
///
/// # Safety
/// `input` holds `len` bytes, and `out` has room for `room`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ice_crypto(op: u32, input: *const u8, len: usize, out: *mut u8, room: usize) -> i64 {
    // SAFETY: the caller promises it.
    unsafe { exchange(input, len, out, room, |data| icecrypto::call(op, data)) }
}

/// See `icestore_adi::exchange`.
///
/// # Safety
/// `input` holds `len` bytes, and `out` has room for `room`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ice_adi(input: *const u8, len: usize, out: *mut u8, room: usize) -> i64 {
    // SAFETY: the caller promises it.
    unsafe { exchange(input, len, out, room, |data| Ok(icestore_adi::exchange(data).to_string().into_bytes())) }
}
