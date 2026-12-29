//! Runs Apple's x86-64 CoreADI library in a small interpreter.
#![forbid(unsafe_code)]

mod adi;
pub mod cpu;
mod decode;
pub mod macho;
pub mod memory;
mod session;
mod sse;
mod system;

pub use adi::{Begin, Otp, Sync};
pub use session::{Error, Session};
pub use system::Host;
