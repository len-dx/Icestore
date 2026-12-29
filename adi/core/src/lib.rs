//! Runs Apple's x86-64 CoreADI library in a small interpreter.
#![forbid(unsafe_code)]

pub mod cpu;
mod decode;
pub mod macho;
pub mod memory;
mod sse;
