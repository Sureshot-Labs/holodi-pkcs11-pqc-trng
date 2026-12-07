//! Messages between the Holodi PKCS #11 host library and the token, and the framing that carries
//! them in 64-byte HID reports. Both ends use this crate, so the format has one definition.
//!
//! A message travels as a run of reports. Each report is `flags, sequence, length, data`: `flags`
//! marks the first and the last report of a message, `sequence` counts reports from zero
//! (wrapping), `length` says how many of the remaining 61 bytes are data.
#![no_std]
extern crate alloc;

mod frame;
mod message;

pub use frame::{CHUNK, FrameError, MAX_MESSAGE, REPORT, Reassembler, packets};
pub use message::{Algorithm, ErrorCode, KeyRecord, MAX_NAME, MessageError, PROTOCOL, Request, Response};
