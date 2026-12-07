//! PKCS #11 v3.2 provider for the Holodi token: ML-DSA and SLH-DSA key generation, signing and
//! verification, and random bytes. The C entry points forward to a [`backend::Backend`].

pub mod backend;
pub mod ffi;
pub mod fnlist;
pub mod hid;
pub mod soft;
pub mod token;
