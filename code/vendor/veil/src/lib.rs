//! Two modules of the TLS book's veil, copied unchanged (vendor/NOTE.md):
//! the constant-time byte compare and random bytes from the OS. ML-KEM
//! (vendor/bedrock) needs both. Written for this book: only this file.

pub mod ct;
pub mod random;
