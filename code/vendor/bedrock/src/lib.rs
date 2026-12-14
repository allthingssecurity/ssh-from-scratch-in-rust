//! ML-KEM (FIPS 203) and the modules it stands on, copied unchanged from
//! the PQ book's bedrock (vendor/NOTE.md). Chapter 15 uses ML-KEM to fill
//! the pre-shared-key slot every two minutes. Written for this book: only
//! this file. Learning code: not audited, never for real secrets.

// The PQ book's chapter 3: the clock helpers (nearer, signed, Spinner)
// that the ring and the samplers use.
pub mod regev;
// Chapter 4: polynomials that wrap around.
pub mod ring;
// Chapter 5: the NTT.
pub mod ntt;
// Chapter 6: SHA-3 and SHAKE on the MPC book's sponge, and the samplers.
pub mod sample;
pub mod sha3;
pub mod turboshake;
// Chapter 7: K-PKE, the encryption inside ML-KEM.
pub mod kpke;
// Chapter 8: ML-KEM itself.
pub mod mlkem;
// Reads hex (and the ACVP files, which this book does not use).
pub mod json;
