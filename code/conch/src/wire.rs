//! Chapter 2: SSH's data types (RFC 4251, section 5).
//!
//! Every SSH message is a row of these, one after another, with no
//! separators and no field names on the wire:
//!
//! | Type      | On the wire                                   |
//! |-----------|-----------------------------------------------|
//! | byte      | 1 byte (a boolean is a byte, 0 or 1)          |
//! | uint32    | 4 bytes, most significant first               |
//! | string    | a uint32 length, then that many bytes         |
//! | mpint     | a string holding a signed number, shortest form |
//! | name-list | a string of names separated by commas         |
//!
//! `Writer` appends them to a buffer; `Reader` takes them off the front
//! and says what was wrong, and where, instead of panicking.

use std::fmt;

/// What went wrong while reading, and at which byte of the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    /// Offset of the field that failed, from the start of the message.
    pub at: usize,
    /// What was wrong with it.
    pub what: String,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "at byte {}: {}", self.at, self.what)
    }
}

impl std::error::Error for WireError {}

/// Builds a message one field at a time.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer { buf: Vec::new() }
    }

    pub fn byte(&mut self, b: u8) -> &mut Self {
        self.buf.push(b);
        self
    }

    /// RFC 4251 5: a boolean is one byte, 0 for false, 1 for true.
    pub fn boolean(&mut self, b: bool) -> &mut Self {
        self.byte(b as u8)
    }

    /// RFC 4251 5: four bytes, most significant first.
    pub fn uint32(&mut self, n: u32) -> &mut Self {
        self.buf.extend_from_slice(&n.to_be_bytes());
        self
    }

    /// RFC 4251 5: eight bytes, most significant first (chapter 11:
    /// SFTP's file sizes and offsets).
    pub fn uint64(&mut self, n: u64) -> &mut Self {
        self.buf.extend_from_slice(&n.to_be_bytes());
        self
    }

    /// RFC 4251 5: the length as a uint32, then the bytes. No NUL at
    /// the end: the length already says where the string stops.
    pub fn string(&mut self, s: &[u8]) -> &mut Self {
        self.uint32(s.len() as u32);
        self.buf.extend_from_slice(s);
        self
    }

    /// RFC 4251 5: the names joined with commas, sent as a string.
    pub fn name_list(&mut self, names: &[&str]) -> &mut Self {
        self.string(names.join(",").as_bytes())
    }

    /// RFC 4251 5: a non-negative number given as big-endian bytes,
    /// sent in its shortest two's complement form. Leading zero bytes
    /// go; then, if the top bit is 1, one 00 comes back in front, or
    /// the number would read as negative. Zero is the empty string.
    pub fn mpint(&mut self, magnitude: &[u8]) -> &mut Self {
        let first = magnitude.iter().position(|&b| b != 0);
        let digits = match first {
            Some(i) => &magnitude[i..],
            None => &[][..],
        };
        if digits.first().is_some_and(|&b| b & 0x80 != 0) {
            self.uint32(digits.len() as u32 + 1);
            self.buf.push(0);
            self.buf.extend_from_slice(digits);
            self
        } else {
            self.string(digits)
        }
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Takes fields off the front of a message.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    /// How far into the message the next field starts.
    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn fail<T>(&self, what: String) -> Result<T, WireError> {
        Err(WireError { at: self.pos, what })
    }

    /// The next `n` bytes, as they are.
    pub fn take(
        &mut self,
        n: usize,
        field: &str,
    ) -> Result<&'a [u8], WireError> {
        if self.remaining() < n {
            return self.fail(format!(
                "{field} needs {n} bytes, only {} left",
                self.remaining()
            ));
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub fn byte(&mut self, field: &str) -> Result<u8, WireError> {
        Ok(self.take(1, field)?[0])
    }

    /// RFC 4251 5: any non-zero value means true, but senders use 1.
    pub fn boolean(&mut self, field: &str) -> Result<bool, WireError> {
        Ok(self.byte(field)? != 0)
    }

    pub fn uint32(&mut self, field: &str) -> Result<u32, WireError> {
        let b = self.take(4, field)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn uint64(&mut self, field: &str) -> Result<u64, WireError> {
        let b = self.take(8, field)?;
        Ok(u64::from_be_bytes(b.try_into().expect("8 bytes")))
    }

    pub fn string(&mut self, field: &str) -> Result<&'a [u8], WireError> {
        let start = self.pos;
        let n = self.uint32(field)? as usize;
        if self.remaining() < n {
            return Err(WireError {
                at: start,
                what: format!(
                    "{field} says {n} bytes, only {} left",
                    self.remaining()
                ),
            });
        }
        self.take(n, field)
    }

    /// RFC 4251 5: names are US-ASCII, never empty, and contain no
    /// comma. An empty string is an empty list.
    pub fn name_list(&mut self, field: &str) -> Result<Vec<String>, WireError> {
        let start = self.pos;
        let s = self.string(field)?;
        if s.is_empty() {
            return Ok(Vec::new());
        }
        let text = match std::str::from_utf8(s) {
            Ok(t) if t.is_ascii() => t,
            _ => {
                return Err(WireError {
                    at: start,
                    what: format!("{field} is not US-ASCII"),
                });
            }
        };
        let names: Vec<String> = text.split(',').map(str::to_string).collect();
        if names.iter().any(|n| n.is_empty()) {
            return Err(WireError {
                at: start,
                what: format!("{field} has an empty name: {text:?}"),
            });
        }
        Ok(names)
    }

    /// An mpint that must not be negative; returns its bytes without
    /// the 00 sign byte. RFC 4251 5 forbids leading bytes that are not
    /// needed, so they are refused too.
    pub fn mpint(&mut self, field: &str) -> Result<&'a [u8], WireError> {
        let start = self.pos;
        let s = self.string(field)?;
        let bad = |what: &str| {
            Err(WireError {
                at: start,
                what: format!("{field}: {what}"),
            })
        };
        match s {
            [] => Ok(s),
            [b, ..] if b & 0x80 != 0 => bad("negative"),
            [0] => bad("zero must be the empty string"),
            [0, b, ..] if b & 0x80 == 0 => bad("a 00 byte that is not needed"),
            [0, rest @ ..] => Ok(rest),
            _ => Ok(s),
        }
    }

    /// Fails unless every byte has been read.
    pub fn end(&self, what: &str) -> Result<(), WireError> {
        if self.remaining() != 0 {
            return self.fail(format!(
                "{} bytes left over after the {what}",
                self.remaining()
            ));
        }
        Ok(())
    }
}

/// Hex with a space between bytes, the way the book prints them.
pub fn hex(b: &[u8]) -> String {
    let parts: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(f: impl FnOnce(&mut Writer)) -> String {
        let mut wr = Writer::new();
        f(&mut wr);
        hex(&wr.finish())
    }

    // RFC 4251 5's own examples.
    #[test]
    fn rfc4251_uint32() {
        assert_eq!(w(|x| _ = x.uint32(699921578)), "29 b7 f4 aa");
    }

    #[test]
    fn rfc4251_mpint() {
        assert_eq!(w(|x| _ = x.mpint(&[])), "00 00 00 00");
        assert_eq!(
            w(|x| _ =
                x.mpint(&[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7])),
            "00 00 00 08 09 a3 78 f9 b2 e3 32 a7"
        );
        assert_eq!(w(|x| _ = x.mpint(&[0x80])), "00 00 00 02 00 80");
        // leading zeros in the input are not sent
        assert_eq!(w(|x| _ = x.mpint(&[0, 0, 0x80])), "00 00 00 02 00 80");
    }

    #[test]
    fn rfc4251_name_list() {
        assert_eq!(w(|x| _ = x.name_list(&[])), "00 00 00 00");
        assert_eq!(
            w(|x| _ = x.name_list(&["zlib"])),
            "00 00 00 04 7a 6c 69 62"
        );
        assert_eq!(
            w(|x| _ = x.name_list(&["zlib", "none"])),
            "00 00 00 09 7a 6c 69 62 2c 6e 6f 6e 65"
        );
    }

    // The chapter's own examples (code/ch02-packets/byhand.py).
    #[test]
    fn chapter_examples() {
        assert_eq!(w(|x| _ = x.byte(20)), "14");
        assert_eq!(w(|x| _ = x.uint32(1036)), "00 00 04 0c");
        assert_eq!(
            w(|x| _ = x.string(b"Sanwer")),
            "00 00 00 06 53 61 6e 77 65 72"
        );
        assert_eq!(w(|x| _ = x.mpint(&[0x41])), "00 00 00 01 41");
        assert_eq!(w(|x| _ = x.mpint(&[0xc8])), "00 00 00 02 00 c8");
    }

    #[test]
    fn read_back() {
        let mut wr = Writer::new();
        wr.byte(20).uint32(1036).string(b"Sanwer").mpint(&[0xc8]);
        wr.name_list(&["zlib", "none"]).boolean(false);
        let msg = wr.finish();
        let mut r = Reader::new(&msg);
        assert_eq!(r.byte("type").unwrap(), 20);
        assert_eq!(r.uint32("n").unwrap(), 1036);
        assert_eq!(r.string("s").unwrap(), b"Sanwer");
        assert_eq!(r.mpint("m").unwrap(), [0xc8]);
        assert_eq!(r.name_list("l").unwrap(), ["zlib", "none"]);
        assert!(!r.boolean("b").unwrap());
        r.end("message").unwrap();
    }

    #[test]
    fn errors_say_where() {
        // a string that claims 9 bytes but has 3
        let msg = [0, 0, 0, 9, b'a', b'b', b'c'];
        let e = Reader::new(&msg).string("name").unwrap_err();
        assert_eq!(e.at, 0);
        assert_eq!(e.to_string(), "at byte 0: name says 9 bytes, only 3 left");
        // a name-list with an empty name
        let msg = [0, 0, 0, 5, b'a', b',', b',', b'b', b'c'];
        assert!(Reader::new(&msg).name_list("kex").is_err());
        // an mpint with a 00 it does not need
        let msg = [0, 0, 0, 2, 0, 0x41];
        assert!(Reader::new(&msg).mpint("k").is_err());
        // a uint32 with only 2 bytes
        assert!(Reader::new(&[1, 2]).uint32("n").is_err());
    }
}
