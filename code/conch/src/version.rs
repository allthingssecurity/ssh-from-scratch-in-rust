//! The version lines (RFC 4253, section 4.2): the one line of text each
//! side sends before anything else, `SSH-2.0-` and the software's name,
//! ending in CR LF. Chapter 1 typed conch's with printf; here conch sends
//! it itself.

use std::io::{BufRead, Read, Write};

/// conch's line without its CR LF: `SSH-2.0-conch_0.3` at tag ch03.
pub fn line() -> String {
    format!(
        "SSH-2.0-conch_{}.{}",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR")
    )
}

/// Sends conch's line; returns its size on the wire.
pub fn send<W: Write>(w: &mut W) -> std::io::Result<usize> {
    let l = format!("{}\r\n", line());
    w.write_all(l.as_bytes())?;
    Ok(l.len())
}

/// Reads the other side's line. RFC 4253 4.2 lets a server send other
/// lines first; they are skipped. Returns the line without CR LF, and
/// its size on the wire. At most 255 bytes, CR LF included.
pub fn read<R: BufRead>(r: &mut R) -> std::io::Result<(String, usize)> {
    loop {
        let mut buf = Vec::new();
        let n = Read::take(&mut *r, 255).read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Err(std::io::Error::other("closed before a version line"));
        }
        if !buf.ends_with(b"\r\n") {
            return Err(std::io::Error::other(
                "a line longer than 255 bytes, or without CR LF",
            ));
        }
        let text = String::from_utf8_lossy(&buf[..n - 2]).into_owned();
        if text.starts_with("SSH-") {
            return Ok((text, n));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_line() {
        let mut wire: &[u8] = b"SSH-2.0-OpenSSH_10.5\r\n\x00\x00\x04\x0c";
        let (text, n) = read(&mut wire).unwrap();
        assert_eq!((text.as_str(), n), ("SSH-2.0-OpenSSH_10.5", 22));
        assert_eq!(wire, b"\x00\x00\x04\x0c"); // the packet is left
    }

    #[test]
    fn conch_line() {
        let mut out = Vec::new();
        let n = send(&mut out).unwrap();
        assert_eq!(n, line().len() + 2);
        assert!(out.ends_with(b"\r\n"));
    }

    #[test]
    fn lines_before() {
        let mut wire: &[u8] = b"hello\r\nSSH-2.0-x\r\n";
        assert_eq!(read(&mut wire).unwrap().0, "SSH-2.0-x");
        let mut bad: &[u8] = b"no end";
        assert!(read(&mut bad).is_err());
    }
}
