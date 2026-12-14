// Copied unchanged from the PQ book's bedrock (MIT, the author's own
// code): pq-book commit 1d0ccf07582431f8ca5e8f79b09ba9f040a2516a,
// code/bedrock/src/json.rs.

// Copied unchanged from the MPC book's huddle (MIT, the author's own
// code): mpc-book commit 194d258d72b192d242680dec78bef28eab225c66,
// code/huddle/src/json.rs.

//! Just enough JSON to read the CFRG's test vector files (chapter 13):
//! objects, arrays, strings, whole numbers, true, false and null. No
//! escapes beyond the plain ones the files use, no fractions. A file that
//! breaks these rules gives an error that says where, never a panic.

/// One JSON value. Numbers are kept as their digits, since the vectors'
/// numbers can be larger than any Rust integer type would like to guess.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// The value under `key`, if this is an object that has it.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The value under `key`, or an error naming it.
    pub fn need(&self, key: &str) -> Result<&Json, String> {
        self.get(key).ok_or(format!("no \"{key}\" in the vector"))
    }

    pub fn str(&self) -> Result<&str, String> {
        match self {
            Json::Str(s) => Ok(s),
            v => Err(format!("a string wanted, not {v:?}")),
        }
    }

    pub fn arr(&self) -> Result<&[Json], String> {
        match self {
            Json::Arr(a) => Ok(a),
            v => Err(format!("a list wanted, not {v:?}")),
        }
    }

    pub fn num(&self) -> Result<u128, String> {
        match self {
            Json::Num(d) => d.parse().map_err(|_| format!("number {d}")),
            v => Err(format!("a number wanted, not {v:?}")),
        }
    }

    pub fn bool(&self) -> Result<bool, String> {
        match self {
            Json::Bool(b) => Ok(*b),
            v => Err(format!("true or false wanted, not {v:?}")),
        }
    }

    /// A string of hex digits, as bytes.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        unhex(self.str()?)
    }
}

/// Reads one JSON document.
pub fn parse(text: &str) -> Result<Json, String> {
    let b = text.as_bytes();
    let mut i = 0;
    let v = value(b, &mut i)?;
    skip(b, &mut i);
    if i != b.len() {
        return Err(format!("JSON: extra text at byte {i}"));
    }
    Ok(v)
}

fn skip(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn expect(b: &[u8], i: &mut usize, c: u8) -> Result<(), String> {
    skip(b, i);
    if b.get(*i) == Some(&c) {
        *i += 1;
        Ok(())
    } else {
        Err(format!("JSON: '{}' wanted at byte {i}", c as char))
    }
}

fn value(b: &[u8], i: &mut usize) -> Result<Json, String> {
    skip(b, i);
    let word = |i: &mut usize, w: &str, v: Json| {
        if b[*i..].starts_with(w.as_bytes()) {
            *i += w.len();
            Ok(v)
        } else {
            Err(format!("JSON: unknown word at byte {i}"))
        }
    };
    match b.get(*i) {
        None => Err("JSON: the text ended early".into()),
        Some(b'{') => {
            *i += 1;
            let mut kv = Vec::new();
            skip(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Ok(Json::Obj(kv));
            }
            loop {
                skip(b, i);
                let k = string(b, i)?;
                expect(b, i, b':')?;
                kv.push((k, value(b, i)?));
                skip(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b'}') => {
                        *i += 1;
                        return Ok(Json::Obj(kv));
                    }
                    _ => return Err(format!("JSON: ',' or '}}' at byte {i}")),
                }
            }
        }
        Some(b'[') => {
            *i += 1;
            let mut a = Vec::new();
            skip(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Ok(Json::Arr(a));
            }
            loop {
                a.push(value(b, i)?);
                skip(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b']') => {
                        *i += 1;
                        return Ok(Json::Arr(a));
                    }
                    _ => return Err(format!("JSON: ',' or ']' at byte {i}")),
                }
            }
        }
        Some(b'"') => Ok(Json::Str(string(b, i)?)),
        Some(b't') => word(i, "true", Json::Bool(true)),
        Some(b'f') => word(i, "false", Json::Bool(false)),
        Some(b'n') => word(i, "null", Json::Null),
        Some(c) if c.is_ascii_digit() || *c == b'-' => {
            let start = *i;
            *i += 1;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            Ok(Json::Num(String::from_utf8_lossy(&b[start..*i]).into()))
        }
        Some(_) => Err(format!("JSON: unexpected byte at {i}")),
    }
}

fn string(b: &[u8], i: &mut usize) -> Result<String, String> {
    if b.get(*i) != Some(&b'"') {
        return Err(format!("JSON: a string wanted at byte {i}"));
    }
    *i += 1;
    let start = *i;
    while *i < b.len() && b[*i] != b'"' {
        if b[*i] == b'\\' {
            return Err(format!("JSON: an escape at byte {i}"));
        }
        *i += 1;
    }
    if *i == b.len() {
        return Err("JSON: a string never ends".into());
    }
    let s = String::from_utf8_lossy(&b[start..*i]).into();
    *i += 1;
    Ok(s)
}

/// Bytes as lowercase hex, no spaces: "355e16da".
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

/// Hex digits as bytes.
pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err("hex: odd length or not ASCII".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|k| {
            u8::from_str_radix(&s[k..k + 2], 16)
                .map_err(|_| format!("not hex: {:.20}", &s[k..]))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_small_vector() {
        let j = parse(
            r#"{"shares": 2, "ctx": "736f6d65", "ok": true,
                "list": [1, [2, "03"], null], "empty": {}}"#,
        )
        .unwrap();
        assert_eq!(j.need("shares").unwrap().num().unwrap(), 2);
        assert_eq!(j.need("ctx").unwrap().bytes().unwrap(), b"some");
        assert!(j.need("ok").unwrap().bool().unwrap());
        assert_eq!(j.need("list").unwrap().arr().unwrap().len(), 3);
        assert!(j.get("nothing").is_none());
    }

    #[test]
    fn broken_json_is_an_error_not_a_panic() {
        for bad in ["{", "[1,", "{\"a\" 1}", "tru", "\"abc", "{} x", ""] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(unhex("abc").is_err());
        assert!(unhex("zz").is_err());
        assert_eq!(hex(&[0x35, 0x5e]), "355e");
    }
}
