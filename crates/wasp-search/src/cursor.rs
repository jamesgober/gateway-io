//! Where a page ended, written so the next page starts right after it.
//!
//! A cursor holds the last result's sort value (or that it had none), its
//! key, the sort it was made for, and how many results came before the
//! next page. Keys are unique, so "after this value and key" is one exact
//! place in the order, whatever was added or removed since. It holds
//! nothing that isn't on the page already. Written as URL-safe base64.

use crate::limits;

/// Version of the written form.
const VERSION: u8 = 1;

/// The sort number of the key order (when a schema has no sorts).
pub(crate) const BY_KEY: u8 = u8::MAX;

/// A decoded cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    /// The sort it was made for: its number, or [`BY_KEY`].
    pub(crate) sort: u8,
    /// The last result's sort value; `None` when it had none.
    pub(crate) value: Option<i64>,
    pub(crate) key: String,
    /// Results before the next page.
    pub(crate) depth: u32,
}

impl Cursor {
    /// The written form.
    pub(crate) fn encode(&self) -> String {
        let mut b = Vec::with_capacity(16 + self.key.len());
        b.push(VERSION);
        b.push(self.sort);
        match self.value {
            Some(v) => {
                b.push(1);
                b.extend_from_slice(&v.to_le_bytes());
            }
            None => b.push(0),
        }
        b.extend_from_slice(&self.depth.to_le_bytes());
        b.extend_from_slice(self.key.as_bytes());
        base64url(&b)
    }

    /// The cursor written as `s`, or `None` for anything else.
    pub(crate) fn decode(s: &str) -> Option<Cursor> {
        if s.len() > limits::CURSOR_CHARS {
            return None;
        }
        let b = unbase64url(s)?;
        let (&version, rest) = b.split_first()?;
        if version != VERSION {
            return None;
        }
        let (&sort, rest) = rest.split_first()?;
        let (&flag, rest) = rest.split_first()?;
        let (value, rest) = match flag {
            0 => (None, rest),
            1 => {
                let (v, rest) = rest.split_first_chunk::<8>()?;
                (Some(i64::from_le_bytes(*v)), rest)
            }
            _ => return None,
        };
        let (depth, key) = rest.split_first_chunk::<4>()?;
        let depth = u32::from_le_bytes(*depth);
        if depth > limits::DEPTH || key.is_empty() || key.len() > limits::KEY_BYTES {
            return None;
        }
        let key = std::str::from_utf8(key).ok()?.to_owned();
        Some(Cursor {
            sort,
            value,
            key,
            depth,
        })
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// `b` in URL-safe base64, without padding.
fn base64url(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &x)| n | u32::from(x) << (16 - 8 * i));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// The bytes of URL-safe base64 `s` without padding, or `None` when it
/// isn't that (a stray character, a length no encoding has, or unused
/// bits set, so each byte string has exactly one written form).
fn unbase64url(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3 + 2);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return None,
            };
            n |= u32::from(v) << (18 - 6 * i);
        }
        let bytes = chunk.len() - 1;
        // Bits past the last whole byte must be zero.
        if n & (0x00ff_ffff >> (8 * bytes)) != 0 {
            return None;
        }
        for i in 0..bytes {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_every_length() {
        for len in 0..40usize {
            let b: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let s = base64url(&b);
            assert_eq!(unbase64url(&s).as_deref(), Some(b.as_slice()), "{len}");
            assert!(!s.contains('='));
        }
        // Unused bits set, a stray character, an impossible length.
        assert_eq!(unbase64url("AB"), None);
        assert_eq!(unbase64url("AA=="), None);
        assert_eq!(unbase64url("AAAAA"), None);
    }

    #[test]
    fn a_cursor_reads_back_as_written() {
        for c in [
            Cursor {
                sort: 0,
                value: Some(-5),
                key: "1999-fountain-38".into(),
                depth: 24,
            },
            Cursor {
                sort: BY_KEY,
                value: None,
                key: "ü".into(),
                depth: limits::DEPTH,
            },
            Cursor {
                sort: 3,
                value: Some(i64::MAX),
                key: "k".repeat(limits::KEY_BYTES),
                depth: 0,
            },
        ] {
            assert_eq!(Cursor::decode(&c.encode()), Some(c));
        }
    }

    #[test]
    fn a_damaged_cursor_is_refused() {
        let c = Cursor {
            sort: 0,
            value: Some(7),
            key: "a".into(),
            depth: 1,
        };
        let good = c.encode();
        assert!(Cursor::decode(&good).is_some());
        let too_deep = Cursor {
            depth: limits::DEPTH + 1,
            ..c.clone()
        };
        assert_eq!(Cursor::decode(&too_deep.encode()), None);
        let no_key = Cursor {
            key: String::new(),
            ..c.clone()
        };
        assert_eq!(Cursor::decode(&no_key.encode()), None);
        assert_eq!(Cursor::decode(""), None);
        assert_eq!(Cursor::decode(&good[..good.len() - 2]), None);
        assert_eq!(Cursor::decode(&"A".repeat(limits::CURSOR_CHARS + 4)), None);
        let mut b = unbase64url(&good).expect("bytes");
        b[2] = 2;
        assert_eq!(Cursor::decode(&base64url(&b)), None, "bad flag");
        b[0] = 9;
        assert_eq!(Cursor::decode(&base64url(&b)), None, "bad version");
    }
}
