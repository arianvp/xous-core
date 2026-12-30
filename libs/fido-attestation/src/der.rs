//! The subset of DER that X.509 certificates need.

use crate::Result;

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

/// A context-specific constructed tag, as used for EXPLICIT tagging.
pub fn explicit(number: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xA0 | number, content)
}

pub fn boolean(value: bool) -> Vec<u8> {
    tlv(0x01, &[if value { 0xFF } else { 0x00 }])
}

/// A non-negative INTEGER from big-endian bytes.
pub fn unsigned_integer(bytes: &[u8]) -> Vec<u8> {
    let bytes = &bytes[bytes.iter().take_while(|&&b| b == 0).count().min(bytes.len() - 1)..];
    if bytes[0] & 0x80 != 0 {
        tlv(0x02, &[&[0][..], bytes].concat())
    } else {
        tlv(0x02, bytes)
    }
}

pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0][..], bytes].concat())
}

pub fn octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

pub fn utf8_string(s: &str) -> Vec<u8> {
    tlv(0x0C, s.as_bytes())
}

pub fn printable_string(s: &str) -> Vec<u8> {
    tlv(0x13, s.as_bytes())
}

pub fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut content = Vec::new();
    let mut push = |mut arc: u64| {
        let mut groups = vec![(arc & 0x7F) as u8];
        arc >>= 7;
        while arc > 0 {
            groups.push(0x80 | (arc & 0x7F) as u8);
            arc >>= 7;
        }
        content.extend(groups.iter().rev());
    };
    push(arcs[0] * 40 + arcs[1]);
    for &arc in &arcs[2..] {
        push(arc);
    }
    tlv(0x06, &content)
}

/// A UTCTime before 2050 and a GeneralizedTime after, as RFC 5280 requires.
pub fn time(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Vec<u8> {
    if year < 2050 {
        let s = format!("{:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z", year % 100);
        tlv(0x17, s.as_bytes())
    } else {
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        tlv(0x18, s.as_bytes())
    }
}

/// A parsed TLV: its tag, its content, and all of its encoding.
#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

/// Parses the TLV at the start of `input` and returns it with the rest of `input`.
pub fn parse(input: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    let short = || -> Box<dyn std::error::Error + Send + Sync> { "truncated DER".into() };
    let &tag = input.first().ok_or_else(short)?;
    let &first = input.get(1).ok_or_else(short)?;
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 {
            return Err("unsupported DER length".into());
        }
        let bytes = input.get(2..2 + n).ok_or_else(short)?;
        (bytes.iter().fold(0usize, |acc, &b| acc << 8 | b as usize), 2 + n)
    };
    let end = header.checked_add(len).filter(|&end| end <= input.len()).ok_or_else(short)?;
    Ok((Tlv { tag, content: &input[header..end], raw: &input[..end] }, &input[end..]))
}

/// Parses all the TLVs of `input`, such as the content of a SEQUENCE.
pub fn parse_all(mut input: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (tlv, rest) = parse(input)?;
        out.push(tlv);
        input = rest;
    }
    Ok(out)
}

/// Parses `input` as exactly one TLV with the tag `tag`.
pub fn expect(input: &[u8], tag: u8) -> Result<Tlv<'_>> {
    let (tlv, rest) = parse(input)?;
    if tlv.tag != tag || !rest.is_empty() {
        return Err(format!("expected DER tag {tag:#04x}, found {:#04x}", tlv.tag).into());
    }
    Ok(tlv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_known_values() {
        assert_eq!(oid(&[1, 2, 840, 113549, 1, 9, 16, 3, 17]), [
            0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x03, 0x11
        ]);
        assert_eq!(oid(&[2, 16, 840, 1, 101, 3, 4, 3, 17]), [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11
        ]);
        assert_eq!(unsigned_integer(&[0x00, 0x80]), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(unsigned_integer(&[0x00, 0x00]), [0x02, 0x01, 0x00]);
        assert_eq!(tlv(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2C]);
    }

    #[test]
    fn parses_what_it_encodes() {
        let encoded = seq(&[&boolean(true), &octet_string(&[0xAB; 200])]);
        let outer = expect(&encoded, 0x30).unwrap();
        let inner = parse_all(outer.content).unwrap();
        assert_eq!(inner.len(), 2);
        assert_eq!(inner[1].content, [0xAB; 200]);
        assert_eq!(outer.raw, &encoded[..]);
    }
}
