//! Just enough DER to read an OCSP response.
//!
//! Definite lengths and single-byte tags only. OCSP uses nothing else, and a
//! reader that cannot express an indefinite length cannot be talked into one.

/// One tag-length-value: the tag, the contents the length covers, and the whole
/// value as it arrived — which is what a signature is computed over.
pub struct Tlv<'a> {
    pub tag: u8,
    pub contents: &'a [u8],
    pub encoded: &'a [u8],
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn next(&mut self) -> Option<Tlv<'a>> {
        let start = self.pos;
        let tag = *self.buf.get(start)?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let first = *self.buf.get(start + 1)?;
        let (length, header) = if first < 0x80 {
            (first as usize, 2)
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 3 {
                return None;
            }
            let mut length = 0usize;
            for index in 0..count {
                length = (length << 8) | *self.buf.get(start + 2 + index)? as usize;
            }
            (length, 2 + count)
        };
        let contents_at = start + header;
        let end = contents_at.checked_add(length)?;
        if end > self.buf.len() {
            return None;
        }
        self.pos = end;
        Some(Tlv {
            tag,
            contents: &self.buf[contents_at..end],
            encoded: &self.buf[start..end],
        })
    }

    pub fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        self.next().filter(|tlv| tlv.tag == tag)
    }

    pub fn finished(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// Exactly one value filling the buffer, with the tag the caller expects.
pub fn one<'a>(buf: &'a [u8], tag: u8) -> Option<Tlv<'a>> {
    let mut reader = Reader::new(buf);
    let tlv = reader.expect(tag)?;
    reader.finished().then_some(tlv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_length_is_read_as_a_length_not_a_tag() {
        // A SEQUENCE of 200 zero bytes: 30 81 c8 ...
        let mut value = vec![0x30, 0x81, 200];
        value.extend(std::iter::repeat_n(0u8, 200));
        let tlv = one(&value, 0x30).expect("one sequence");
        assert_eq!(tlv.contents.len(), 200);
        assert_eq!(tlv.encoded.len(), 203);
    }

    #[test]
    fn an_indefinite_length_is_refused() {
        let value = [0x30, 0x80, 0x00, 0x00];
        assert!(one(&value, 0x30).is_none());
    }

    #[test]
    fn a_length_past_the_buffer_is_refused() {
        let value = [0x30, 0x05, 0x00];
        assert!(one(&value, 0x30).is_none());
    }

    #[test]
    fn two_values_do_not_pass_as_one() {
        let value = [0x30, 0x00, 0x30, 0x00];
        assert!(one(&value, 0x30).is_none());
        let mut reader = Reader::new(&value);
        assert!(reader.expect(0x30).is_some());
        assert!(reader.expect(0x30).is_some());
        assert!(reader.finished());
    }
}
