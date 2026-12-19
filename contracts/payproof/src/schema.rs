//! Real payload schema validation (not shape-only).
//!
//! Schema 1 (JSON price report): the payload must be syntactically
//! valid JSON (full recursive-descent parse, depth-capped), a JSON
//! object, and carry required string fields `symbol` (1..=16 chars,
//! alphanumerics and '-'), `price` (positive decimal string), and
//! `source` (3..=64 printable chars). A payload that is brace-shaped
//! but invalid JSON, missing a required field, or carrying a
//! non-positive/non-numeric price is rejected.
//!
//! Schema 2 (text report): valid UTF-8, no NUL, at least 32 bytes.
//!
//! This validates structure and field sanity. It still does not judge
//! whether the price is true — that remains the honest limit.

const MAX_DEPTH: usize = 8;

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.pos < self.b.len()
            && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.pos).copied()
    }

    fn expect(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Parse a JSON string; returns raw inner bytes if simple (no
    /// escapes), else an empty slice marker via None content flag.
    fn string(&mut self) -> Option<(&'a [u8], bool)> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let mut escaped = false;
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            match c {
                b'"' => {
                    let inner = &self.b[start..self.pos];
                    self.pos += 1;
                    return Some((inner, escaped));
                }
                b'\\' => {
                    escaped = true;
                    self.pos += 1;
                    if self.pos >= self.b.len() {
                        return None;
                    }
                    match self.b[self.pos] {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r'
                        | b't' => self.pos += 1,
                        b'u' => {
                            if self.pos + 4 >= self.b.len() {
                                return None;
                            }
                            for i in 1..=4 {
                                if !self.b[self.pos + i].is_ascii_hexdigit() {
                                    return None;
                                }
                            }
                            self.pos += 5;
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1f => return None,
                _ => self.pos += 1,
            }
        }
        None
    }

    fn number(&mut self) -> bool {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.b.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(c) if c.is_ascii_digit() => {
                while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return false,
        }
        if self.b.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.b.get(self.pos), Some(c) if c.is_ascii_digit()) {
                return false;
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if matches!(self.b.get(self.pos), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.b.get(self.pos), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !matches!(self.b.get(self.pos), Some(c) if c.is_ascii_digit()) {
                return false;
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        true
    }

    fn literal(&mut self, lit: &[u8]) -> bool {
        self.ws();
        if self.b.len() - self.pos >= lit.len()
            && &self.b[self.pos..self.pos + lit.len()] == lit
        {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        match self.peek() {
            Some(b'{') => self.object(depth).is_some(),
            Some(b'[') => {
                self.pos += 1;
                if self.expect(b']') {
                    return true;
                }
                loop {
                    if !self.value(depth + 1) {
                        return false;
                    }
                    if self.expect(b']') {
                        return true;
                    }
                    if !self.expect(b',') {
                        return false;
                    }
                }
            }
            Some(b'"') => self.string().is_some(),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => false,
        }
    }

    /// Parse an object; returns required-field capture for schema 1:
    /// (symbol, price, source) raw string values, None if absent or
    /// not a plain string.
    fn object(
        &mut self,
        depth: usize,
    ) -> Option<(Option<&'a [u8]>, Option<&'a [u8]>, Option<&'a [u8]>)> {
        if depth > MAX_DEPTH || !self.expect(b'{') {
            return None;
        }
        let (mut symbol, mut price, mut source) = (None, None, None);
        if self.expect(b'}') {
            return Some((symbol, price, source));
        }
        loop {
            let (key, key_escaped) = self.string()?;
            if !self.expect(b':') {
                return None;
            }
            let slot = if !key_escaped {
                match key {
                    b"symbol" => Some(&mut symbol),
                    b"price" => Some(&mut price),
                    b"source" => Some(&mut source),
                    _ => None,
                }
            } else {
                None
            };
            match slot {
                Some(slot) => {
                    if slot.is_some() {
                        return None; // duplicate required field
                    }
                    let (val, escaped) = self.string()?;
                    if escaped {
                        return None;
                    }
                    *slot = Some(val);
                }
                None => {
                    if !self.value(depth + 1) {
                        return None;
                    }
                }
            }
            if self.expect(b'}') {
                return Some((symbol, price, source));
            }
            if !self.expect(b',') {
                return None;
            }
        }
    }
}

fn valid_symbol(s: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn valid_price(s: &[u8]) -> bool {
    // Positive decimal string: digits with optional fraction, > 0.
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let mut seen_digit = false;
    let mut seen_nonzero = false;
    let mut seen_dot = false;
    for (i, c) in s.iter().enumerate() {
        match c {
            b'0'..=b'9' => {
                seen_digit = true;
                if *c != b'0' {
                    seen_nonzero = true;
                }
            }
            b'.' if !seen_dot && i > 0 && i + 1 < s.len() => seen_dot = true,
            _ => return false,
        }
    }
    seen_digit && seen_nonzero
}

fn valid_source(s: &[u8]) -> bool {
    s.len() >= 3
        && s.len() <= 64
        && s.iter().all(|c| (0x20..=0x7e).contains(c))
}

/// Schema 1: valid JSON object with required sane fields.
pub fn valid_json_price_report(plain: &[u8]) -> bool {
    if plain.len() < 16 {
        return false;
    }
    let mut p = Parser { b: plain, pos: 0 };
    let fields = match p.object(0) {
        Some(f) => f,
        None => return false,
    };
    p.ws();
    if p.pos != plain.len() {
        return false;
    }
    match fields {
        (Some(symbol), Some(price), Some(source)) => {
            valid_symbol(symbol) && valid_price(price) && valid_source(source)
        }
        _ => false,
    }
}

/// Schema 2: valid UTF-8 text, no NUL.
pub fn valid_text_report(plain: &[u8]) -> bool {
    plain.len() >= 32
        && !plain.iter().any(|b| *b == 0)
        && core::str::from_utf8(plain).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_report() {
        assert!(valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"price\":\"0.42\",\"source\":\"payproof-demo\"}"
        ));
        assert!(valid_json_price_report(
            b" { \"symbol\" : \"BTC-USD\" , \"price\" : \"97400.5\" , \"source\" : \"feed\" , \"extra\" : [1, true, null, {\"a\":\"b\"}] } "
        ));
    }

    #[test]
    fn rejects_brace_shaped_garbage() {
        // Shape-correct but not JSON.
        assert!(!valid_json_price_report(b"{symbol:XLM,price:0.42,source:demo}"));
        assert!(!valid_json_price_report(b"{\"symbol\":\"XLM\",}"));
        assert!(!valid_json_price_report(b"{\"symbol\":\"XLM\""));
    }

    #[test]
    fn rejects_missing_or_insane_fields() {
        // Missing source.
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"price\":\"0.42\"}"
        ));
        // Price not numeric / zero / negative.
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"price\":\"free\",\"source\":\"demo-feed\"}"
        ));
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"price\":\"0.00\",\"source\":\"demo-feed\"}"
        ));
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"price\":\"-1\",\"source\":\"demo-feed\"}"
        ));
        // Price as JSON number, not string.
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"price\":0.42,\"source\":\"demo-feed\"}"
        ));
        // Empty symbol, duplicate field, trailing garbage.
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"\",\"price\":\"0.42\",\"source\":\"demo-feed\"}"
        ));
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"symbol\":\"BTC\",\"price\":\"1\",\"source\":\"demo\"}"
        ));
        assert!(!valid_json_price_report(
            b"{\"symbol\":\"XLM\",\"price\":\"0.42\",\"source\":\"demo\"}junk"
        ));
    }
}
