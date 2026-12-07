//! Newline-delimited JSON framing shared by the Python and Rust agents.
#![forbid(unsafe_code)]

use std::fmt;

use serde_json::Value;

pub const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BUFFERED_MESSAGES: usize = 256;
pub const MAX_BUFFERED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    TooLarge,
    InvalidJson,
    NotObject,
    TooManyMessages,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("message exceeds the line limit"),
            Self::InvalidJson => f.write_str("invalid JSON"),
            Self::NotObject => f.write_str("message must be a JSON object"),
            Self::TooManyMessages => f.write_str("too many buffered messages"),
        }
    }
}

impl std::error::Error for ProtocolError {}

pub fn encode(message: &Value) -> Result<Vec<u8>, ProtocolError> {
    if !message.is_object() {
        return Err(ProtocolError::NotObject);
    }
    let mut out = serde_json::to_vec(message).map_err(|_| ProtocolError::InvalidJson)?;
    if out.len() + 1 > MAX_LINE_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    out.push(b'\n');
    Ok(out)
}

pub fn decode_line(line: &[u8]) -> Result<Value, ProtocolError> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    if line.len() > MAX_LINE_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    let value: Value =
        serde_json::from_slice(line).map_err(|_| ProtocolError::InvalidJson)?;
    if !value.is_object() {
        return Err(ProtocolError::NotObject);
    }
    Ok(value)
}

#[derive(Default)]
pub struct LineBuffer {
    buf: Vec<u8>,
    messages: usize,
}

impl LineBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Value>, ProtocolError> {
        if self.buf.len() + data.len() > MAX_BUFFERED_BYTES {
            return Err(ProtocolError::TooLarge);
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            if line.iter().all(|byte| byte.is_ascii_whitespace()) {
                continue;
            }
            out.push(decode_line(&line)?);
            self.messages += 1;
            if self.messages > MAX_BUFFERED_MESSAGES {
                return Err(ProtocolError::TooManyMessages);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FIXTURES: &str = include_str!("../../fixtures/protocol.jsonl");

    #[test]
    fn round_trips_a_message() {
        let message = json!({"type": "ping", "n": 1});
        let encoded = encode(&message).expect("encode");
        assert_eq!(decode_line(&encoded).expect("decode"), message);
    }

    #[test]
    fn every_fixture_line_decodes() {
        let mut count = 0;
        for line in FIXTURES.lines().filter(|line| !line.trim().is_empty()) {
            let value = decode_line(line.as_bytes()).expect("fixture line");
            assert!(value.get("type").and_then(Value::as_str).is_some());
            count += 1;
        }
        assert!(count >= 17, "fixtures missing: {count}");
    }

    #[test]
    fn rejects_oversized_and_non_object() {
        let oversized = vec![b'a'; MAX_LINE_BYTES + 1];
        assert_eq!(decode_line(&oversized), Err(ProtocolError::TooLarge));
        assert_eq!(decode_line(b"[1,2,3]"), Err(ProtocolError::NotObject));
    }

    #[test]
    fn buffers_partial_lines() {
        let mut buffer = LineBuffer::new();
        assert!(buffer.feed(b"{\"type\":\"a\"").expect("partial").is_empty());
        let messages = buffer.feed(b"}\n").expect("complete");
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["type"], "a");
    }
}
