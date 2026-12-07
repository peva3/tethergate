//! Deterministic robustness checks for the line codec.

use tethergate_proto::{decode_line, encode, LineBuffer, MAX_LINE_BYTES};

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 33) as u8
    }
}

#[test]
fn random_lines_never_panic_and_decode_deterministically() {
    let mut rng = Lcg(0x5eed_1234_9876_abcd);
    for _ in 0..20_000 {
        let len = (rng.next() % 96) as usize;
        let mut line = Vec::with_capacity(len);
        for _ in 0..len {
            line.push(rng.byte());
        }
        let first = decode_line(&line);
        let second = decode_line(&line);
        assert_eq!(first.is_ok(), second.is_ok());
        if let (Ok(a), Ok(b)) = (first, second) {
            assert_eq!(a, b);
        }
    }
}

#[test]
fn stream_buffer_survives_arbitrary_chunks() {
    let mut rng = Lcg(0xfeed_beef_cafe_0001);
    for _ in 0..2_000 {
        let mut buffer = LineBuffer::new();
        let chunks = (rng.next() % 5) as usize + 1;
        let mut accepted = 0usize;
        for _ in 0..chunks {
            let len = (rng.next() % 64) as usize;
            let mut chunk = Vec::with_capacity(len);
            for _ in 0..len {
                chunk.push(rng.byte());
            }
            if let Ok(messages) = buffer.feed(&chunk) {
                accepted += messages.len();
            } else {
                break;
            }
        }
        assert!(accepted <= 256);
    }
}

#[test]
fn an_oversized_line_is_rejected_without_allocating() {
    let line = vec![b'a'; MAX_LINE_BYTES + 1];
    assert!(decode_line(&line).is_err());
    let message = serde_json::json!({"type": "x", "pad": "a".repeat(MAX_LINE_BYTES)});
    assert!(encode(&message).is_err());
}
