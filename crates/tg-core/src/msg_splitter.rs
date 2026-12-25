//! `MsgSplitter` из `proxy/bridge.py`: режет поток на транспортные пакеты
//! MTProto, чтобы каждый пакет уходил отдельным WS-фреймом.
//! Работает на уже перешифрованном chunk + его plaintext-версии (для заголовков).

use crate::consts::{PROTO_ABRIDGED_INT, PROTO_INTERMEDIATE_INT, PROTO_PADDED_INTERMEDIATE_INT};

pub struct MsgSplitter {
    proto: u32, // PROTO_*_INT
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
}

impl MsgSplitter {
    pub fn new(proto_int: u32) -> Self {
        Self {
            proto: proto_int,
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
        }
    }

    /// chunk — шифртекст для WS, plain — та же порция после расшифровки (для длин пакетов).
    pub fn split(&mut self, chunk: &[u8], plain: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.disabled {
            return vec![chunk.to_vec()];
        }

        self.cipher_buf.extend_from_slice(chunk);
        self.plain_buf.extend_from_slice(plain);

        let mut parts = Vec::new();
        let mut offset = 0usize;
        let buf_len = self.cipher_buf.len();
        while offset < buf_len {
            match self.next_packet_len(offset) {
                None => break, // не хватает данных — ждём следующий chunk
                Some(0) => {
                    // битая длина: отдаём остаток одним куском и отключаемся (как в Python)
                    parts.push(self.cipher_buf[offset..].to_vec());
                    offset = buf_len;
                    self.disabled = true;
                    break;
                }
                Some(packet_len) => {
                    if offset == 0 && packet_len == buf_len {
                        parts.push(self.cipher_buf.clone());
                    } else {
                        parts.push(self.cipher_buf[offset..offset + packet_len].to_vec());
                    }
                    offset += packet_len;
                }
            }
        }
        if offset > 0 {
            self.cipher_buf.drain(..offset);
            self.plain_buf.drain(..offset);
        }
        parts
    }

    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return Vec::new();
        }
        let tail = std::mem::take(&mut self.cipher_buf);
        self.plain_buf.clear();
        vec![tail]
    }

    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    fn next_packet_len(&self, offset: usize) -> Option<usize> {
        let avail = self.plain_buf.len() - offset;
        if avail == 0 {
            return None;
        }
        if self.proto == PROTO_ABRIDGED_INT {
            self.next_abridged_len(offset, avail)
        } else if self.proto == PROTO_INTERMEDIATE_INT
            || self.proto == PROTO_PADDED_INTERMEDIATE_INT
        {
            self.next_intermediate_len(offset, avail)
        } else {
            Some(0)
        }
    }

    fn next_abridged_len(&self, offset: usize, avail: usize) -> Option<usize> {
        let first = self.plain_buf[offset];
        let (payload_len, header_len) = if first == 0x7F || first == 0xFF {
            if avail < 4 {
                return None;
            }
            let len = (self.plain_buf[offset + 1] as usize)
                | ((self.plain_buf[offset + 2] as usize) << 8)
                | ((self.plain_buf[offset + 3] as usize) << 16);
            (len * 4, 4)
        } else {
            (((first & 0x7F) as usize) * 4, 1)
        };
        if payload_len == 0 {
            return Some(0);
        }
        let packet_len = header_len + payload_len;
        (avail >= packet_len).then_some(packet_len)
    }

    fn next_intermediate_len(&self, offset: usize, avail: usize) -> Option<usize> {
        if avail < 4 {
            return None;
        }
        let raw = u32::from_le_bytes(self.plain_buf[offset..offset + 4].try_into().unwrap());
        let payload_len = (raw & 0x7FFF_FFFF) as usize;
        if payload_len == 0 {
            return Some(0);
        }
        let packet_len = 4 + payload_len;
        (avail >= packet_len).then_some(packet_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intermediate_packet(payload: &[u8]) -> Vec<u8> {
        let mut v = (payload.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn intermediate_splits_packets() {
        let p1 = intermediate_packet(b"hello"); // 4+5=9
        let p2 = intermediate_packet(b"world!!"); // 4+7=11
        let mut wire = p1.clone();
        wire.extend(&p2);
        let mut s = MsgSplitter::new(PROTO_INTERMEDIATE_INT);
        let parts = s.split(&wire, &wire);
        assert_eq!(parts, vec![p1, p2]);
    }

    #[test]
    fn partial_chunk_waits_for_rest() {
        let p = intermediate_packet(b"0123456789"); // 14 байт
        let mut s = MsgSplitter::new(PROTO_INTERMEDIATE_INT);
        assert!(s.split(&p[..5], &p[..5]).is_empty());
        let parts = s.split(&p[5..], &p[5..]);
        assert_eq!(parts, vec![p]);
    }

    #[test]
    fn abridged_short_and_long() {
        // короткий формат: 1 байт длины (payload = n*4), payload 4 байта
        let mut short = vec![1u8];
        short.extend_from_slice(b"abcd");
        // длинный: 0x7F + 3 байта LE длины в словах по 4 байта: 2 -> 8 байт payload
        let mut long = vec![0x7F, 2, 0, 0];
        long.extend_from_slice(b"12345678");
        let mut wire = short.clone();
        wire.extend(&long);
        let mut s = MsgSplitter::new(PROTO_ABRIDGED_INT);
        let parts = s.split(&wire, &wire);
        assert_eq!(parts, vec![short, long]);
    }

    #[test]
    fn zero_length_disables() {
        let mut wire = 0u32.to_le_bytes().to_vec();
        wire.extend_from_slice(b"tail");
        let mut s = MsgSplitter::new(PROTO_INTERMEDIATE_INT);
        let parts = s.split(&wire, &wire);
        assert_eq!(parts.len(), 1);
        assert!(s.is_disabled());
        // после отключения — прозрачно
        assert_eq!(s.split(b"x", b"x"), vec![b"x".to_vec()]);
    }

    #[test]
    fn flush_returns_tail() {
        let p = intermediate_packet(b"0123456789");
        let mut s = MsgSplitter::new(PROTO_INTERMEDIATE_INT);
        assert!(s.split(&p[..6], &p[..6]).is_empty());
        assert_eq!(s.flush(), vec![p[..6].to_vec()]);
        assert!(s.flush().is_empty());
    }
}
