use std::collections::VecDeque;

/// Default per-session ring buffer size: 1 MiB (`docs/05-protocol-spec.md` §4.2).
pub const DEFAULT_RING_BUFFER_CAP: usize = 1_048_576;

/// Result of replaying buffered terminal output from a requested `last_offset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySlice {
    pub start_offset: u64,
    pub skipped_bytes: u64,
    pub data: Vec<u8>,
}

/// Byte-offset-indexed ring buffer for seamless disconnect/reconnect terminal catch-up.
#[derive(Debug)]
pub struct OutputRingBuffer {
    cap: usize,
    buf: VecDeque<u8>,
    total_written: u64,
}

impl OutputRingBuffer {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1024);
        Self {
            cap,
            buf: VecDeque::with_capacity(cap.min(65_536)),
            total_written: 0,
        }
    }

    pub fn current_offset(&self) -> u64 {
        self.total_written
    }

    pub fn earliest_offset(&self) -> u64 {
        self.total_written.saturating_sub(self.buf.len() as u64)
    }

    /// Append output bytes and return the starting `stream_offset` of this chunk.
    pub fn push(&mut self, data: &[u8]) -> u64 {
        let start = self.total_written;
        if data.is_empty() {
            return start;
        }
        self.total_written = self.total_written.saturating_add(data.len() as u64);

        if data.len() >= self.cap {
            self.buf.clear();
            let tail = &data[data.len() - self.cap..];
            self.buf.extend(tail.iter().copied());
        } else {
            let overflow = (self.buf.len() + data.len()).saturating_sub(self.cap);
            if overflow > 0 {
                self.buf.drain(..overflow);
            }
            self.buf.extend(data.iter().copied());
        }
        start
    }

    /// Compute the exact byte slice to replay for a client reconnecting with `last_offset`.
    pub fn replay_from(&self, last_offset: Option<u64>) -> ReplaySlice {
        let earliest = self.earliest_offset();
        let current = self.total_written;

        match last_offset {
            None => {
                let mut data = Vec::with_capacity(self.buf.len());
                let (s1, s2) = self.buf.as_slices();
                data.extend_from_slice(s1);
                data.extend_from_slice(s2);
                ReplaySlice {
                    start_offset: earliest,
                    skipped_bytes: 0,
                    data,
                }
            }
            Some(off) if off >= current => ReplaySlice {
                start_offset: current,
                skipped_bytes: 0,
                data: Vec::new(),
            },
            Some(off) if off >= earliest => {
                let skip_in_buf = (off - earliest) as usize;
                let data: Vec<u8> = self.buf.iter().skip(skip_in_buf).copied().collect();
                ReplaySlice {
                    start_offset: off,
                    skipped_bytes: 0,
                    data,
                }
            }
            Some(off) => {
                let skipped_bytes = earliest - off;
                let mut data = Vec::with_capacity(self.buf.len());
                let (s1, s2) = self.buf.as_slices();
                data.extend_from_slice(s1);
                data.extend_from_slice(s2);
                ReplaySlice {
                    start_offset: earliest,
                    skipped_bytes,
                    data,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_catchup_and_overflow_skip_accounting() {
        let mut rb = OutputRingBuffer::new(1024);
        assert_eq!(rb.push(b"hello "), 0);
        assert_eq!(rb.push(b"world!"), 6);
        assert_eq!(rb.current_offset(), 12);

        let r1 = rb.replay_from(Some(6));
        assert_eq!(r1.start_offset, 6);
        assert_eq!(r1.skipped_bytes, 0);
        assert_eq!(r1.data, b"world!");

        let r_end = rb.replay_from(Some(12));
        assert!(r_end.data.is_empty());
        assert_eq!(r_end.skipped_bytes, 0);

        // Overflow ring buffer
        let big = vec![b'X'; 1500];
        let start = rb.push(&big);
        assert_eq!(start, 12);
        assert_eq!(rb.current_offset(), 1512);
        assert_eq!(rb.earliest_offset(), 1512 - 1024);

        let r_old = rb.replay_from(Some(10));
        assert_eq!(r_old.start_offset, 488);
        assert_eq!(r_old.skipped_bytes, 478);
        assert_eq!(r_old.data.len(), 1024);
    }
}
