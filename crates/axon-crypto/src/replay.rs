use crate::CryptoError;

/// Default RFC 6479 sliding anti-replay window size in bits (2048 packets).
const BITMAP_WORDS: usize = 32;
const WORD_BITS: u64 = 64;
const WINDOW_SIZE: u64 = (BITMAP_WORDS as u64) * WORD_BITS;

/// RFC 6479 sliding-window anti-replay bitmap for explicit 64-bit Noise nonces.
///
/// Supports arbitrary out-of-order delivery within `WINDOW_SIZE` (2048 packets) so high-priority
/// `P0`/`P1` frames can jump ahead of low-priority `P3` frames without breaking decryption, while
/// strictly blocking duplicate or too-old nonces.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: [u64; BITMAP_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; BITMAP_WORDS],
        }
    }

    pub const fn window_size() -> u64 {
        WINDOW_SIZE
    }

    /// Check whether `nonce` is valid without advancing or mutating window state.
    ///
    /// Call this BEFORE AEAD decryption, then call `accept(nonce)` ONLY AFTER AEAD succeeds.
    pub fn check(&self, nonce: u64) -> Result<(), CryptoError> {
        if !self.initialized || nonce > self.highest {
            return Ok(());
        }
        let diff = self.highest - nonce;
        if diff >= WINDOW_SIZE {
            return Err(CryptoError::ReplayDetected(nonce));
        }
        if self.is_bit_set(nonce) {
            return Err(CryptoError::ReplayDetected(nonce));
        }
        Ok(())
    }

    /// Record an authenticated `nonce` in the window, rejecting duplicates and out-of-window nonces.
    pub fn accept(&mut self, nonce: u64) -> Result<(), CryptoError> {
        self.check(nonce)?;

        if !self.initialized {
            self.initialized = true;
            self.highest = nonce;
            self.set_bit(nonce);
            return Ok(());
        }

        if nonce > self.highest {
            let new_block = nonce / WORD_BITS;
            let old_block = self.highest / WORD_BITS;
            let block_diff = new_block - old_block;

            if block_diff >= BITMAP_WORDS as u64 {
                self.bitmap = [0u64; BITMAP_WORDS];
            } else {
                for b in (old_block + 1)..=new_block {
                    self.bitmap[(b as usize) % BITMAP_WORDS] = 0;
                }
            }
            self.highest = nonce;
        }

        self.set_bit(nonce);
        Ok(())
    }

    fn is_bit_set(&self, nonce: u64) -> bool {
        let word_idx = ((nonce / WORD_BITS) as usize) % BITMAP_WORDS;
        let bit_idx = nonce % WORD_BITS;
        (self.bitmap[word_idx] & (1u64 << bit_idx)) != 0
    }

    fn set_bit(&mut self, nonce: u64) {
        let word_idx = ((nonce / WORD_BITS) as usize) % BITMAP_WORDS;
        let bit_idx = nonce % WORD_BITS;
        self.bitmap[word_idx] |= 1u64 << bit_idx;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_nonce_zero_and_blocks_duplicate() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(0).is_ok());
        assert!(matches!(w.accept(0), Err(CryptoError::ReplayDetected(0))));
    }

    #[test]
    fn allows_out_of_order_within_2048_window() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(1000).is_ok());
        // Older packets arriving out of order
        assert!(w.accept(0).is_ok());
        assert!(w.accept(500).is_ok());
        assert!(w.accept(999).is_ok());
        // Replays blocked
        assert!(w.accept(500).is_err());
        assert!(w.accept(1000).is_err());
        assert!(w.accept(0).is_err());
    }

    #[test]
    fn exact_window_boundary_2048() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(3000).is_ok());
        // diff = 2047 -> inside window
        assert!(w.accept(3000 - 2047).is_ok());
        // diff = 2048 -> outside window
        assert!(w.accept(3000 - 2048).is_err());
    }

    #[test]
    fn large_forward_jump_clears_stale_bits() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(10).is_ok());
        assert!(w.accept(10 + 4096).is_ok());
        // Old nonce is now outside window
        assert!(w.accept(10).is_err());
        // Nonce 10 + 4096 - 100 was never seen, must be accepted
        assert!(w.accept(10 + 4096 - 100).is_ok());
        assert!(w.accept(10 + 4096 - 100).is_err());
    }
}
