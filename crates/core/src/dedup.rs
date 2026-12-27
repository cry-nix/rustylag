pub const DEDUP_WINDOW_SIZE: usize = 1024;

/// A bounded sequence-number window that tolerates packet reordering and u32 wraparound.
#[derive(Debug, Clone)]
pub struct SequenceDeduplicator {
    highest: Option<u32>,
    slots: [Option<u32>; DEDUP_WINDOW_SIZE],
}

impl Default for SequenceDeduplicator {
    fn default() -> Self {
        Self {
            highest: None,
            slots: [None; DEDUP_WINDOW_SIZE],
        }
    }
}

impl SequenceDeduplicator {
    /// Returns true once for each sequence number inside the active window.
    /// Duplicate and too-old packets return false.
    pub fn accept(&mut self, sequence: u32) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(sequence);
            self.slots[sequence as usize % DEDUP_WINDOW_SIZE] = Some(sequence);
            return true;
        };

        let signed_delta = sequence.wrapping_sub(highest) as i32;
        if signed_delta > 0 {
            let advance = signed_delta as usize;
            if advance >= DEDUP_WINDOW_SIZE {
                self.slots.fill(None);
            }
            self.highest = Some(sequence);
        } else {
            let age = highest.wrapping_sub(sequence);
            if age as usize >= DEDUP_WINDOW_SIZE {
                return false;
            }
        }

        let slot = &mut self.slots[sequence as usize % DEDUP_WINDOW_SIZE];
        if *slot == Some(sequence) {
            return false;
        }

        *slot = Some(sequence);
        true
    }

    pub fn highest_seen(&self) -> Option<u32> {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicates_and_accepts_reordered_packets() {
        let mut window = SequenceDeduplicator::default();
        assert!(window.accept(100));
        assert!(window.accept(102));
        assert!(window.accept(101));
        assert!(!window.accept(101));
        assert!(!window.accept(100));
    }

    #[test]
    fn rejects_packets_older_than_the_window() {
        let mut window = SequenceDeduplicator::default();
        assert!(window.accept(1));
        assert!(window.accept(DEDUP_WINDOW_SIZE as u32 + 2));
        assert!(!window.accept(1));
    }

    #[test]
    fn handles_u32_wraparound() {
        let mut window = SequenceDeduplicator::default();
        assert!(window.accept(u32::MAX - 1));
        assert!(window.accept(u32::MAX));
        assert!(window.accept(0));
        assert!(window.accept(1));
        assert!(!window.accept(u32::MAX));
    }
}
