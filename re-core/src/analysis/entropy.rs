//! Entropy analysis for binary data.
//!
//! Computes Shannon entropy over sliding windows to identify regions of
//! interest: packed/encrypted data (high entropy), code (medium), and
//! structured data (low).

use crate::memory::MemoryMap;
use std::sync::LazyLock;

/// Most overview windows contain exactly 256 bytes. Reuse each possible
/// contribution without changing the order of the floating-point sum.
static CONTRIBUTIONS: LazyLock<[f64; 257]> = LazyLock::new(|| {
    std::array::from_fn(|count| {
        if count == 0 {
            return 0.;
        }
        let p = count as f64 / 256.;
        p * p.log2()
    })
});

/// A single entropy sample for a region of the binary.
#[derive(Debug, Clone)]
pub struct EntropySample {
    pub address: u64,
    pub entropy: f64,
    pub size: usize,
}

/// Result of full-binary entropy analysis.
#[derive(Debug, Clone, Default)]
pub struct EntropyMap {
    pub samples: Vec<EntropySample>,
    pub min_address: u64,
    pub max_address: u64,
}

/// Compute Shannon entropy (0.0–8.0) for a byte slice.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    if data.len() == 256 {
        let table = &*CONTRIBUTIONS;
        return counts.iter().fold(0., |sum, &c| sum - table[c]);
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Stream windows in segment order, including partial windows at each end.
/// Both the window size and step are clamped to at least one byte.
pub fn entropy_samples(
    memory: &MemoryMap,
    window_size: usize,
    step: usize,
) -> impl Iterator<Item = EntropySample> + '_ {
    let window_size = window_size.max(1);
    let step = step.max(1);
    memory.segments.iter().flat_map(move |segment| {
        (0..segment.data.len()).step_by(step).map(move |offset| {
            let end = offset.saturating_add(window_size).min(segment.data.len());
            let window = &segment.data[offset..end];
            EntropySample {
                address: segment.start.saturating_add(offset as u64),
                entropy: shannon_entropy(window),
                size: window.len(),
            }
        })
    })
}

/// Collect every sliding window. Use [`entropy_samples`] for a streaming overview.
pub fn compute_entropy_map(memory: &MemoryMap, window_size: usize, step: usize) -> EntropyMap {
    let mut min_address = u64::MAX;
    let mut max_address = 0;
    for segment in memory.segments.iter().filter(|s| !s.data.is_empty()) {
        min_address = min_address.min(segment.start);
        max_address = max_address.max(segment.start.saturating_add(segment.size));
    }
    EntropyMap {
        samples: entropy_samples(memory, window_size, step).collect(),
        min_address,
        max_address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{MemorySegment, Permissions};

    #[test]
    fn cached_entropy_matches_direct_sum_for_all_frequencies() {
        for first in 0..=256 {
            let mut data = [0; 256];
            data[first..].fill(1);
            let mut expected = 0.0;
            for count in [first, 256 - first] {
                if count != 0 {
                    let p = count as f64 / 256.;
                    expected -= p * p.log2();
                }
            }
            assert_eq!(shannon_entropy(&data), expected);
        }
    }

    #[test]
    fn entropy_of_zeros_is_zero() {
        let data = vec![0u8; 256];
        assert!((shannon_entropy(&data) - 0.0).abs() < 0.001);
    }

    #[test]
    fn entropy_of_uniform_is_eight() {
        let data: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&data) - 8.0).abs() < 0.001);
    }

    #[test]
    fn entropy_map_segments() {
        let mut memory = MemoryMap::default();
        memory
            .add_segment(MemorySegment {
                name: "text".into(),
                start: 0x1000,
                size: 512,
                data: vec![0x90; 512],
                permissions: Permissions::READ | Permissions::EXECUTE,
            })
            .unwrap();
        let map = compute_entropy_map(&memory, 256, 256);
        assert_eq!(map.samples.len(), 2);
        assert_eq!((map.min_address, map.max_address), (0x1000, 0x1200));
        let windows = entropy_samples(&memory, usize::MAX, 300)
            .map(|w| (w.address, w.size))
            .collect::<Vec<_>>();
        assert_eq!(windows, [(0x1000, 512), (0x112c, 212)]);
        assert_eq!(entropy_samples(&memory, 0, 0).count(), 512);
        // All 0x90 bytes → very low entropy
        assert!(map.samples[0].entropy < 0.1);
    }

    #[test]
    fn entropy_empty_memory() {
        let memory = MemoryMap::default();
        let map = compute_entropy_map(&memory, 256, 256);
        assert!(map.samples.is_empty());
    }
}
