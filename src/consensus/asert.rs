// src/consensus/asert.rs
// ASERTi3-2d Difficulty Adjustment Algorithm.
// Fixed-point integer math to ensure deterministic consensus.

use std::cmp;

// 10 minutes per block target
pub const IDEAL_BLOCK_TIME_SECONDS: i64 = 600; 
// 12-hour half-life optimized for mainnet bootstrapping
pub const ASERT_HALF_LIFE: i64 = 43200; 
// 16-bit precision shift (65536)
pub const RADIX: i64 = 16; 

/// Fractional factor used below ASERT_CUBIC_FIX_HEIGHT.
/// Formula: 65536 + frac + frac^2 / 2 + frac^3 / 4
/// It matches 2^x at x = 0 only and reaches 2.75 as x approaches 1. Kept
/// bit for bit, because every block below the activation height depends on it.
fn legacy_factor(frac: i128) -> i128 {
    let mut multiplier = 65536i128;
    multiplier = multiplier.saturating_add(frac);
    multiplier = multiplier.saturating_add((frac.saturating_mul(frac)) >> (RADIX + 1));
    multiplier.saturating_add((frac.saturating_mul(frac).saturating_mul(frac)) / 17179869184i128) // 4 * 65536^2 (2^34)
}

/// Canonical ASERTi3-2d approximation of 65536 * 2^(frac / 65536), for
/// 0 <= frac < 65536. Within 0.013% of 2^x and non-decreasing, including
/// across the boundary between two half-life windows.
fn canonical_factor(frac: i128) -> i128 {
    65536
        + ((195_766_423_245_049i128 * frac
            + 971_821_376i128 * frac * frac
            + 5_127i128 * frac * frac * frac
            + (1i128 << 47))
            >> 48)
}

/// Calculates the next target using strict 128-bit integer math.
/// Ensures cross-platform determinism.
/// `canonical` selects the fractional factor; see ASERT_CUBIC_FIX_HEIGHT.
pub fn calculate_asert_target(
    anchor_target: u64,
    anchor_time: u64,
    current_time: u64,
    height_diff: u64,
    canonical: bool,
) -> u64 {
    // 1. Calculate the ideal time elapsed
    // saturating_mul prevents overflow if height_diff is astronomically large
    let ideal_timespan = (height_diff as i64).saturating_mul(IDEAL_BLOCK_TIME_SECONDS);
    let actual_timespan = (current_time as i64).saturating_sub(anchor_time as i64);

    // 2. Calculate the Absolute Schedule Error (time_delta)
    // Positive means blocks are too slow (need to lower difficulty / increase target)
    // Negative means blocks are too fast (need to increase difficulty / decrease target)
    let time_delta = actual_timespan.saturating_sub(ideal_timespan);

    // 3. Fixed-point Exponent Calculation: exponent = (time_delta * 65536) / half_life
    // Using i128 to prevent overflow during intermediate multiplication
    let exponent = (time_delta as i128)
        .saturating_mul(1i128 << RADIX)
        .checked_div(ASERT_HALF_LIFE as i128)
        .unwrap_or(0);

    // L1 DEFENSE: The "7th Mine" Binary Magic. 
    // DO NOT use division `/` or modulo `%`.
    // Arithmetic right shift `>>` rounds towards negative infinity.
    // Bitwise AND `&` produces a strictly positive fractional component.
    let shifts = exponent >> RADIX; 
    let frac = exponent & ((1i128 << RADIX) - 1); 

    // 4. Factor for the fractional part of the exponent, 16-bit fixed point.
    let multiplier = if canonical { canonical_factor(frac) } else { legacy_factor(frac) };

    // 5. Apply the multiplier to the target using u128 to prevent overflow
    let mut new_target = (anchor_target as u128)
        .saturating_mul(multiplier as u128) >> RADIX;

    // 6. Apply integer bit shifts (The 2^shifts part of the exponential)
    if shifts < 0 {
        // Blocks are too fast. Shift right to decrease target (increase difficulty)
        let abs_shifts = shifts.unsigned_abs() as u32;
        if abs_shifts >= 64 {
            new_target = 1; // Prevent over-shifting into oblivion
        } else {
            new_target >>= abs_shifts;
        }
    } else {
        // Blocks are too slow. Shift left to increase target (decrease difficulty)
        let abs_shifts = shifts as u32;
        if abs_shifts >= 64 {
            new_target = u64::MAX as u128; // Hit difficulty floor safely
        } else {
            new_target <<= abs_shifts;
        }
    }

    // 7. Clamp to dynamic ASERT boundaries (16x stricter than static consensus::MAX_TARGET)
    let max_target = 0x0000_0000_FFFF_FFFFu64; // Dynamic runtime ceiling (Anchor Drift Defense)
    let min_target = 0x0000_0000_0000_0001u64; // Hardest difficulty
    
    let final_target = cmp::min(new_target, max_target as u128) as u64;
    cmp::max(final_target, min_target)
}




#[cfg(test)]
mod reference_tests {
    use super::*;

    #[test]
    fn zero_deviation_preserves_anchor_target() {
        let anchor_target = 1_000_000;
        let anchor_time = 100_000;
        let height_diff = 100;
        let current_time = anchor_time + (height_diff * IDEAL_BLOCK_TIME_SECONDS as u64);
        assert_eq!(
            calculate_asert_target(anchor_target, anchor_time, current_time, height_diff, false),
            anchor_target
        );
    }

    #[test]
    fn integer_half_life_shifts_scale_by_exact_powers_of_two() {
        let anchor_target = 1_000_000;
        let anchor_time = 100_000;
        let height_diff = 100;
        let ideal_time = anchor_time + (height_diff * IDEAL_BLOCK_TIME_SECONDS as u64);

        assert_eq!(
            calculate_asert_target(anchor_target, anchor_time, ideal_time + ASERT_HALF_LIFE as u64, height_diff, false),
            2_000_000
        );
        assert_eq!(
            calculate_asert_target(anchor_target, anchor_time, ideal_time - ASERT_HALF_LIFE as u64, height_diff, false),
            500_000
        );
    }

    #[test]
    fn fractional_half_life_follows_documented_hybrid_cubic_curve() {
        let anchor_target = 1_000_000;
        let anchor_time = 100_000;
        let height_diff = 100;

        assert_eq!(
            calculate_asert_target(anchor_target, anchor_time, 181_600, height_diff, false),
            1_656_250
        );
        assert_eq!(
            calculate_asert_target(anchor_target, anchor_time, 138_400, height_diff, false),
            828_125
        );
    }

    #[test]
    fn extreme_deviations_clamp_safely_without_overflow() {
        let anchor_target = 1_000_000;
        let anchor_time = 100_000;

        assert_eq!(
            calculate_asert_target(anchor_target, anchor_time, anchor_time + 100_000_000, 1, false),
            0x0000_0000_FFFF_FFFFu64
        );
        assert_eq!(
            calculate_asert_target(anchor_target, anchor_time, anchor_time, 100_000, false),
            1
        );
    }

    /// The factor over one whole window, and the first value of the next one.
    fn window(factor: fn(i128) -> i128) -> Vec<i128> {
        (0..65536).map(factor).chain(std::iter::once(2 * factor(0))).collect()
    }

    #[test]
    fn canonical_factor_never_decreases_across_a_half_life() {
        assert!(window(canonical_factor).windows(2).all(|w| w[0] <= w[1]));
        // The legacy curve does, at the boundary: 2.75 falls back to 2.
        let legacy = window(legacy_factor);
        assert!(legacy[65535] > legacy[65536]);
        assert_eq!(legacy[65535], 180_221);
    }

    #[test]
    fn canonical_factor_stays_within_0_013_percent_of_two_to_the_x() {
        for frac in 0..65536i128 {
            let exact = 65536.0 * (frac as f64 / 65536.0).exp2();
            let error = (canonical_factor(frac) as f64 / exact - 1.0).abs();
            assert!(error < 0.000_13, "frac {}: error {}", frac, error);
        }
    }

    /// One more second of lateness never makes a block harder to mine.
    #[test]
    fn canonical_target_never_falls_as_blocks_get_later() {
        let at = |t: u64| calculate_asert_target(1_000_000_000, 100_000, t, 1_000, true);
        let ideal = 100_000 + 600_000;
        let span = 2 * ASERT_HALF_LIFE as u64;
        assert!((ideal - span..ideal + span).all(|t| at(t) <= at(t + 1)));
    }

    #[test]
    fn both_factors_agree_on_whole_half_lives() {
        let ideal = 100_000 + 600_000u64;
        for k in 0..4u64 {
            let t = ideal + k * ASERT_HALF_LIFE as u64;
            assert_eq!(
                calculate_asert_target(1_000_000, 100_000, t, 1_000, true),
                calculate_asert_target(1_000_000, 100_000, t, 1_000, false),
            );
        }
    }
}
