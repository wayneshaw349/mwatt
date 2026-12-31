//! Script-unit budgets, as the network enforces them after Toccata.
//!
//! A version-1 transaction input declares a compute budget (`u16`); the engine may spend
//! `budget x 10,000` script units on it plus a free 9,999. Each signature check costs 100,000
//! units. These helpers let the tests run every covenant under exactly that limit.

use kaspa_consensus_core::mass::{ScriptUnits, SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT};
use kaspa_consensus_core::tx::TransactionInput;

/// Measured cost of one signature check (`OP_CHECKSIG`, `OP_CHECKSIGFROMSTACK`).
pub const UNITS_PER_SIGNATURE: u64 = 100_000;

/// Compute budget to declare for an input: `2 + 10 x signatures` in its signature script.
/// Every M-watt covenant uses under 10,000 units besides its signature checks (measured with
/// `MWATT_UNLIMITED=1 MWATT_UNITS=1 cargo test`), so this always covers it with room to spare.
pub fn budget(signature_script: &[u8]) -> u16 {
    (2 + 10 * signatures_in(signature_script)) as u16
}

/// Count the pushes in a signature script that are signatures (64 bytes, or 65 with a sighash
/// type).
pub fn signatures_in(script: &[u8]) -> usize {
    let (mut i, mut n) = (0usize, 0usize);
    while i < script.len() {
        let op = script[i] as usize;
        i += 1;
        let len = match op {
            0x01..=0x4b => op,
            0x4c => {
                let l = *script.get(i).unwrap_or(&0) as usize;
                i += 1;
                l
            }
            0x4d => {
                let l = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i += 2;
                l
            }
            0x4e => {
                let l = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i += 4;
                l
            }
            _ => 0,
        };
        if len == 64 || len == 65 {
            n += 1;
        }
        i += len;
    }
    n
}

/// Units the engine may use for this input: what the network allows for the budget `budget()`
/// gives its signature script (tests use this to run every covenant under the real limit).
/// `MWATT_UNLIMITED=1` lifts it, for measuring.
pub fn limit(input: &TransactionInput) -> ScriptUnits {
    if std::env::var("MWATT_UNLIMITED").is_ok() {
        return ScriptUnits(u64::MAX);
    }
    kaspa_consensus_core::tx::ComputeCommit::from(kaspa_consensus_core::mass::ComputeBudget::from(
        budget(&input.signature_script),
    ))
    .allowed_script_units()
}

/// With `MWATT_UNITS=1`, print the units one input used (tagged with the test's name).
pub fn record(input_idx: usize, used: u64) {
    if std::env::var("MWATT_UNITS").is_ok() {
        let t = std::thread::current();
        eprintln!(
            "UNITS {} input{} {} (budget {})",
            t.name().unwrap_or("?"),
            input_idx,
            used,
            budget_for(used)
        );
    }
}

/// Smallest compute budget that covers `units` (after the free per-input allowance).
pub fn budget_for(units: u64) -> u64 {
    units
        .saturating_sub(SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT - 1)
        .div_ceil(SCRIPT_UNITS_PER_COMPUTE_BUDGET_UNIT)
}
