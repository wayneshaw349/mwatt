//! Price inputs: the miner-voted KAS price (rate-limited) and the node-fetched day-ahead kWh price.
//!
//! On Kaspa the KAS price comes from the miner-voted median oracle and the kWh price from
//! oracle nodes that fetch grid operators' published day-ahead prices with zkTLS proofs.
//! Here both are modelled as plain inputs; proof checking is out of scope (see SPEC.md).

use crate::amounts::*;

/// Largest move the KAS oracle may make per hour: 25%.
pub const KAS_ORACLE_MAX_MOVE_PER_HOUR_PPM: Ppm = 250_000;

/// Miner-voted KAS price. Moves toward the voted median by at most 25% per elapsed hour,
/// so a flash crash on one venue never reaches it.
#[derive(Clone, Debug)]
pub struct KasOracle {
    pub price: NanoUsd,
    pub updated_at: u64,
}

impl KasOracle {
    pub fn new(price: NanoUsd, now: u64) -> Self {
        Self {
            price,
            updated_at: now,
        }
    }

    /// Apply a new voted median at time `now` (seconds). Returns the oracle price after the limit.
    pub fn update(&mut self, voted_median: NanoUsd, now: u64) -> NanoUsd {
        let hours = ((now.saturating_sub(self.updated_at)) / 3600).max(1) as u128;
        let max_step = apply_ppm(self.price, KAS_ORACLE_MAX_MOVE_PER_HOUR_PPM * hours).max(1);
        self.price = if voted_median > self.price {
            voted_median.min(self.price + max_step)
        } else {
            voted_median.max(self.price.saturating_sub(max_step)).max(1)
        };
        self.updated_at = now;
        self.price
    }
}

/// One oracle node's day-ahead report: the 24-hour average price at each hub
/// (PJM West, ERCOT North, CAISO SP15), in nano-dollars per kWh.
#[derive(Clone, Debug)]
pub struct NodeReport {
    pub node: String,
    pub hub_prices: Vec<NanoUsd>,
    /// Whether the zkTLS proof verified. Unproven reports are ignored.
    pub proof_ok: bool,
}

/// Daily kWh price may move at most +/-20% from the previous day.
pub const KWH_SPIKE_GUARD_PPM: Ppm = 200_000;
/// Nodes within +/-2% of the final median are paid.
pub const NODE_REWARD_BAND_PPM: Ppm = 20_000;

pub fn median(mut v: Vec<u128>) -> Option<u128> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2
    })
}

/// Result of aggregating one day's node reports.
#[derive(Clone, Debug, PartialEq)]
pub struct KwhDay {
    pub price: NanoUsd,
    /// Nodes that earn today's node share.
    pub paid_nodes: Vec<String>,
}

/// Aggregate node reports: median across hubs per node, median across nodes, then the spike guard
/// against `previous` (yesterday's price, if any). Returns None if no proven report exists.
pub fn aggregate_kwh(reports: &[NodeReport], previous: Option<NanoUsd>) -> Option<KwhDay> {
    let per_node: Vec<(String, NanoUsd)> = reports
        .iter()
        .filter(|r| r.proof_ok)
        .filter_map(|r| median(r.hub_prices.clone()).map(|m| (r.node.clone(), m)))
        .collect();
    let raw = median(per_node.iter().map(|(_, p)| *p).collect())?;
    let price = match previous {
        Some(prev) => {
            let band = apply_ppm(prev, KWH_SPIKE_GUARD_PPM);
            raw.clamp(prev - band, prev + band)
        }
        None => raw,
    };
    let band = apply_ppm(raw, NODE_REWARD_BAND_PPM);
    let paid_nodes = per_node
        .into_iter()
        .filter(|(_, p)| p.abs_diff(raw) <= band)
        .map(|(n, _)| n)
        .collect();
    Some(KwhDay { price, paid_nodes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oracle_ignores_flash_wick() {
        let mut o = KasOracle::new(usd(0.02), 0);
        // One venue prints -90% for a moment: the oracle can move at most 25% in that hour.
        let p = o.update(usd(0.002), 3600);
        assert_eq!(p, usd(0.015));
    }

    #[test]
    fn kwh_median_and_spike_guard() {
        let r = |n: &str, a: f64, b: f64, c: f64, ok: bool| NodeReport {
            node: n.into(),
            hub_prices: vec![usd(a), usd(b), usd(c)],
            proof_ok: ok,
        };
        let reports = vec![
            r("a", 0.040, 0.045, 0.050, true),
            r("b", 0.041, 0.046, 0.049, true),
            r("c", 0.200, 0.300, 0.400, true),  // outlier node
            r("d", 0.001, 0.001, 0.001, false), // unproven, ignored
        ];
        let day = aggregate_kwh(&reports, None).unwrap();
        assert_eq!(day.price, usd(0.046)); // median of 0.045, 0.046, 0.300
        assert_eq!(day.paid_nodes, vec!["b".to_string()]);
        let guarded = aggregate_kwh(&reports, Some(usd(0.030))).unwrap();
        assert_eq!(guarded.price, usd(0.036)); // capped at +20%
    }
}
