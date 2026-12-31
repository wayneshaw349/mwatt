//! The term fee: one formula, recomputed daily, uncapped, locked at mint.
//!
//! ```text
//! vol_ratio = vol_7d / vol_90d
//! window    = clamp(round(60 / vol_ratio^2), 14, 60) days
//! term      = clamp(round(24 / vol_ratio), 18, 24) hours
//! trend     = max(0, -mean(daily KAS % change, last `window` days) - 2 x std / sqrt(window))
//! util      = used / (used + offered)
//! fee_term  = max(0.005%, 0.05% + 1.0 x trend + 0.05% x min(util,0.8) + 2.0% x max(0, util-0.8))
//! ```
//!
//! Statistics are computed in f64 in this reference model and rounded to ppm. A covenant
//! implementation may use integer approximations; tests pin the expected values.

use crate::amounts::*;

pub const FEE_FLOOR_PPM: Ppm = 50; // 0.005%
pub const FEE_BASE_PPM: Ppm = 500; // 0.05%
pub const UTIL_LOW_PPM: f64 = 500.0; // 0.05% across 0..80% use
pub const UTIL_HIGH_PPM: f64 = 20_000.0; // 2.0% per unit of use above 80%
/// Transfers of this many M-watt or more pay the full energy fee; smaller ones pay their share.
pub const FULL_FEE_MWATT: u128 = 1_000;
pub const NODE_SHARE_PPM: Ppm = 80_000; // 8% of term fees

/// Market statistics derived from daily KAS closes.
#[derive(Clone, Debug, PartialEq)]
pub struct Stats {
    pub vol_ratio: f64,
    pub window_days: usize,
    pub term_hours: u64,
    pub trend: f64,
    /// The plain trend, noise included: the default miner quote uses it (rises fast in a bear).
    pub trend_raw: f64,
    /// How far the last close is below the highest close of the last 90 days (0.2 = 20% down).
    pub drawdown_90d: f64,
    /// Mean absolute daily move over 7 days (volatility pause input).
    pub mean_abs_7d: f64,
}

fn returns(closes: &[NanoUsd]) -> Vec<f64> {
    closes
        .windows(2)
        .map(|w| w[1] as f64 / w[0] as f64 - 1.0)
        .collect()
}
fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / v.len() as f64
}
fn std(v: &[f64]) -> f64 {
    let m = mean(v);
    (v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len() as f64).sqrt()
}
fn tail(v: &[f64], n: usize) -> &[f64] {
    &v[v.len().saturating_sub(n)..]
}

/// Compute statistics from daily closes (oldest first). Needs at least 8 closes.
pub fn stats(closes: &[NanoUsd]) -> Stats {
    let r = returns(closes);
    assert!(r.len() >= 7, "need at least 8 daily closes");
    let v7 = std(tail(&r, 7));
    let v90 = std(tail(&r, 90));
    let vol_ratio = if v90 > 0.0 { v7 / v90 } else { 1.0 };
    let vr = vol_ratio.max(1e-9);
    let window_days = ((60.0 / (vr * vr)).round() as usize).clamp(14, 60);
    let term_hours = ((24.0 / vr).round() as u64).clamp(18, 24);
    // Only a real fall counts: the mean drop must exceed two standard errors of daily noise.
    let w = tail(&r, window_days);
    let trend = (-mean(w) - TREND_NOISE_SE * std(w) / (w.len() as f64).sqrt()).max(0.0);
    let trend_raw = (-mean(w)).max(0.0);
    let last90 = &closes[closes.len().saturating_sub(91)..];
    let high = last90.iter().copied().max().unwrap_or(1).max(1) as f64;
    let drawdown_90d = (1.0 - *closes.last().unwrap() as f64 / high).max(0.0);
    let mean_abs_7d = mean(&tail(&r, 7).iter().map(|x| x.abs()).collect::<Vec<_>>());
    Stats {
        vol_ratio,
        window_days,
        term_hours,
        trend,
        trend_raw,
        drawdown_90d,
        mean_abs_7d,
    }
}

/// Typical cost of protecting with USDT instead (sell KAS, buy back later: exchange and withdraw
/// fees), in ppm, for comparing a miner's quote with the holder's alternative.
pub const USDT_ROUND_TRIP_PPM: Ppm = 3_000;

/// Days of protection for which a quote (ppm per daily term) is cheaper than a USDT round trip.
pub fn days_cheaper_than_usdt(quote_ppm: Ppm) -> f64 {
    USDT_ROUND_TRIP_PPM as f64 / quote_ppm.max(1) as f64
}

/// A bear market: KAS at least 20% below its highest close of the last 90 days.
pub const BEAR_DRAWDOWN: f64 = 0.20;
/// The default quote starts rising once KAS is 10% below that high.
pub const CREEP_START: f64 = 0.10;
/// Default quote in a moderate bear (20% below the high): about 6.5% a month, near the miner's
/// break-even in a -60% year and still under a one-day USDT round trip.
pub const BEAR_QUOTE_PPM: Ppm = 2_167;
/// A deep bear: KAS 40% below its 90-day high, where the default reaches its ceiling.
pub const DEEP_BEAR_DRAWDOWN: f64 = 0.40;
/// Default quote in a deep bear: 0.3% a day, about 9% a month.
pub const DEEP_BEAR_QUOTE_PPM: Ppm = 3_000;

/// The default miner quote for KAS `drawdown` below its 90-day high, never below `floor`: the
/// minimum until 10% down, rising in a straight line to about 6.5% a month at 20% down (a
/// moderate bear), then on to 0.3% a day (about 9% a month) at 40% down (a deep bear).
pub fn default_quote_for(drawdown: f64, floor: Ppm) -> Ppm {
    let ramp = |d0: f64, d1: f64, a: f64, b: f64| {
        a + ((drawdown - d0) / (d1 - d0)).clamp(0.0, 1.0) * (b - a).max(0.0)
    };
    let f = floor as f64;
    let q = if drawdown <= BEAR_DRAWDOWN {
        ramp(CREEP_START, BEAR_DRAWDOWN, f, BEAR_QUOTE_PPM as f64)
    } else {
        let start = (BEAR_QUOTE_PPM as f64).max(f);
        ramp(
            BEAR_DRAWDOWN,
            DEEP_BEAR_DRAWDOWN,
            start,
            DEEP_BEAR_QUOTE_PPM as f64,
        )
    };
    (q.round() as Ppm).max(floor)
}

/// The default miner quote from price statistics (see `default_quote_for`). Miners may quote
/// lower or higher; never below the minimum.
pub fn default_quote_ppm(s: &Stats, used: MicroUnits, offered: MicroUnits) -> Ppm {
    default_quote_for(s.drawdown_90d, fee_ppm(s.trend, used, offered))
}

/// Standard errors of noise a fall must exceed before the trend fee applies.
pub const TREND_NOISE_SE: f64 = 2.0;

/// Term fee in ppm for the given trend and backing use (`used`, `offered` in micro-units).
pub fn fee_ppm(trend: f64, used: MicroUnits, offered: MicroUnits) -> Ppm {
    let util = if used + offered == 0 {
        1.0
    } else {
        used as f64 / (used + offered) as f64
    };
    let f = FEE_BASE_PPM as f64
        + trend * PPM as f64
        + UTIL_LOW_PPM * util.min(0.8)
        + UTIL_HIGH_PPM * (util - 0.8).max(0.0);
    (f.round() as Ppm).max(FEE_FLOOR_PPM)
}

/// Usage fee per transfer, in kWh: the network's electricity per on-chain transaction.
///
/// ```text
/// fee_kwh = hashrate (H/s, 30-day avg) x fleet J/TH x 1 hour / on-chain transactions per hour (30-day avg)
/// ```
///
/// Lower hashrate -> lower fee; more transactions -> lower fee. Oracles report hashrate and the
/// on-chain transaction count (any node can count them); the result is fixed at mint for the term.
pub fn transfer_fee_kwh(hashrate_hs: f64, fleet_j_per_th: f64, tx_per_hour: f64) -> f64 {
    assert!(tx_per_hour > 0.0);
    let watts = hashrate_hs / 1e12 * fleet_j_per_th; // J/s
    let kwh_per_hour = watts / 1000.0;
    kwh_per_hour / tx_per_hour
}

/// Usage fee for one transfer: the energy fee (`cap`, sompi) in tenths, one tenth per 100 M-watt
/// moved (rounded up), never more than the full fee.
///
/// ```text
/// fee = cap x min(10, ceil(units moved / 100 M-watt)) / 10
/// ```
pub fn usage_fee_sompi(cap: Sompi, units: MicroUnits) -> Sompi {
    let step = FULL_FEE_MWATT / 10 * MICRO_PER_UNIT;
    let tenths = units.div_ceil(step).min(10);
    cap * tenths / 10
}

/// That fee in sompi, at the term's kWh price and the KAS price (both in USD).
pub fn transfer_fee_sompi(fee_kwh: f64, kwh_usd: f64, kas_usd: f64) -> i64 {
    (fee_kwh * kwh_usd / kas_usd * 1e8).round() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(n: usize) -> Vec<NanoUsd> {
        // Alternating +/-3% days: no trend, steady volatility.
        let mut p = usd(0.02) as f64;
        (0..n)
            .map(|i| {
                p *= if i % 2 == 0 { 1.03 } else { 1.0 / 1.03 };
                p as NanoUsd
            })
            .collect()
    }

    #[test]
    fn calm_market_fee_is_small() {
        let s = stats(&flat(91));
        assert_eq!(s.term_hours, 24);
        assert!(s.trend < 0.001);
        // 0.05% base + 0.05% x 0.3 use = 0.065%
        let f = fee_ppm(s.trend, 300, 700);
        assert!((640..=700).contains(&f), "fee {f}");
    }

    #[test]
    fn falling_market_raises_fee() {
        let mut c = flat(70);
        let mut p = *c.last().unwrap() as f64;
        // A real fall, not noise: 2% down every day for a month (KAS -45%).
        for _ in 0..30 {
            p *= 0.98;
            c.push(p as NanoUsd);
        }
        let s = stats(&c);
        assert!(s.trend > 0.003, "trend {}", s.trend);
        assert!(fee_ppm(s.trend, 500, 500) > fee_ppm(0.0, 500, 500) + 3_000);
    }

    #[test]
    fn noise_alone_charges_no_trend() {
        // Random-looking +/-5% days with no real direction: no trend fee.
        let mut c: Vec<NanoUsd> = vec![1_000_000_000];
        let mut x: u64 = 7;
        for _ in 0..90 {
            x = x * 16807 % 2_147_483_647;
            let up = x % 2 == 0;
            let p = *c.last().unwrap() as f64 * if up { 1.05 } else { 1.0 / 1.05 };
            c.push(p as NanoUsd);
        }
        assert_eq!(stats(&c).trend, 0.0);
    }

    #[test]
    fn default_quote_creeps_to_6_5_percent_in_a_moderate_bear_and_9_in_a_deep_one() {
        let mut c = flat(70);
        let mut p = *c.last().unwrap() as f64;
        for _ in 0..30 {
            p *= 0.98;
            c.push(p as NanoUsd);
        }
        let s = stats(&c);
        // KAS 45% below its high: a deep bear, so the default is 9% a month (0.3% a day).
        assert!(s.drawdown_90d > DEEP_BEAR_DRAWDOWN);
        assert_eq!(
            default_quote_ppm(&s, 500, 500),
            DEEP_BEAR_QUOTE_PPM.max(fee_ppm(s.trend, 500, 500))
        );
        // 20% down: a moderate bear, about 6.5% a month; 30% down: halfway to 9%.
        assert_eq!(default_quote_for(0.20, 750), 2_167);
        assert_eq!(default_quote_for(0.30, 750), 2_584);
        assert_eq!(default_quote_for(0.05, 750), 750);
        // Calm market: the default is the minimum.
        let calm = stats(&flat(91));
        assert_eq!(
            default_quote_ppm(&calm, 500, 500),
            fee_ppm(calm.trend, 500, 500)
        );
        // 15% down: halfway between the minimum and 0.3% a day.
        let mut c = flat(91);
        let last = *c.last().unwrap() as f64;
        let high = *c[c.len() - 91..].iter().max().unwrap() as f64;
        c.push((high * 0.85).min(last) as NanoUsd);
        let h = stats(&c);
        let q = default_quote_ppm(&h, 500, 500);
        let f = fee_ppm(h.trend, 500, 500);
        assert!(q > f && q < BEAR_QUOTE_PPM, "creeping: {q}");
        // 0.075% a day beats a 0.3% USDT round trip for 4 days.
        assert!((days_cheaper_than_usdt(750) - 4.0).abs() < 1e-9);
    }

    #[test]
    fn scarce_backing_raises_fee_steeply() {
        assert_eq!(fee_ppm(0.0, 0, 1), 500);
        assert_eq!(fee_ppm(0.0, 8, 2), 900);
        assert_eq!(fee_ppm(0.0, 1, 0), 4_900);
    }

    #[test]
    fn wild_market_shortens_term_to_18h_minimum() {
        let mut c = flat(84);
        let mut p = *c.last().unwrap() as f64;
        for i in 0..7 {
            p *= if i % 2 == 0 { 1.15 } else { 1.0 / 1.15 };
            c.push(p as NanoUsd);
        }
        assert_eq!(stats(&c).term_hours, 18);
    }

    #[test]
    fn transfer_fee_follows_hashrate_and_traffic() {
        // Dec 2026: ~224 PH/s, mixed fleet ~110 J/TH, ~20,000 transactions an hour.
        let kwh = transfer_fee_kwh(224e15, 110.0, 20_000.0);
        assert!((kwh - 1.232).abs() < 0.001, "{kwh}");
        // Half the hashrate halves the fee; ten times the traffic cuts it tenfold.
        assert!((transfer_fee_kwh(112e15, 110.0, 20_000.0) - kwh / 2.0).abs() < 1e-9);
        assert!((transfer_fee_kwh(224e15, 110.0, 200_000.0) - kwh / 10.0).abs() < 1e-9);
        // At $0.045/kWh and KAS $0.025: about 2.2 KAS per transfer.
        let s = transfer_fee_sompi(kwh, 0.045, 0.025);
        assert!(s > 220_000_000 && s < 223_000_000, "{s}");
    }

    #[test]
    fn fee_rises_in_tenths_up_to_the_full_fee() {
        let cap = 220_000_000; // 2.2 KAS
        assert_eq!(usage_fee_sompi(cap, units(10.0)), 22_000_000); // up to 100 M-watt: a tenth
        assert_eq!(usage_fee_sompi(cap, units(100.0)), 22_000_000);
        assert_eq!(usage_fee_sompi(cap, units(150.0)), 44_000_000); // two tenths
        assert_eq!(usage_fee_sompi(cap, units(500.0)), 110_000_000); // half
        assert_eq!(usage_fee_sompi(cap, units(1_000.0)), cap);
        assert_eq!(usage_fee_sompi(cap, units(50_000.0)), cap); // capped
    }
}
