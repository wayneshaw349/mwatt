//! Crash tests for M-watt, run on the real rules engine (mwatt-core).
//!
//! 1M units (about $50,000 of kWh value at $0.05/kWh) are minted at the start of every day for
//! 40 days, settle at the end of their term, and are minted again the next day if not paused.
//! Reports days paused, early closes, holder shortfall, miner result, and units left after expiry.

use mwatt_core::*;

const DAYS: u64 = 40;

fn reports(kwh: f64) -> Vec<NodeReport> {
    (0..5)
        .map(|i| NodeReport {
            node: format!("node{i}"),
            hub_prices: vec![usd(kwh); 3],
            proof_ok: true,
        })
        .collect()
}

struct Result {
    paused_days: u32,
    early_closes: u32,
    shortfall_usd: f64,
    miner_net_usd: f64,
    fees_usd: f64,
    units_left: MicroUnits,
}

/// `market(h)` = market KAS price (USD) at hour h; `voted(h)` = miner-voted median.
fn run(market: &dyn Fn(u64) -> f64, voted: &dyn Fn(u64) -> f64) -> Result {
    let p0 = market(0);
    let kwh = 0.05;
    // 90 days of calm history: alternating +/-2%.
    let mut p = p0;
    let history: Vec<NanoUsd> = (0..91)
        .map(|i| {
            p *= if i % 2 == 0 { 1.02 } else { 1.0 / 1.02 };
            usd(p)
        })
        .collect();
    let mut e = Engine::new(usd(p0), usd(kwh), history);
    e.fund("user", kas(1e12));
    e.fund("miner", kas(1e12));
    let miner_start = e.balance("miner");
    e.post_offer("miner", kas(1e12), units(1e12), 0).unwrap();
    let total0 = e.total_kas();

    let mut paused_days = 0;
    for day in 0..DAYS {
        let h0 = day * 24;
        e.tick(h0 * HOUR, usd(voted(h0)), usd(market(h0)));
        e.new_day(&reports(kwh));
        if e.mint("user", units(1_000_000.0), false).is_err() {
            paused_days += 1;
        }
        for h in 1..24 {
            let t = h0 + h;
            e.tick(t * HOUR, usd(voted(t)), usd(market(t)));
        }
        assert_eq!(e.overdue_units(), 0, "a unit outlived its term");
    }
    let end = DAYS * 24;
    e.tick(end * HOUR, usd(voted(end)), usd(market(end)));
    assert_eq!(e.total_kas(), total0, "KAS was created or lost");

    let p_end = market(end);
    let mut early_closes = 0;
    let mut shortfall = 0u128;
    let mut fees = 0u128;
    for ev in &e.events {
        match ev {
            Event::Settled {
                reason,
                shortfall: s,
                ..
            } => {
                if *reason == CloseReason::EarlyClose {
                    early_closes += 1;
                }
                shortfall += s;
            }
            Event::Minted { fee, .. } => fees += fee,
            _ => {}
        }
    }
    let offer_locked: Sompi = e.offers.iter().map(|o| o.locked).sum();
    let miner_end = e.balance("miner") + offer_locked;
    // Miner result in USD at the end price, versus simply holding the same KAS.
    let miner_net_kas = to_kas(miner_end) - to_kas(miner_start);
    Result {
        paused_days,
        early_closes,
        shortfall_usd: to_kas(shortfall) * p_end,
        miner_net_usd: miner_net_kas * p_end,
        fees_usd: to_kas(fees) * p_end,
        units_left: e.outstanding_units(),
    }
}

fn main() {
    if std::env::args().any(|a| a == "odds") {
        println!(
            "Odds a miner backing $100 every day ends behind (real engine, KAS swings ~5%/day)\n"
        );
        for (name, mv, days, runs) in [
            ("1 month, KAS -15%", -0.15, 30u64, 200u64),
            ("1 month, flat", 0.0, 30, 200),
            ("3 months, KAS -40%", -0.40, 90, 150),
            ("3 months, flat", 0.0, 90, 150),
            ("3 months, KAS +40%", 0.40, 90, 150),
            ("1 year, KAS -84%", -0.84, 365, 80),
            ("1 year, flat", 0.0, 365, 80),
            ("1 year, KAS +100%", 1.0, 365, 80),
        ] {
            let res: Vec<f64> = (0..runs).map(|s| period(s + 1000, mv, days).0).collect();
            let losing = res.iter().filter(|r| **r < 0.0).count() as f64 / runs as f64 * 100.0;
            let avg = res.iter().sum::<f64>() / runs as f64;
            println!("{name:<20} chance of a loss {losing:>4.0}%   average {avg:+.1} per $100 backed daily");
        }
        return;
    }
    if std::env::args().any(|a| a == "quarter") {
        println!("Three months on the real engine: $100 minted daily, one term each, KAS swings ~5%/day\n");
        for (name, mv) in [("KAS falls 40% in 3 months", -0.40), ("Flat 3 months", 0.0)] {
            let runs: Vec<(f64, f64)> = (0..60).map(|s| period(s + 1, mv, 90)).collect();
            let m = runs.iter().map(|r| r.0).sum::<f64>() / runs.len() as f64;
            let u = runs.iter().map(|r| r.1).sum::<f64>() / runs.len() as f64;
            let mut ms: Vec<f64> = runs.iter().map(|r| r.0).collect();
            ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
            println!("{name}: miner ${m:+.1} per $100 backed daily (bad luck ${:+.1}) | user keeps ${u:.2} per $100 per term", ms[runs.len() / 10]);
        }
        return;
    }
    if std::env::args().any(|a| a == "year") {
        year_report();
        return;
    }
    let p0 = 0.05;
    let drop90 = |h: u64, over: f64| p0 * (0.1f64.ln() * (h as f64 / over).min(1.0)).exp();
    let scenarios: Vec<(&str, Box<dyn Fn(u64) -> f64>, Box<dyn Fn(u64) -> f64>)> = vec![
        (
            "A. One-venue 90% wick (market -30% for 1 hour)",
            Box::new(move |h| if h == 240 { p0 * 0.7 } else { p0 }),
            Box::new(move |h| if h == 240 { p0 * 0.7 } else { p0 }),
        ),
        (
            "B. 90% over 24 hours, stays down",
            Box::new(move |h| drop90(h.saturating_sub(252), 24.0)),
            Box::new(move |h| drop90(h.saturating_sub(252), 24.0)),
        ),
        (
            "C. 90% over 30 days",
            Box::new(move |h| drop90(h, 720.0)),
            Box::new(move |h| drop90(h, 720.0)),
        ),
        (
            "D. Instant 90% everywhere, permanent",
            Box::new(move |h| if h >= 252 { p0 * 0.1 } else { p0 }),
            Box::new(move |h| if h >= 252 { p0 * 0.1 } else { p0 }),
        ),
    ];
    println!("M-watt crash tests: 1M units/day for {DAYS} days at $0.05/kWh\n");
    for (name, market, voted) in &scenarios {
        let r = run(market.as_ref(), voted.as_ref());
        println!(
            "{name}\n  paused {} days | early closes {} | holder shortfall ${:.0} | miner net ${:.0} (fees earned ${:.0}) | units left after expiry: {}\n",
            r.paused_days, r.early_closes, r.shortfall_usd, r.miner_net_usd, r.fees_usd, r.units_left
        );
    }
}

// ---------- one-year test on the real engine ----------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
    fn normal(&mut self) -> f64 {
        let (u, v) = (self.next().max(1e-12), self.next());
        (-2.0 * u.ln()).sqrt() * (2.0 * std::f64::consts::PI * v).cos()
    }
}

/// $100 of kWh value minted every day for a year, one term each, no rollover.
/// Returns (miner $ result per $100 backed daily, average user $ kept per $100 per term).
pub fn year(seed: u64, total_move: f64) -> (f64, f64) {
    period(seed, total_move, 365)
}

/// Same as `year` over any number of days.
pub fn period(seed: u64, total_move: f64, days: u64) -> (f64, f64) {
    let (kwh, sig) = (0.045, 0.05);
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
    let hours = days * 24;
    let sh = sig / 24f64.sqrt();
    let mu = (1.0 + total_move).ln() / hours as f64;
    let mut p = 0.0221;
    let mut hist = vec![];
    let mut x = p;
    for _ in 0..91 {
        x *= (-(sig * sig) / 2.0 + sig * rng.normal()).exp();
        hist.push(usd(x));
    }
    let mut e = Engine::new(usd(p), usd(kwh), hist);
    e.fund("user", kas(1e13));
    e.fund("miner", kas(1e13));
    e.post_offer("miner", kas(1e13), units(1e13), 0).unwrap();
    let u100 = units(100.0 / kwh);
    let (mut miner_usd, mut user_sum, mut terms) = (0.0, 0.0, 0u32);
    let mut open: std::collections::HashMap<u64, (Sompi, Ppm)> = Default::default();
    let mut seen = 0;
    for h in 0..hours {
        p *= (mu - sh * sh / 2.0 + sh * rng.normal()).exp();
        e.tick((h + 1) * HOUR, usd(p), usd(p));
        if (h + 1) % 24 == 0 {
            e.new_day(&reports(kwh));
            let _ = e.mint("user", u100, false);
        }
        for ev in &e.events[seen..] {
            match ev {
                Event::Minted {
                    vault, paid, fee, ..
                } => {
                    miner_usd += to_kas(apply_ppm(*fee, PPM - NODE_SHARE_PPM)) * p;
                    open.insert(*vault, (*paid, *fee));
                }
                Event::Settled {
                    vault,
                    paid_holders,
                    miner_back,
                    ..
                } => {
                    if let Some((paid, fee)) = open.remove(vault) {
                        // Miner: remainder back minus their lock, valued now (their own KAS move excluded).
                        miner_usd += (to_kas(*miner_back) - to_kas(paid / 2)) * p;
                        let fee_frac = fee as f64 / paid as f64;
                        user_sum += to_kas(*paid_holders) * p / 100.0 * (1.0 - fee_frac) * 100.0;
                        terms += 1;
                    }
                }
                _ => {}
            }
        }
        seen = e.events.len();
    }
    assert_eq!(e.overdue_units(), 0);
    (miner_usd, user_sum / terms.max(1) as f64)
}

pub fn year_report() {
    println!("One year on the real engine: $100 of kWh value minted daily, one term each, KAS swings ~5%/day\n");
    for (name, mv) in [("KAS falls 84%", -0.84), ("Flat year", 0.0)] {
        let runs: Vec<(f64, f64)> = (0..40).map(|s| year(s + 1, mv)).collect();
        let m = runs.iter().map(|r| r.0).sum::<f64>() / runs.len() as f64;
        let u = runs.iter().map(|r| r.1).sum::<f64>() / runs.len() as f64;
        let mut ms: Vec<f64> = runs.iter().map(|r| r.0).collect();
        ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("{name}: miner ${m:+.0} per year per $100 backed daily (bad luck ${:+.0}) | user keeps ${u:.2} per $100 per term", ms[runs.len() / 10]);
    }
}
