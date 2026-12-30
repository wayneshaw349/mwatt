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
