//! End-to-end rules: every unit turns into KAS at the end of its term.

use mwatt_core::*;

fn calm_history(p: f64) -> Vec<NanoUsd> {
    let mut x = p;
    (0..91)
        .map(|i| {
            x *= if i % 2 == 0 { 1.02 } else { 1.0 / 1.02 };
            usd(x)
        })
        .collect()
}

fn setup(kas_price: f64, kwh: f64) -> Engine {
    let mut e = Engine::new(usd(kas_price), usd(kwh), calm_history(kas_price));
    e.kas_oracle = KasOracle::new(usd(kas_price), 0);
    e.fund("alice", kas(10_000.0));
    e.fund("bob", kas(10_000.0));
    e.fund("miner", kas(100_000.0));
    e.post_offer("miner", kas(100_000.0), units(1_000_000.0), 0)
        .unwrap();
    e
}

fn hold(e: &mut Engine, hours: u64, price: f64) {
    let t = e.now + hours * HOUR;
    e.tick(t, usd(price), usd(price));
}

#[test]
fn end_of_term_dispenses_kas_and_destroys_units() {
    let mut e = setup(0.0228, 0.045);
    let total0 = e.total_kas();
    let before = e.balance("alice");
    let v = e.mint("alice", units(100.0), false).unwrap();
    assert_eq!(e.outstanding_units(), units(100.0));
    let paid_in = before - e.balance("alice");

    hold(&mut e, 1, 0.0221);
    hold(&mut e, 22, 0.0221);
    assert_eq!(
        e.outstanding_units(),
        units(100.0),
        "still covered before the term ends"
    );
    hold(&mut e, 1, 0.0221);

    assert_eq!(e.outstanding_units(), 0, "units must disappear at term end");
    assert_eq!(e.vault(v).unwrap().closed, Some(CloseReason::Expired));
    let got = e.balance("alice") - (before - paid_in);
    let expected = kas_for_units(units(100.0), usd(0.045), e.settlement_price());
    assert_eq!(got, expected, "holder gets 100 kWh of value in KAS");
    assert!(
        to_kas(got) > 203.0 && to_kas(got) < 204.0,
        "got {}",
        to_kas(got)
    );
    assert_eq!(e.total_kas(), total0, "no KAS created or lost");
}

#[test]
fn no_unit_ever_outlives_its_term() {
    let mut e = setup(0.02, 0.05);
    let mut price = 0.02;
    for day in 0..30u64 {
        for who in ["alice", "bob"] {
            let _ = e.mint(who, units(10.0 + day as f64), false);
        }
        for _ in 0..24 {
            price *= if (e.now / HOUR) % 3 == 0 { 0.99 } else { 1.004 };
            hold(&mut e, 1, price);
            assert_eq!(e.overdue_units(), 0);
        }
        e.new_day(&[NodeReport {
            node: "n".into(),
            hub_prices: vec![usd(0.05); 3],
            proof_ok: true,
        }]);
    }
    hold(&mut e, 25, price);
    assert_eq!(e.outstanding_units(), 0);
}

#[test]
fn early_close_at_110_percent_pays_holders_in_full() {
    let mut e = setup(0.05, 0.05);
    let before = e.balance("alice");
    let fee = {
        let v = e.mint("alice", units(100.0), false).unwrap();
        before - e.balance("alice") - kas(100.0) + 0 * v as u128
    };
    // Fall 20% then 10% more: 150% backing x 0.72 = 108% <= 110%.
    hold(&mut e, 1, 0.04);
    assert_eq!(e.outstanding_units(), units(100.0));
    hold(&mut e, 1, 0.036);
    assert_eq!(e.outstanding_units(), 0, "early close fired");
    let owed = kas_for_units(units(100.0), usd(0.05), usd(0.036));
    assert_eq!(e.balance("alice"), before - kas(100.0) - fee + owed);
    assert!(matches!(
        e.events
            .iter()
            .rev()
            .find(|x| matches!(x, Event::Settled { .. })),
        Some(Event::Settled {
            reason: CloseReason::EarlyClose,
            shortfall: 0,
            ..
        })
    ));
}

#[test]
fn below_100_percent_holders_split_whole_vault_miner_gets_nothing() {
    let mut e = setup(0.05, 0.05);
    let v = e.mint("alice", units(100.0), false).unwrap();
    e.transfer(v, "alice", "bob", units(40.0)).unwrap();
    let vault_kas = e.vault(v).unwrap().vault_kas;
    let (a0, b0) = (e.balance("alice"), e.balance("bob"));
    let offer0 = e.offers[0].locked;
    // Instant collapse: the oracle can only fall 25% per hour, so step it down over hours.
    for p in [0.0375, 0.0282, 0.0211, 0.0159, 0.0120] {
        hold(&mut e, 1, p);
        if e.outstanding_units() == 0 {
            break;
        }
    }
    let paid = (e.balance("alice") - a0) + (e.balance("bob") - b0);
    match e
        .events
        .iter()
        .rev()
        .find(|x| matches!(x, Event::Settled { .. }))
    {
        Some(Event::Settled {
            shortfall,
            miner_back,
            reason,
            ..
        }) => {
            assert_eq!(*reason, CloseReason::EarlyClose);
            assert!(*shortfall > 0, "test must reach a below-100% vault");
            assert_eq!(*miner_back, 0);
            assert_eq!(paid, vault_kas);
            assert_eq!(e.offers[0].locked, offer0);
        }
        _ => panic!("vault never settled"),
    }
    // Pro rata: bob holds 40%.
    let bob_share = (e.balance("bob") - b0) as f64 / paid as f64;
    assert!((bob_share - 0.4).abs() < 0.001, "bob share {bob_share}");
}

#[test]
fn transfer_pays_usage_fee_to_backing_miner_and_both_holders_settle() {
    let mut e = setup(0.05, 0.05);
    let v = e.mint("alice", units(100.0), false).unwrap();
    let miner0 = e.balance("miner");
    let a0 = e.balance("alice");
    e.transfer(v, "alice", "bob", units(30.0)).unwrap();
    let cap = e.vault(v).unwrap().transfer_fee_cap;
    let fee = cap / 10; // up to 100 M-watt: one tenth of the full energy fee
    assert_eq!(e.balance("miner") - miner0, fee);
    assert_eq!(a0 - e.balance("alice"), fee);
    let b0 = e.balance("bob");
    hold(&mut e, 24, 0.05);
    assert_eq!(e.balance("bob") - b0, kas(30.0));
    assert_eq!(e.outstanding_units(), 0);
}

#[test]
fn rollover_keeps_units_and_failed_rollover_turns_into_kas() {
    let mut e = setup(0.05, 0.05);
    e.mint("alice", units(100.0), true).unwrap();
    hold(&mut e, 24, 0.05);
    assert_eq!(
        e.outstanding_units(),
        units(100.0),
        "rolled into a new term"
    );
    assert!(e
        .events
        .iter()
        .any(|x| matches!(x, Event::RolledOver { units: u, .. } if *u == units(100.0))));

    // Miner withdraws: next rollover finds no backing and the units settle to KAS.
    let id = e.offers[0].id;
    e.withdraw_offer(id);
    let a0 = e.balance("alice");
    hold(&mut e, 24, 0.05);
    assert_eq!(e.outstanding_units(), 0);
    assert!(e
        .events
        .iter()
        .any(|x| matches!(x, Event::RolloverFailed { .. })));
    assert_eq!(e.balance("alice") - a0, kas(100.0));
}

#[test]
fn no_backing_means_no_mint() {
    let mut e = Engine::new(usd(0.05), usd(0.05), calm_history(0.05));
    e.fund("alice", kas(1_000.0));
    assert_eq!(e.mint("alice", units(10.0), false), Err(Error::NoBacking));
}

#[test]
fn volatility_pause_blocks_mints_then_restarts_after_three_clear_days() {
    let mut e = setup(0.05, 0.05);
    let r = [NodeReport {
        node: "n".into(),
        hub_prices: vec![usd(0.05); 3],
        proof_ok: true,
    }];
    let mut p = 0.05;
    for i in 0..7 {
        p *= if i % 2 == 0 { 1.25 } else { 0.8 };
        hold(&mut e, 24, p);
        e.new_day(&r);
    }
    assert!(e.pause.paused);
    assert_eq!(e.mint("alice", units(1.0), false), Err(Error::Paused));
    let mut days = 0;
    while e.pause.paused {
        hold(&mut e, 24, p);
        e.new_day(&r);
        days += 1;
        assert!(days < 20);
    }
    assert!(days >= 3);
    assert!(e.mint("alice", units(1.0), false).is_ok());
}

#[test]
fn wild_market_shortens_term_to_18_hours() {
    let mut hist = calm_history(0.05);
    let mut p = 0.05;
    for i in 0..7 {
        p *= if i % 2 == 0 { 1.09 } else { 1.0 / 1.09 };
        hist.push(usd(p));
    }
    let mut e = Engine::new(usd(p), usd(0.05), hist);
    e.fund("alice", kas(1_000.0));
    e.fund("miner", kas(1_000.0));
    e.post_offer("miner", kas(1_000.0), units(1_000.0), 0)
        .unwrap();
    let v = e.mint("alice", units(10.0), false).unwrap();
    assert_eq!(e.vault(v).unwrap().ends_at, 18 * HOUR);
}

#[test]
fn flash_move_in_final_hour_barely_changes_payout() {
    let mut e = setup(0.05, 0.05);
    let a0 = e.balance("alice");
    e.mint("alice", units(100.0), false).unwrap();
    let paid_in = a0 - e.balance("alice");
    for _ in 0..23 {
        hold(&mut e, 1, 0.05);
    }
    // The term ends in the hour a -30% flash move reaches the oracle (it can only move 25%).
    hold(&mut e, 1, 0.035);
    assert_eq!(e.kas_oracle.price, usd(0.0375));
    let got = e.balance("alice") - (a0 - paid_in);
    // At the spot oracle the holder would get 133.3 KAS; the 4-hour average keeps it near 100.
    assert!(to_kas(got) < 110.0, "got {}", to_kas(got));
    assert!(to_kas(got) >= 100.0);
}

#[test]
fn rolling_holder_follows_rising_kwh_price() {
    let mut e = setup(0.05, 0.05);
    let a0 = e.balance("alice");
    e.mint("alice", units(100.0), true).unwrap();
    let after_mint = e.balance("alice");
    // Tomorrow's published day-ahead price is 10% higher.
    hold(&mut e, 23, 0.05);
    e.new_day(&[NodeReport {
        node: "n".into(),
        hub_prices: vec![usd(0.055); 3],
        proof_ok: true,
    }]);
    hold(&mut e, 1, 0.05);
    // Same 100 units, now in a new term priced at $0.055/kWh.
    assert_eq!(e.outstanding_units(), units(100.0));
    let v = e.vaults.iter().find(|v| v.closed.is_none()).unwrap();
    assert_eq!(v.kwh_price, usd(0.055));
    // Settled at 110 KAS (100 kWh at $0.055), re-locked 110 KAS: only the new fee left her wallet.
    let new_fee = after_mint - e.balance("alice");
    assert!(new_fee < kas(1.0), "fee {}", to_kas(new_fee));
    // If she stops rolling, she now gets 110 KAS of value back instead of 100.
    let vid = v.id;
    e.set_rollover(vid, "alice", false).unwrap();
    let b = e.balance("alice");
    hold(&mut e, 24, 0.05);
    assert_eq!(e.balance("alice") - b, kas(110.0));
    assert!(e.balance("alice") > a0 + kas(9.0));
}

#[test]
fn miners_quote_their_own_fee_and_the_cheapest_is_used() {
    let mut e = Engine::new(usd(0.0228), usd(0.045), calm_history(0.0228));
    e.kas_oracle = KasOracle::new(usd(0.0228), 0);
    e.fund("alice", kas(10_000.0));
    e.fund("bear", kas(100_000.0));
    e.fund("bull", kas(100_000.0));
    // A worried miner quotes 1% a term, a confident one 0.2%; the holder gets the cheaper.
    e.post_offer("bear", kas(100_000.0), units(1_000_000.0), 10_000)
        .unwrap();
    e.post_offer("bull", kas(100_000.0), units(1_000_000.0), 2_000)
        .unwrap();
    let floor = e.current_fee_ppm();
    assert!(floor < 2_000);
    let v = e.mint("alice", units(100.0), false).unwrap();
    assert_eq!(e.vault(v).unwrap().miner, "bull");
    assert_eq!(e.vault(v).unwrap().fee_ppm, 2_000.max(floor));
    // A quote below the formula is lifted to the formula: the formula is the minimum.
    e.fund("cheap", kas(100_000.0));
    e.post_offer("cheap", kas(100_000.0), units(1_000_000.0), 0)
        .unwrap();
    let floor = e.current_fee_ppm();
    let v2 = e.mint("alice", units(100.0), false).unwrap();
    assert_eq!(e.vault(v2).unwrap().miner, "cheap");
    assert_eq!(e.vault(v2).unwrap().fee_ppm, floor);
}

#[test]
fn rollover_stops_after_three_terms_unless_renewed() {
    let mut e = setup(0.05, 0.05);
    e.mint("alice", units(100.0), true).unwrap();
    for _ in 0..2 {
        hold(&mut e, 24, 0.05);
        assert_eq!(e.outstanding_units(), units(100.0), "still rolling");
    }
    // Third term ends: settled to KAS, with the fees paid so far reported.
    let a0 = e.balance("alice");
    hold(&mut e, 24, 0.05);
    assert_eq!(e.outstanding_units(), 0);
    assert_eq!(e.balance("alice") - a0, kas(100.0));
    let paid = e.events.iter().find_map(|x| match x {
        Event::RolloverStopped {
            reason: RollStop::MaxTerms,
            total_fee_ppm,
            ..
        } => Some(*total_fee_ppm),
        _ => None,
    });
    assert_eq!(
        paid,
        Some(3 * e.vaults[0].fee_ppm),
        "three terms of fees reported"
    );
    assert!(
        paid.unwrap() <= USDT_ROUND_TRIP_PPM,
        "about one USDT round trip at most"
    );
}

#[test]
fn rollover_stops_when_the_quote_rises_above_the_cap() {
    let mut e = setup(0.05, 0.05);
    e.mint("alice", units(100.0), true).unwrap();
    // The only miner raises his quote to 0.3% a term, above the 0.245% cap.
    e.offers[0].min_fee_ppm = 3_000;
    let a0 = e.balance("alice");
    hold(&mut e, 24, 0.05);
    assert_eq!(
        e.outstanding_units(),
        0,
        "settled instead of rolling at 0.3%"
    );
    assert_eq!(e.balance("alice") - a0, kas(100.0));
    assert!(e.events.iter().any(|x| matches!(
        x,
        Event::RolloverStopped {
            reason: RollStop::QuoteAboveCap,
            ..
        }
    )));
}

#[test]
fn the_pool_always_rolls() {
    let mut e = setup(0.05, 0.05);
    e.fund("pool", kas(10_000.0));
    e.set_always_roll("pool", true);
    e.mint("pool", units(100.0), true).unwrap();
    e.offers[0].min_fee_ppm = 3_000;
    for _ in 0..6 {
        hold(&mut e, 24, 0.05);
    }
    assert_eq!(e.outstanding_units(), units(100.0), "pool keeps its stock");
}
