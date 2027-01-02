//! The always-running bots. Decision logic here is pure and tested; the loops in main.rs only
//! fetch, call these, and submit.
//!
//! - **Node signer** (one of the registry's staked nodes; each vault uses 13 of them): samples KAS/USDT from several exchanges every minute, keeps a 5-minute
//!   average of the cross-exchange median, logs it by DAA score, and serves signed reports for
//!   any past round. The same round always gets the same price (read from the log), so a node can
//!   never sign two prices for one round.
//! - **Miner bot** and **wallet watcher**: watch the vault, settle the moment the term ends (so
//!   the strong 56-of-64 path is the one used), start an early close at <= 110%, challenge an
//!   unfair close (miner), and finalize after the window.

use mwatt_covenant::p2p::{self as p2pv, P2pVault};
use secp256k1::{schnorr::Signature, Keypair, Message, Secp256k1, XOnlyPublicKey};

/// Samples in the rolling average (one a minute -> 5 minutes). Short enough that a close in a
/// fast crash is priced near the real price; the 6-source median and 2% filter resist spoofing.
pub const TWAP_SAMPLES: usize = 5;
/// An exchange more than 2% from the median of the others is ignored for that minute.
pub const OUTLIER_PPM: i64 = 20_000;
/// Fewer than this many exchanges answering -> the node skips the minute rather than guess.
pub const MIN_SOURCES: usize = 2;

/// Median of the exchanges that answered, after dropping any more than 2% from the raw median.
pub fn exchange_median(prices: &[f64]) -> Option<f64> {
    let mut p: Vec<f64> = prices
        .iter()
        .copied()
        .filter(|x| x.is_finite() && *x > 0.0)
        .collect();
    if p.len() < MIN_SOURCES {
        return None;
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = v.len();
        if n % 2 == 1 {
            v[n / 2]
        } else {
            (v[n / 2 - 1] + v[n / 2]) / 2.0
        }
    };
    let m = med(&mut p);
    let mut kept: Vec<f64> = p
        .into_iter()
        .filter(|x| ((x - m).abs() / m * 1e6) as i64 <= OUTLIER_PPM)
        .collect();
    if kept.len() < MIN_SOURCES {
        return None;
    }
    Some(med(&mut kept))
}

/// USD per KAS -> sompi per USD (what the covenant works in).
pub fn sompi_per_usd(kas_usd: f64) -> i64 {
    (1e8 / kas_usd).round() as i64
}

/// Rolling 5-minute average, logged by DAA score.
#[derive(Default, Clone)]
pub struct PriceLog {
    samples: Vec<f64>,
    /// (daa, sompi per USD averaged over the last 30 minutes at that moment)
    pub log: Vec<(i64, i64)>,
}

impl PriceLog {
    pub fn push(&mut self, daa: i64, kas_usd: f64) {
        self.samples.push(kas_usd);
        if self.samples.len() > TWAP_SAMPLES {
            self.samples.remove(0);
        }
        let avg = self.samples.iter().sum::<f64>() / self.samples.len() as f64;
        self.log.push((daa, sompi_per_usd(avg)));
        // keep 8 days
        let keep_from = daa - p2pv::FALLBACK_DELAY * 8;
        self.log.retain(|&(d, _)| d >= keep_from);
    }

    /// The price this node stands behind for `round`: the last logged average at or before it,
    /// if that entry is no more than `max_gap` DAA older than the round. None for future rounds.
    pub fn price_for(&self, round: i64, now: i64, max_gap: i64) -> Option<i64> {
        if round > now {
            return None;
        }
        self.log
            .iter()
            .rev()
            .find(|&&(d, _)| d <= round)
            .filter(|&&(d, _)| round - d <= max_gap)
            .map(|&(_, p)| p)
    }

    pub fn to_text(&self) -> String {
        self.log.iter().map(|(d, p)| format!("{d} {p}\n")).collect()
    }
    pub fn from_text(t: &str) -> Self {
        let log = t
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
            })
            .collect();
        PriceLog {
            samples: vec![],
            log,
        }
    }
}

/// One signed report line as a node serves it: `<index> <round> <price> <sig hex>`.
pub fn report_line(index: usize, key: &Keypair, round: i64, price: i64) -> String {
    let m = Message::from_digest(p2pv::node_message(round, price));
    let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&m, key);
    format!("{index} {round} {price} {}", hex::encode(sig.serialize()))
}

/// Check a line a node served: `index` is the node's place in the registry; it counts only if
/// that node is one of this vault's `members`, for the right round, with a valid signature.
pub fn parse_report(
    line: &str,
    members: &[usize],
    keys: &[[u8; 32]],
    round: i64,
) -> Option<crate::cov::Report> {
    let mut it = line.split_whitespace();
    let i: usize = it.next()?.parse().ok()?;
    let r: i64 = it.next()?.parse().ok()?;
    let p: i64 = it.next()?.parse().ok()?;
    let s: [u8; 64] = hex::decode(it.next()?).ok()?.try_into().ok()?;
    let slot = members.iter().position(|&m| m == i)?;
    if r != round || p <= 0 || slot >= keys.len() {
        return None;
    }
    let pk = XOnlyPublicKey::from_slice(&keys[slot]).ok()?;
    let sig = Signature::from_slice(&s).ok()?;
    let m = Message::from_digest(p2pv::node_message(round, p));
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &m, &pk)
        .ok()?;
    Some((slot, p, s))
}

/// Keep one report per node, sort low to high (the covenant's order), and cap at the committee.
pub fn assemble(mut r: Vec<crate::cov::Report>) -> Vec<crate::cov::Report> {
    r.sort_by_key(|x| x.0);
    r.dedup_by_key(|x| x.0);
    r.sort_by_key(|x| x.1);
    r.truncate(p2pv::COMMITTEE);
    r
}

/// True if the vault's KAS is at or below 110% of what holders are owed at `price`.
pub fn at_or_below_line(v: &P2pVault, vault_sompi: u64, price: i64) -> bool {
    let owed = p2pv::owed_at(v, price).max(0) as i128;
    (vault_sompi as i128) * 100 <= owed * p2pv::CLOSE_AT_PCT as i128
}

/// How long the holder's watcher waits after the term for the miner's bot to settle, before it
/// does so itself (5 minutes of DAA score).
pub const WATCHER_GRACE: i64 = 3_000;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Role {
    Miner,
    Holder,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Action {
    Wait,
    /// Term over: settle (56 signatures, or 33 once 24 h have passed).
    Settle,
    /// Start an early close at this round.
    Close(i64),
    /// Cancel a close with this newer round.
    Challenge(i64),
    /// Window over: pay out at the close price.
    Finalize,
}

/// What to do now. `latest` is the newest round with a committee median, if one was fetched.
pub fn decide(
    v: &P2pVault,
    vault_sompi: u64,
    now: i64,
    latest: Option<(i64, i64)>,
    role: Role,
) -> Action {
    if v.state == p2pv::STATE_CLOSING {
        if now >= v.close_round + p2pv::CHALLENGE_WINDOW {
            return Action::Finalize;
        }
        if role == Role::Miner {
            if let Some((r, med)) = latest {
                if r > v.close_round && !at_or_below_line(v, vault_sompi, med) {
                    return Action::Challenge(r);
                }
            }
        }
        return Action::Wait;
    }
    // the miner's bot settles (and pays the fees) right away; the holder's watcher is the backup
    let start = if role == Role::Miner {
        v.ends_at
    } else {
        v.ends_at + WATCHER_GRACE
    };
    if now >= start {
        return Action::Settle;
    }
    if let Some((r, med)) = latest {
        if r <= now && at_or_below_line(v, vault_sompi, med) {
            return Action::Close(r);
        }
    }
    Action::Wait
}

/// Backing as a percent of what is owed (for the watcher's warning line).
pub fn backing_pct(v: &P2pVault, vault_sompi: u64, price: i64) -> f64 {
    let owed = p2pv::owed_at(v, price).max(1) as f64;
    vault_sompi as f64 / owed * 100.0
}

/// Public KAS/USDT ticker endpoints and how to read the last price from each.
pub const EXCHANGES: &[(&str, &str, &[&str])] = &[
    (
        "gate",
        "https://api.gateio.ws/api/v4/spot/tickers?currency_pair=KAS_USDT",
        &["0", "last"],
    ),
    (
        "mexc",
        "https://api.mexc.com/api/v3/ticker/price?symbol=KASUSDT",
        &["price"],
    ),
    (
        "kucoin",
        "https://api.kucoin.com/api/v1/market/orderbook/level1?symbol=KAS-USDT",
        &["data", "price"],
    ),
    (
        "bybit",
        "https://api.bybit.com/v5/market/tickers?category=spot&symbol=KASUSDT",
        &["result", "list", "0", "lastPrice"],
    ),
    (
        "bitget",
        "https://api.bitget.com/api/v2/spot/market/tickers?symbol=KASUSDT",
        &["data", "0", "lastPr"],
    ),
];

/// Follow `path` through a JSON answer to a number (numbers often arrive as strings).
pub fn read_price(body: &str, path: &[&str]) -> Option<f64> {
    let mut v: serde_json::Value = serde_json::from_str(body).ok()?;
    for k in path {
        v = match k.parse::<usize>() {
            Ok(i) => v.get(i)?.clone(),
            Err(_) => v.get(*k)?.clone(),
        };
    }
    match v {
        serde_json::Value::String(s) => s.parse().ok(),
        serde_json::Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// Ask every exchange once (blocking, 5 s timeout each). Returns the prices that came back.
pub fn fetch_exchanges() -> Vec<(&'static str, f64)> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(5))
        .build();
    EXCHANGES
        .iter()
        .filter_map(|(name, url, path)| {
            let body = agent.get(url).call().ok()?.into_string().ok()?;
            Some((*name, read_price(&body, path)?))
        })
        .collect()
}

/// NYISO's public day-ahead zonal prices (no key, no account): one CSV per day, every zone, every
/// hour, in $/MWh. URL convention: mis.nyiso.com/public/csv/damlbmp/YYYYMMDDdamlbmp_zone.csv
pub fn nyiso_url(yyyymmdd: &str) -> String {
    format!("https://mis.nyiso.com/public/csv/damlbmp/{yyyymmdd}damlbmp_zone.csv")
}

/// Average of the "LBMP ($/MWHr)" column over all zones and hours, as $ per kWh.
pub fn parse_nyiso_kwh(csv: &str) -> Option<f64> {
    let mut lines = csv.lines();
    let head: Vec<String> = lines
        .next()?
        .split(',')
        .map(|h| h.trim_matches('"').to_string())
        .collect();
    let col = head.iter().position(|h| h.starts_with("LBMP"))?;
    let v: Vec<f64> = lines
        .filter_map(|l| l.split(',').nth(col)?.trim_matches('"').parse().ok())
        .collect();
    if v.is_empty() {
        return None;
    }
    Some(v.iter().sum::<f64>() / v.len() as f64 / 1000.0)
}

/// Today's day-ahead kWh price from the grid (tries today, then yesterday, US Eastern dates).
pub fn fetch_kwh() -> Option<(String, f64)> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64
        - 5 * 3600;
    for back in 0..2 {
        let d = ymd(now / 86_400 - back);
        if let Some(p) = agent
            .get(&nyiso_url(&d))
            .call()
            .ok()
            .and_then(|r| r.into_string().ok())
            .and_then(|b| parse_nyiso_kwh(&b))
        {
            return Some((d, p));
        }
    }
    None
}

/// Days since 1970-01-01 to YYYYMMDD (civil calendar).
pub fn ymd(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}{m:02}{d:02}")
}

/// Ask this vault's nodes for their signed report for `round`. List lines: `<index> <url> ...`.
pub fn fetch_reports(
    nodes: &str,
    members: &[usize],
    keys: &[[u8; 32]],
    round: i64,
) -> Vec<crate::cov::Report> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(3))
        .build();
    let got = nodes
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let i: usize = f.next()?.parse().ok()?;
            if !members.contains(&i) {
                return None;
            }
            let url = f.next()?;
            let body = agent
                .get(&format!("{}/r/{round}", url.trim_end_matches('/')))
                .call()
                .ok()?
                .into_string()
                .ok()?;
            parse_report(body.trim(), members, keys, round)
        })
        .collect();
    assemble(got)
}

/// An order-book entry: a vault file line (`<tx> <index> <kas> <ask> <vault fields>`).
/// Returns (ask, line) for lines that look like listings (15 fields, ask > 0).
pub fn book_entry(line: &str) -> Option<(i64, String)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 15 {
        return None;
    }
    let ask: i64 = f[3].parse().ok()?;
    (ask > 0).then(|| (ask, f.join(" ")))
}

/// The book, cheapest first, one entry per vault outpoint.
pub fn sort_book(lines: &str) -> Vec<(i64, String)> {
    let mut v: Vec<(i64, String)> = lines.lines().filter_map(book_entry).collect();
    v.sort();
    v.dedup_by(|a, b| {
        a.1.split_whitespace()
            .take(2)
            .eq(b.1.split_whitespace().take(2))
    });
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cov::xonly;

    fn key(i: u8) -> Keypair {
        Keypair::from_seckey_slice(&Secp256k1::new(), &[i + 1; 32]).unwrap()
    }
    fn vault() -> P2pVault {
        P2pVault {
            units: 100_000,        // 100 M-watt
            kwh_micro_usd: 45_000, // $0.045
            ends_at: 100_000,
            opened_at: 0,
            state: p2pv::STATE_OPEN,
            close_round: 0,
            close_price: 0,
            fee_per_transfer: 1_000_000,
            holder_key: xonly(&key(0)),
            miner_key: xonly(&key(1)),
            committee_hash: [0; 32],
            ..Default::default()
        }
    }
    const P: i64 = 4_000_000_000; // $0.025 a KAS

    #[test]
    fn exchange_median_drops_a_bad_exchange_and_needs_two() {
        assert_eq!(exchange_median(&[0.025, 0.0251, 0.0249, 0.05]), Some(0.025));
        assert_eq!(exchange_median(&[0.025]), None);
        assert_eq!(exchange_median(&[0.025, f64::NAN, -1.0]), None);
    }

    #[test]
    fn log_gives_one_price_per_round_and_none_for_the_future() {
        let mut l = PriceLog::default();
        for (i, px) in [0.025, 0.026, 0.027].iter().enumerate() {
            l.push(600 * (i as i64 + 1), *px);
        }
        let a = l.price_for(1300, 2000, 600).unwrap();
        assert_eq!(a, l.price_for(1300, 5000, 600).unwrap()); // same round, same price, later
        assert_eq!(l.price_for(2500, 2000, 600), None); // future
        assert_eq!(l.price_for(5000, 6000, 600), None); // no sample near it
        assert_eq!(PriceLog::from_text(&l.to_text()).log, l.log);
    }

    #[test]
    fn reports_round_trip_and_forgeries_fail() {
        let ks: Vec<Keypair> = (0..4).map(key).collect();
        let keys: Vec<[u8; 32]> = ks.iter().map(xonly).collect();
        // this vault's committee is registry nodes 40, 7, 22, 9 (slots 0..3)
        let members = [40, 7, 22, 9];
        let line = report_line(22, &ks[2], 600, P);
        assert_eq!(
            parse_report(&line, &members, &keys, 600).map(|r| (r.0, r.1)),
            Some((2, P))
        );
        assert!(parse_report(&line, &members, &keys, 1200).is_none()); // wrong round
        assert!(parse_report(&report_line(7, &ks[2], 600, P), &members, &keys, 600).is_none()); // claims another node
        assert!(parse_report(&report_line(5, &ks[2], 600, P), &members, &keys, 600).is_none()); // not in this committee
        let tampered = line.replace(&P.to_string(), &(P + 1).to_string());
        assert!(parse_report(&tampered, &members, &keys, 600).is_none());
    }

    #[test]
    fn assemble_keeps_one_per_node_sorted() {
        let r = assemble(vec![
            (3, 9, [0; 64]),
            (1, 5, [0; 64]),
            (3, 9, [0; 64]),
            (2, 7, [0; 64]),
        ]);
        assert_eq!(
            r.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(),
            vec![(1, 5), (2, 7), (3, 9)]
        );
    }

    #[test]
    fn the_book_is_cheapest_first_and_ignores_junk() {
        let vf = |tx: &str, ask: i64| format!("{tx} 0 100 {ask} 1 2 3 4 5 6 7 8 aa bb cc");
        let text = format!(
            "{}\n{}\nnot a listing\n{}\n{}",
            vf("t1", 30),
            vf("t2", 20),
            vf("t3", 0),
            vf("t1", 30)
        );
        let b = sort_book(&text);
        assert_eq!(b.iter().map(|x| x.0).collect::<Vec<_>>(), vec![20, 30]);
    }

    #[test]
    fn decisions() {
        let v = vault();
        let owed = p2pv::owed_at(&v, P) as u64;
        let healthy = owed * 2;
        let thin = owed * 105 / 100;
        use Action::*;
        assert_eq!(
            decide(&v, healthy, 50_000, Some((49_800, P)), Role::Miner),
            Wait
        );
        assert_eq!(
            decide(&v, thin, 50_000, Some((49_800, P)), Role::Holder),
            Close(49_800)
        );
        assert_eq!(decide(&v, healthy, 100_000, None, Role::Miner), Settle); // the miner: the moment it ends
        assert_eq!(decide(&v, healthy, 100_000, None, Role::Holder), Wait); // the watcher waits for the miner
        assert_eq!(
            decide(&v, healthy, 100_000 + WATCHER_GRACE, None, Role::Holder),
            Settle
        ); // then steps in
        let c = v.closing(49_800, P);
        // price recovered: the miner challenges, the holder waits
        assert_eq!(
            decide(&c, thin, 50_500, Some((50_400, P / 2)), Role::Miner),
            Challenge(50_400)
        );
        assert_eq!(
            decide(&c, thin, 50_500, Some((50_400, P / 2)), Role::Holder),
            Wait
        );
        // still below: no challenge; window over: finalize
        assert_eq!(
            decide(&c, thin, 50_500, Some((50_400, P)), Role::Miner),
            Wait
        );
        assert_eq!(
            decide(
                &c,
                thin,
                49_800 + p2pv::CHALLENGE_WINDOW,
                None,
                Role::Holder
            ),
            Finalize
        );
    }

    #[test]
    fn reads_each_exchange_shape() {
        assert_eq!(
            read_price(r#"[{"last":"0.0251"}]"#, &["0", "last"]),
            Some(0.0251)
        );
        assert_eq!(read_price(r#"{"price":"0.025"}"#, &["price"]), Some(0.025));
        assert_eq!(
            read_price(r#"{"data":{"price":"0.025"}}"#, &["data", "price"]),
            Some(0.025)
        );
        assert_eq!(
            read_price(
                r#"{"result":{"list":[{"lastPrice":"0.025"}]}}"#,
                &["result", "list", "0", "lastPrice"]
            ),
            Some(0.025)
        );
        assert_eq!(
            read_price(r#"{"data":[{"lastPr":0.025}]}"#, &["data", "0", "lastPr"]),
            Some(0.025)
        );
        assert_eq!(
            read_price(r#"{"kaspa":{"usd":0.02512}}"#, &["kaspa", "usd"]),
            Some(0.02512)
        );
        assert_eq!(read_price(r#"{"error":"x"}"#, &["price"]), None);
    }
}

#[cfg(test)]
mod grid_tests {
    use super::*;
    #[test]
    fn reads_nyiso_day_ahead_as_dollars_per_kwh() {
        let csv = "\"Time Stamp\",\"Name\",\"PTID\",\"LBMP ($/MWHr)\",\"Marginal Cost Losses ($/MWHr)\",\"Marginal Cost Congestion ($/MWHr)\"\n\"01/01/2027 00:00\",\"CAPITL\",61757,40.00,1.2,0\n\"01/01/2027 00:00\",\"WEST\",61752,50.00,0.9,0\n";
        assert!((parse_nyiso_kwh(csv).unwrap() - 0.045).abs() < 1e-9);
        assert_eq!(parse_nyiso_kwh("junk"), None);
    }
    #[test]
    fn dates() {
        assert_eq!(ymd(0), "19700101");
        assert_eq!(ymd(20_819), "20270101");
        assert_eq!(
            nyiso_url("20270101"),
            "https://mis.nyiso.com/public/csv/damlbmp/20270101damlbmp_zone.csv"
        );
    }
}
