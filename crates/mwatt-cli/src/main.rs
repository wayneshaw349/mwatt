//! `mwatt` - local command-line tool for the M-watt trading pool.
//!
//! This version is a **local simulation**: it keeps the pool in a file on your computer and
//! sends nothing to any network. It lets anyone try the pool rules (x * y = k, 0.3% fee to
//! liquidity providers, slippage limits) before the on-chain pool covenant exists. There is no
//! website and no server; a future version will build and sign real testnet transactions locally.

use mwatt_pool::{amount_out, Pool, PoolError};
use std::collections::BTreeMap;
use std::{env, fs, process};

const STATE: &str = "mwatt-pool.state";
const SOMPI: f64 = 1e8; // amounts are entered in KAS / M-watt and stored in base units

struct State {
    pool: Pool,
    shares: BTreeMap<String, u128>,
}

fn load() -> State {
    let mut st = State {
        pool: Pool::default(),
        shares: BTreeMap::new(),
    };
    if let Ok(text) = fs::read_to_string(STATE) {
        for line in text.lines() {
            let mut it = line.splitn(2, '=');
            let (k, v) = (it.next().unwrap_or(""), it.next().unwrap_or("0"));
            let n: u128 = v.trim().parse().unwrap_or(0);
            match k {
                "kas" => st.pool.kas = n,
                "mwatt" => st.pool.mwatt = n,
                "shares" => st.pool.shares = n,
                _ if k.starts_with("lp:") => {
                    st.shares.insert(k[3..].to_string(), n);
                }
                _ => {}
            }
        }
    }
    st
}

fn save(st: &State) {
    let mut out = format!(
        "kas={}\nmwatt={}\nshares={}\n",
        st.pool.kas, st.pool.mwatt, st.pool.shares
    );
    for (who, s) in &st.shares {
        out += &format!("lp:{who}={s}\n");
    }
    fs::write(STATE, out).expect("could not write state file");
}

fn units(x: &str) -> u128 {
    let f: f64 = x
        .parse()
        .unwrap_or_else(|_| die(&format!("not a number: {x}")));
    if f <= 0.0 {
        die("amount must be positive");
    }
    (f * SOMPI).round() as u128
}

fn show_amt(u: u128) -> String {
    format!("{:.8}", u as f64 / SOMPI)
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    process::exit(1)
}

fn err(e: PoolError) -> ! {
    die(match e {
        PoolError::Slippage => "slippage limit hit: you would receive less than your minimum",
        PoolError::Empty => "the pool has no liquidity yet",
        PoolError::Zero => "amount must be positive",
        PoolError::NotEnoughShares => "not enough pool shares",
    })
}

fn usage() -> ! {
    println!(
        "mwatt - M-watt trading pool (local simulation, nothing is sent to any network)

USAGE:
  mwatt pool show
  mwatt pool add <provider> <kas> <mwatt>      add liquidity, receive pool shares
  mwatt pool remove <provider> <shares|all>    burn shares for KAS + M-watt (fees included)
  mwatt pool quote <kas|mwatt> <amount>        how much you would receive
  mwatt pool swap <kas|mwatt> <amount> [min]   swap, refusing if you would get less than min
  mwatt pool reset                             delete the local pool file

The pool keeps 0.3% of every swap for liquidity providers."
    );
    process::exit(0)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    if a.first() != Some(&"pool") {
        usage();
    }
    let mut st = load();
    match a.get(1..).unwrap_or(&[]) {
        ["show"] => {
            println!("KAS in pool:     {}", show_amt(st.pool.kas));
            println!("M-watt in pool:  {}", show_amt(st.pool.mwatt));
            if st.pool.mwatt > 0 {
                println!(
                    "Price:           {:.6} KAS per M-watt",
                    st.pool.kas as f64 / st.pool.mwatt as f64
                );
            }
            println!("Pool shares:     {}", st.pool.shares);
            for (who, s) in &st.shares {
                let pct = if st.pool.shares > 0 {
                    *s as f64 * 100.0 / st.pool.shares as f64
                } else {
                    0.0
                };
                println!("  {who}: {s} shares ({pct:.2}%)");
            }
        }
        ["add", who, kas, mw] => {
            let minted = st
                .pool
                .add(units(kas), units(mw))
                .unwrap_or_else(|e| err(e));
            *st.shares.entry(who.to_string()).or_default() += minted;
            save(&st);
            println!("{who} received {minted} pool shares");
        }
        ["remove", who, amount] => {
            let have = st.shares.get(*who).copied().unwrap_or(0);
            let n = if *amount == "all" {
                have
            } else {
                amount
                    .parse()
                    .unwrap_or_else(|_| die("shares must be a whole number"))
            };
            if n > have {
                die("you do not hold that many shares");
            }
            let (k, m) = st.pool.remove(n).unwrap_or_else(|e| err(e));
            *st.shares.get_mut(*who).unwrap() -= n;
            if st.shares[*who] == 0 {
                st.shares.remove(*who);
            }
            save(&st);
            println!(
                "{who} received {} KAS and {} M-watt",
                show_amt(k),
                show_amt(m)
            );
        }
        ["quote", side, amt] => {
            let dx = units(amt);
            let (x, y, out_name) = match *side {
                "kas" => (st.pool.kas, st.pool.mwatt, "M-watt"),
                "mwatt" => (st.pool.mwatt, st.pool.kas, "KAS"),
                _ => usage(),
            };
            if x == 0 || y == 0 {
                err(PoolError::Empty);
            }
            println!(
                "{amt} {side} -> {} {out_name} (after the 0.3% fee)",
                show_amt(amount_out(dx, x, y))
            );
        }
        ["swap", side, amt, rest @ ..] => {
            let dx = units(amt);
            let min = rest.first().map(|m| units(m)).unwrap_or(0);
            let (out, name) = match *side {
                "kas" => (
                    st.pool
                        .swap_kas_for_mwatt(dx, min)
                        .unwrap_or_else(|e| err(e)),
                    "M-watt",
                ),
                "mwatt" => (
                    st.pool
                        .swap_mwatt_for_kas(dx, min)
                        .unwrap_or_else(|e| err(e)),
                    "KAS",
                ),
                _ => usage(),
            };
            save(&st);
            println!("swapped {amt} {side} for {} {name}", show_amt(out));
        }
        ["reset"] => {
            let _ = fs::remove_file(STATE);
            println!("local pool deleted");
        }
        _ => usage(),
    }
}
