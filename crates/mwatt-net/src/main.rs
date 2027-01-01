//! `mwatt-net` - talk to YOUR OWN Kaspa testnet node and send real testnet transactions.
//!
//! TESTNET ONLY. The key file this tool makes is for testnet coins, which have no value. It is
//! written to `mwatt-testnet.key` in the current folder and is never printed. Do not reuse it
//! anywhere else, and never put a mainnet key in it.
//!
//! Commands:
//!   mwatt-net keygen                    make a testnet key file (refuses to overwrite)
//!   mwatt-net address                   show your testnet address (for a faucet)
//!   mwatt-net status                    node version, network, sync state, DAA score
//!   mwatt-net balance                   your UTXOs and total
//!   mwatt-net send <address> <kas>      send testnet KAS (signed here, submitted to your node)
//!   mwatt-net budgets                   compute budgets this tool declares per covenant input
//!   mwatt-net committee-keygen          make the 64-node testnet registry (each vault picks 13 at mint)
//!   mwatt-net p2p-mint <mwatt> <kwh> <kas_usd> [--miner-price <kas_usd>]
//!                                       peer-to-peer mint: you propose the price, the miner bot signs if within 1%
//!   mwatt-net p2p-show                  the peer-to-peer vault this folder holds
//!   mwatt-net p2p-send <address> <mwatt> send M-watt from it; usage fee to your fee box
//!   mwatt-net p2p-sell <mwatt> <kas>    offer part of your vault; writes mwatt-trade-offer.txt for the buyer
//!   mwatt-net p2p-buy <offer file>      buyer: build the trade, sign your KAS; writes mwatt-trade-proposal.txt
//!   mwatt-net p2p-accept <proposal>     seller: check it pays your price, sign, submit (atomic)
//!   mwatt-net p2p-list <kas> | p2p-unlist  list your vault for sale on chain (anyone can take it)
//!   mwatt-net p2p-take <file> <mwatt>  buy part or all of a listing; the seller is paid by the covenant
//!   mwatt-net p2p-receive <file>        load a vault sent to you (or what is left of your listing)
//!   mwatt-net book-serve [port]        run an order-book indexer (in memory, checks every listing on chain)
//!   mwatt-net book <url> | book-post <url> | book-take <url> <mwatt>   read it, post your listing, pick the cheapest
//!   mwatt-net regbox-create | regbox-pay  the nodes' fee box (equal payout to every registered node)
//!   mwatt-net p2p-vaults | p2p-use <n>  all vaults in this folder with one total; pick the active one
//!   mwatt-net p2p-settle <kas_usd>      after the term: 11 of the vault's 13 nodes sign, pay out at the median
//!   mwatt-net p2p-close <kas_usd>       start an early close (the median must show backing <= 110%)
//!   mwatt-net p2p-challenge <kas_usd>   cancel a started close with a newer round above 110%
//!   mwatt-net p2p-finalize <kas_usd>    after the 10-minute window: pay out at a fresh committee price
//!   mwatt-net node-sign <i> [port]      run committee node i: 5-min exchange average, serves signed reports
//!   mwatt-net miner-bot [--local | --nodes f]  settle at term end, close at 110%, challenge, finalize
//!   mwatt-net watch [--local | --nodes f]      the holder's watcher: same, without challenging
//!   mwatt-net prices                    what each exchange says KAS/USDT is now
//!   mwatt-net oracles-keygen            make 5 testnet oracle keys (you act as all five)
//!   mwatt-net beacon-create <kas_usd>   put the price beacon on chain
//!   mwatt-net beacon-update <kas_usd>   post a newer price (3 of 5 oracles sign)
//!   mwatt-net beacon-show               what this folder's beacon holds
//!   mwatt-net offer-create <q%> <kas>   put backing on offer at your quote (offer-quote / offer-withdraw)
//!   mwatt-net mint-offer <mwatt> <kwh>  mint against the offer at the beacon price, no miner signature
//!   mwatt-net nodebox-create            open the oracle nodes' fee box (their 8% of term fees)
//!   mwatt-net feebox-create             open your miner fee box (usage fees collect there)
//!   mwatt-net mint <mwatt> <kwh> <kas>  mint a vault + your M-watt (supply proof checked first)
//!   mwatt-net transfer <address> <mwatt> send M-watt; usage fee goes into your fee box
//!   mwatt-net redeem <kas_usd>          after the term: cash your M-watt into KAS (oracles sign the price)
//!   mwatt-net pool-create <mwatt> <kas> open a trading pool; your receipt holds all its shares
//!   mwatt-net buy <kas> | sell          swap against the pool (0.3% fee stays in the pool)
//!
//! Options: --public (a community testnet node, no node of your own needed), or
//! --rpc ws://127.0.0.1:17210 (your node's wRPC Borsh port); --net 10 | 12 (testnet).

mod bots;
mod cov;

use std::{fs, path::Path, process::exit};

use kaspa_addresses::{Address, Prefix, Version};
use kaspa_consensus_core::{
    constants::TX_VERSION,
    hashing::{
        sighash::{calc_schnorr_signature_hash, SigHashReusedValuesUnsync},
        sighash_type::SIG_HASH_ALL,
    },
    network::{NetworkId, NetworkType},
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        MutableTransaction, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput,
        UtxoEntry,
    },
};
use kaspa_rpc_core::{api::rpc::RpcApi, RpcTransaction};
use kaspa_txscript::{pay_to_address_script, script_builder::ScriptBuilder};
use kaspa_wrpc_client::prelude::{ConnectOptions, ConnectStrategy, KaspaRpcClient, WrpcEncoding};
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const KEY_FILE: &str = "mwatt-testnet.key";
const ORACLE_FILE: &str = "mwatt-testnet-oracles.key";
const COMMITTEE_FILE: &str = "mwatt-testnet-committee.key";
/// Testnet node registry size (the staked nodes); each vault is priced by 13 of them.
const REGISTRY: usize = 64;
/// Testnet round length: one minute of DAA score.
const ROUND_DAA: i64 = 600;
const BEACON_FILE: &str = "mwatt-testnet-beacon.txt";
const STATE_FILE: &str = "mwatt-testnet-state.txt";
const NODE_FILE: &str = "mwatt-testnet-node.txt";
const SOMPI: u64 = 100_000_000;
/// Minimum relay fee rate nodes require (sompi per gram of mass).
const MIN_FEE_PER_GRAM: u64 = 100;

struct Opts {
    rpc: String,
    net: u32,
    fee: u64,
    term_minutes: i64,
    term_fee_pct: f64,
    floor_ppm: i64,
    drawdown_pct: f64,
    local: bool,
    nodes: String,
    price_override: Option<f64>,
    args: Vec<String>,
}

fn opts() -> Opts {
    let mut o = Opts {
        rpc: "ws://127.0.0.1:17210".into(),
        net: 10,
        fee: 20_000,
        term_minutes: 1440,
        term_fee_pct: 0.3,
        floor_ppm: 750,
        drawdown_pct: 0.0,
        local: false,
        nodes: "mwatt-nodes.txt".into(),
        price_override: None,
        args: vec![],
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--rpc" => o.rpc = it.next().unwrap_or_else(|| die("--rpc needs a url")),
            "--net" => {
                o.net = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| die("--net 10 or 12"))
            }
            "--fee" => {
                o.fee = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| die("--fee <sompi>"))
            }
            "--public" => o.rpc = "public".into(),
            "--local" => o.local = true,
            "--nodes" => o.nodes = it.next().unwrap_or_else(|| die("--nodes <file>")),
            "--price" => {
                o.price_override = Some(
                    it.next()
                        .and_then(|v| v.parse().ok())
                        .filter(|&v: &f64| v > 0.0)
                        .unwrap_or_else(|| die("--price <kas_usd>")),
                )
            }
            "--drawdown" => {
                o.drawdown_pct = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| die("--drawdown <percent below the 90-day high>"))
            }
            "--floor" => {
                o.floor_ppm = it
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
                    .map(|v| (v * 10_000.0).round() as i64)
                    .unwrap_or_else(|| die("--floor <percent per term>"))
            }
            "--term-fee" => {
                o.term_fee_pct = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| die("--term-fee <percent>"))
            }
            "--term" => {
                o.term_minutes = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| die("--term <minutes>"))
            }
            _ => o.args.push(a),
        }
    }
    if o.net != 10 && o.net != 12 {
        die("only testnet 10 or 12");
    }
    o
}

fn die(m: &str) -> ! {
    eprintln!("error: {m}");
    exit(1)
}

fn load_key() -> Keypair {
    let hex_key = fs::read_to_string(KEY_FILE)
        .unwrap_or_else(|_| die("no key file - run `mwatt-net keygen` first"));
    let bytes = hex::decode(hex_key.trim()).unwrap_or_else(|_| die("key file is damaged"));
    let sk = SecretKey::from_slice(&bytes).unwrap_or_else(|_| die("key file is damaged"));
    Keypair::from_secret_key(&Secp256k1::new(), &sk)
}

fn load_oracles() -> Vec<Keypair> {
    let t = fs::read_to_string(ORACLE_FILE)
        .unwrap_or_else(|_| die("no oracle file - run `mwatt-net oracles-keygen` first"));
    t.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let sk = SecretKey::from_slice(
                &hex::decode(l.trim()).unwrap_or_else(|_| die("oracle file is damaged")),
            )
            .unwrap_or_else(|_| die("oracle file is damaged"));
            Keypair::from_secret_key(&Secp256k1::new(), &sk)
        })
        .collect()
}

/// Beacon state: covenant id, outpoint, price, DAA.
fn load_beacon() -> (kaspa_hashes::Hash, TransactionOutpoint, i64, i64) {
    let t = fs::read_to_string(BEACON_FILE)
        .unwrap_or_else(|_| die("no beacon yet - run `mwatt-net beacon-create <kas_usd>`"));
    let v: Vec<&str> = t.split_whitespace().collect();
    let h = |x: &str| kaspa_hashes::Hash::from_bytes(hex::decode(x).unwrap().try_into().unwrap());
    (
        h(v[0]),
        TransactionOutpoint::new(h(v[1]), v[2].parse().unwrap()),
        v[3].parse().unwrap(),
        v[4].parse().unwrap(),
    )
}

/// The oracles' minimum term fee (ppm) currently in the beacon (0 for an old beacon file).
fn beacon_floor() -> i64 {
    fs::read_to_string(BEACON_FILE)
        .ok()
        .and_then(|t| t.split_whitespace().nth(5).and_then(|x| x.parse().ok()))
        .unwrap_or(0)
}

/// The default miner quote: a steady 6.4% a month, never below the beacon's minimum
/// (`mwatt_core::fee::default_quote_for`). On testnet,
/// where there is no price history, give the fall with `--drawdown <percent below the high>`.
fn default_quote(o: &Opts) -> i64 {
    let floor = beacon_floor().max(mwatt_core::fee::fee_ppm(0.0, 1, 1) as i64);
    mwatt_core::fee::default_quote_for(o.drawdown_pct / 100.0, floor as _) as i64
}

/// Show a miner how his quote compares with a holder's alternative, a USDT round trip.
fn usdt_compare(quote: i64) {
    let usdt = mwatt_core::fee::USDT_ROUND_TRIP_PPM as f64 / 1e4;
    let days = mwatt_core::fee::days_cheaper_than_usdt(quote as _);
    println!(
        "holders pay {:.3}% a day (about {:.1}% a month); USDT costs about {usdt}% once (sell and buy back)",
        quote as f64 / 1e4,
        quote as f64 / 1e4 * 30.0
    );
    println!(
        "  -> cheaper than USDT for protection up to {days:.1} days; past that, holders use USDT instead"
    );
}
/// Warn a miner who quotes below the default: undercutting is his own risk.
fn undercut_warning(quote: i64) {
    let d = mwatt_core::fee::STEADY_QUOTE_PPM as i64;
    if quote < d {
        println!(
            "note: {:.1}% a month is below the {:.1}% default. On real 2024-2026 KAS prices, steady quotes \
             of 4% or less lost money in falling years. Undercutting other miners is your choice and your risk.",
            quote as f64 * 30.0 / 1e4,
            d as f64 * 30.0 / 1e4
        );
    }
}

fn save_beacon(id: kaspa_hashes::Hash, op: TransactionOutpoint, p: i64, d: i64, f: i64) {
    fs::write(
        BEACON_FILE,
        format!(
            "{} {} {} {} {} {}\n",
            hex::encode(id.as_bytes()),
            hex::encode(op.transaction_id.as_bytes()),
            op.index,
            p,
            d,
            f
        ),
    )
    .unwrap_or_else(|e| die(&format!("cannot save beacon state: {e}")));
}

/// Small key=value state file for the fee box and the minted token.
fn state_get(k: &str) -> Option<String> {
    fs::read_to_string(STATE_FILE)
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{k}=")).map(|v| v.to_string()))
}
fn state_set(pairs: &[(&str, String)]) {
    let mut lines: Vec<String> = fs::read_to_string(STATE_FILE)
        .unwrap_or_default()
        .lines()
        .map(|l| l.to_string())
        .collect();
    for (k, v) in pairs {
        lines.retain(|l| !l.starts_with(&format!("{k}=")));
        lines.push(format!("{k}={v}"));
    }
    fs::write(STATE_FILE, lines.join("\n") + "\n")
        .unwrap_or_else(|e| die(&format!("cannot save state: {e}")));
}
fn hash_of(h: &str) -> kaspa_hashes::Hash {
    kaspa_hashes::Hash::from_bytes(
        hex::decode(h)
            .ok()
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(|| die("state file is damaged")),
    )
}
fn need(k: &str) -> String {
    state_get(k).unwrap_or_else(|| {
        die(&format!(
            "missing {k} - run the earlier steps first (feebox-create, mint)"
        ))
    })
}
fn f64_arg(o: &Opts, i: usize, what: &str) -> f64 {
    o.args
        .get(i)
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| die(what))
}

fn load_committee() -> Vec<Keypair> {
    let t = fs::read_to_string(COMMITTEE_FILE)
        .unwrap_or_else(|_| die("no committee file - run `mwatt-net committee-keygen` first"));
    let v: Vec<Keypair> = t
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let sk = SecretKey::from_slice(
                &hex::decode(l.trim()).unwrap_or_else(|_| die("committee file is damaged")),
            )
            .unwrap_or_else(|_| die("committee file is damaged"));
            Keypair::from_secret_key(&Secp256k1::new(), &sk)
        })
        .collect();
    if v.len() != REGISTRY {
        die("committee file must hold 64 registry keys");
    }
    v
}

fn kas_price(o: &Opts, i: usize, usage: &str) -> i64 {
    let usd = f64_arg(o, i, usage);
    if usd <= 0.0 {
        die(usage);
    }
    (1e8 / usd).round() as i64 // sompi per USD
}

/// Make a vault this folder's active one AND record it in the wallet list (one line per vault).
fn save_p2p(v: &mwatt_covenant::p2p::P2pVault, tx: kaspa_hashes::Hash, index: u32, kas: u64) {
    write_active(v, tx, index, kas);
    wallet_upsert(v, tx, index, kas);
}

const WALLET_FILE: &str = "mwatt-vaults.txt";

fn tally_text(v: &mwatt_covenant::p2p::P2pVault) -> String {
    if v.tally.is_empty() {
        "-".into()
    } else {
        v.tally
            .iter()
            .map(|(i, p)| format!("{i}:{p}"))
            .collect::<Vec<_>>()
            .join(",")
    }
}
/// `<vault file fields (15)> <tally round> <tally>` per vault.
fn wallet_line(
    v: &mwatt_covenant::p2p::P2pVault,
    tx: kaspa_hashes::Hash,
    index: u32,
    kas: u64,
) -> String {
    format!(
        "{} {} {}",
        vault_file(tx, index, kas, v).trim(),
        v.tally_round,
        tally_text(v)
    )
}
fn wallet_parse(line: &str) -> Option<(mwatt_covenant::p2p::P2pVault, cov::Utxo)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 17 {
        return None;
    }
    let mut v = vault_from(&f[4..15]);
    v.ask = f[3].parse().ok()?;
    v.tally_round = f[15].parse().ok()?;
    if f[16] != "-" {
        for t in f[16].split(',') {
            let (i, p) = t.split_once(':')?;
            v.tally.push((i.parse().ok()?, p.parse().ok()?));
        }
    }
    let u = (
        TransactionOutpoint::new(hash_of(f[0]), f[1].parse().ok()?),
        UtxoEntry::new(
            f[2].parse().ok()?,
            mwatt_covenant::p2p::p2p_spk(&v),
            0,
            false,
            None,
        ),
    );
    Some((v, u))
}
fn wallet_read() -> Vec<String> {
    fs::read_to_string(WALLET_FILE)
        .unwrap_or_default()
        .lines()
        .filter(|l| wallet_parse(l).is_some())
        .map(String::from)
        .collect()
}
fn wallet_upsert(v: &mwatt_covenant::p2p::P2pVault, tx: kaspa_hashes::Hash, index: u32, kas: u64) {
    let key = format!("{} {index} ", hex::encode(tx.as_bytes()));
    let mut lines: Vec<String> = wallet_read()
        .into_iter()
        .filter(|l| !l.starts_with(&key))
        .collect();
    lines.push(wallet_line(v, tx, index, kas));
    let _ = fs::write(WALLET_FILE, lines.join("\n") + "\n");
}
/// Keep only vaults still unspent on chain (settled, sent, sold or moved ones drop out).
async fn wallet_live(
    c: &KaspaRpcClient,
    o: &Opts,
) -> Vec<(mwatt_covenant::p2p::P2pVault, cov::Utxo)> {
    // a folder from before the wallet list: start it from the active vault
    if wallet_read().is_empty() && state_get("p2p_tx").is_some_and(|t| !t.is_empty()) {
        let (v, u) = load_p2p();
        wallet_upsert(&v, u.0.transaction_id, u.0.index, u.1.amount);
    }
    let prefix = if o.net == 10 || o.net == 12 {
        Prefix::Testnet
    } else {
        Prefix::Mainnet
    };
    let mut keep = vec![];
    let mut live = vec![];
    for l in wallet_read() {
        let Some((v, u)) = wallet_parse(&l) else {
            continue;
        };
        let a = Address::new(
            prefix,
            Version::ScriptHash,
            &u.1.script_public_key.script()[2..34],
        );
        if utxos_of(c, &a)
            .await
            .iter()
            .any(|x| x.0 == u.0 && x.1.amount == u.1.amount)
        {
            keep.push(l);
            live.push((v, u));
        }
    }
    let _ = fs::write(
        WALLET_FILE,
        keep.join("\n") + if keep.is_empty() { "" } else { "\n" },
    );
    live
}

fn write_active(v: &mwatt_covenant::p2p::P2pVault, tx: kaspa_hashes::Hash, index: u32, kas: u64) {
    let tally = v
        .tally
        .iter()
        .map(|(i, p)| format!("{i}:{p}"))
        .collect::<Vec<_>>()
        .join(",");
    state_set(&[
        ("p2p_tx", hex::encode(tx.as_bytes())),
        ("p2p_index", index.to_string()),
        ("p2p_kas", kas.to_string()),
        ("p2p_units", v.units.to_string()),
        ("p2p_kwh", v.kwh_micro_usd.to_string()),
        ("p2p_ends", v.ends_at.to_string()),
        ("p2p_opened", v.opened_at.to_string()),
        ("p2p_state", v.state.to_string()),
        ("p2p_cr", v.close_round.to_string()),
        ("p2p_cp", v.close_price.to_string()),
        ("p2p_fee", v.fee_per_transfer.to_string()),
        ("p2p_holder", hex::encode(v.holder_key)),
        ("p2p_miner", hex::encode(v.miner_key)),
        ("p2p_committee", hex::encode(v.committee_hash)),
        ("p2p_tr", v.tally_round.to_string()),
        ("p2p_ask", v.ask.to_string()),
        ("p2p_tally", tally),
    ]);
}

fn load_p2p() -> (mwatt_covenant::p2p::P2pVault, cov::Utxo) {
    let k32 = |n: &str| -> [u8; 32] {
        hex::decode(need(n))
            .ok()
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(|| die("state file is damaged"))
    };
    let num = |n: &str| -> i64 {
        need(n)
            .parse()
            .unwrap_or_else(|_| die("state file is damaged"))
    };
    if state_get("p2p_tx").is_none_or(|t| t.is_empty()) {
        die("no peer-to-peer vault here - run `mwatt-net p2p-mint` first");
    }
    let tally = state_get("p2p_tally")
        .unwrap_or_default()
        .split(',')
        .filter(|x| !x.is_empty())
        .map(|x| {
            let (i, p) = x
                .split_once(':')
                .unwrap_or_else(|| die("state file is damaged"));
            (
                i.parse().unwrap_or_else(|_| die("state file is damaged")),
                p.parse().unwrap_or_else(|_| die("state file is damaged")),
            )
        })
        .collect();
    let v = mwatt_covenant::p2p::P2pVault {
        units: num("p2p_units"),
        kwh_micro_usd: num("p2p_kwh"),
        ends_at: num("p2p_ends"),
        opened_at: num("p2p_opened"),
        state: num("p2p_state"),
        close_round: num("p2p_cr"),
        close_price: num("p2p_cp"),
        fee_per_transfer: num("p2p_fee"),
        holder_key: k32("p2p_holder"),
        miner_key: k32("p2p_miner"),
        committee_hash: k32("p2p_committee"),
        tally_round: state_get("p2p_tr")
            .and_then(|x| x.parse().ok())
            .unwrap_or(0),
        ask: state_get("p2p_ask")
            .and_then(|x| x.parse().ok())
            .unwrap_or(0),
        tally,
    };
    let u = (
        TransactionOutpoint::new(hash_of(&need("p2p_tx")), num("p2p_index") as u32),
        UtxoEntry::new(
            num("p2p_kas") as u64,
            mwatt_covenant::p2p::p2p_spk(&v),
            0,
            false,
            None,
        ),
    );
    (v, u)
}

/// Wait (up to 30 s) until the node lists an output of `id` at `a`, so the next transaction can
/// spend the change without racing the node.
async fn wait_for(c: &KaspaRpcClient, a: &Address, id: kaspa_hashes::Hash) {
    for _ in 0..15 {
        if utxos_of(c, a)
            .await
            .iter()
            .any(|u| u.0.transaction_id == id)
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// Add every available price for `round` to this folder's vault, 13 per transaction.
/// Returns how many the vault holds for that round afterwards.
async fn collect_round(
    c: &KaspaRpcClient,
    k: &Keypair,
    keys: &[[u8; 32]],
    reports: &[cov::Report],
    round: i64,
) -> Result<usize, String> {
    loop {
        let (v, u) = load_p2p();
        let base_n = if v.tally_round == round {
            v.tally.len()
        } else {
            0
        };
        let coins = utxos_of(c, &address_of(k)).await;
        let (tx, _, next) = match cov::build_p2p_collect(k, &v, &u, reports, keys, round, &coins) {
            Ok(x) => x,
            Err(_) => return Ok(base_n), // nothing new to add
        };
        let id = c
            .submit_transaction(RpcTransaction::from(&tx), false)
            .await
            .map_err(|e| format!("node refused a collect: {e}"))?;
        save_p2p(&next, id, 0, tx.outputs[0].value);
        println!(
            "collected {} prices for round {round} - tx {id}",
            next.tally.len()
        );
        wait_for(c, &address_of(k), id).await;
    }
}

/// One bot action on this folder's vault: collect the round's prices if needed, then act when
/// the covenant allows it.
async fn p2p_act(
    c: &KaspaRpcClient,
    k: &Keypair,
    act: bots::Action,
    reports: &[cov::Report],
    keys: &[[u8; 32]],
) -> Result<String, String> {
    use bots::Action::*;
    use mwatt_covenant::p2p as p2pv;
    let (v0, _) = load_p2p();
    let round = match act {
        Wait => return Ok(String::new()),
        Settle => v0.ends_at,
        Close(r) | Challenge(r) => r,
        Finalize => v0.close_round + p2pv::CHALLENGE_WINDOW,
    };
    let n = collect_round(c, k, keys, reports, round).await?;
    let now = daa_now(c).await;
    let (v, u) = load_p2p();
    let coins = utxos_of(c, &address_of(k)).await;
    let (tx, next, what) = match act {
        Settle => {
            let open_at = v.ends_at + p2pv::COLLECT_WINDOW;
            if now < open_at {
                return Err(format!(
                    "{n} prices in; settle opens at DAA {open_at} (collection window)"
                ));
            }
            let (tx, _) = cov::build_p2p_payout(k, &v, &u, false)?;
            (tx, None, "settled at the median of every node that signed")
        }
        Close(_) => {
            let (tx, _, n) = cov::build_p2p_close(k, &v, &u, &coins)?;
            (tx, Some(n), "early close started")
        }
        Challenge(_) => {
            let (tx, _, n) = cov::build_p2p_challenge(k, &v, &u, &coins)?;
            (tx, Some(n), "close challenged")
        }
        _ => {
            let open_at = round + p2pv::COLLECT_WINDOW;
            if now < open_at {
                return Err(format!("{n} prices in; finalize opens at DAA {open_at}"));
            }
            let (tx, _) = cov::build_p2p_payout(k, &v, &u, true)?;
            (tx, None, "paid out at a fresh full tally after the window")
        }
    };
    let id = c
        .submit_transaction(RpcTransaction::from(&tx), false)
        .await
        .map_err(|e| format!("node refused: {e}"))?;
    match next {
        Some(n) => save_p2p(&n, id, 0, tx.outputs[0].value),
        None => state_set(&[("p2p_tx", String::new())]),
    }
    Ok(format!("{what} - tx {id}"))
}

/// KAS/USD now: `--price` if given (offline testing), else the exchanges' median.
async fn market_price(o: &Opts) -> Option<f64> {
    if let Some(p) = o.price_override {
        return Some(p);
    }
    let got = tokio::task::spawn_blocking(bots::fetch_exchanges)
        .await
        .ok()?;
    bots::exchange_median(&got.iter().map(|x| x.1).collect::<Vec<_>>())
}

/// Node reports for `round`: from the node list, or (`--local`, testnet) all 64 signed here.
async fn round_reports(o: &Opts, keys: &[[u8; 32]], round: i64) -> Vec<cov::Report> {
    if o.local {
        let Some(px) = market_price(o).await else {
            return vec![];
        };
        return cov::committee_reports(&load_committee(), round, bots::sompi_per_usd(px), REGISTRY);
    }
    let nodes = fs::read_to_string(&o.nodes).unwrap_or_default();
    let keys = keys.to_vec();
    let members: Vec<usize> = (0..REGISTRY).collect();
    tokio::task::spawn_blocking(move || bots::fetch_reports(&nodes, &members, &keys, round))
        .await
        .unwrap_or_default()
}

/// The registry's 64 keys: from the testnet registry file, or a public node list
/// (`<index> <url> <xonly hex>` per line).
fn committee_keys(o: &Opts) -> Vec<[u8; 32]> {
    if o.local || Path::new(COMMITTEE_FILE).exists() {
        return load_committee().iter().map(cov::xonly).collect();
    }
    let t = fs::read_to_string(&o.nodes)
        .unwrap_or_else(|_| die("no node list - pass --nodes <file> or --local"));
    let mut keys = vec![[0u8; 32]; REGISTRY];
    for l in t.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if let (Some(i), Some(h)) = (f.first().and_then(|x| x.parse::<usize>().ok()), f.get(2)) {
            if let Some(k) = hex::decode(h)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
            {
                if i < REGISTRY {
                    keys[i] = k;
                }
            }
        }
    }
    keys
}

async fn bot_loop(o: &Opts, role: bots::Role) {
    let k = load_key();
    let keys = committee_keys(o);
    let c = connect(o).await;
    let who = if role == bots::Role::Miner {
        "miner bot"
    } else {
        "wallet watcher"
    };
    println!("{who} running over every vault in this folder - checks every 10 s. Ctrl+C stops it.");
    let mut last: Option<(i64, i64)> = None;
    loop {
        let vaults = wallet_live(&c, o).await;
        if vaults.is_empty() {
            println!("no open vaults in this folder - {who} stopping");
            return;
        }
        let now = daa_now(&c).await;
        // the newest round the nodes have had a full minute to sign
        let round = now / ROUND_DAA * ROUND_DAA - ROUND_DAA;
        if last.is_none_or(|(r, _)| r < round) {
            let r = round_reports(o, &keys, round).await;
            if r.len() as i64 >= mwatt_covenant::p2p::QUORUM {
                let med =
                    mwatt_covenant::p2p::settle_price(&r.iter().map(|x| x.1).collect::<Vec<_>>());
                last = Some((round, med));
            }
        }
        for (v, u) in vaults {
            // a folder's miner bot acts on vaults it backs; the watcher on vaults it holds
            let me = cov::xonly(&k);
            let mine = match role {
                bots::Role::Miner => v.miner_key == me,
                bots::Role::Holder => v.holder_key == me,
            };
            if !mine {
                continue;
            }
            write_active(&v, u.0.transaction_id, u.0.index, u.1.amount);
            if let Some((_, med)) = last {
                let pct = bots::backing_pct(&v, u.1.amount, med);
                if pct < 125.0 {
                    println!("warning: vault {}: backing {pct:.0}% of what holders are owed (early close at 110%)", &u.0.transaction_id.to_string()[..8]);
                }
            }
            let act = bots::decide(&v, u.1.amount, now, last, role);
            if act == bots::Action::Wait {
                continue;
            }
            let r = match act {
                bots::Action::Settle => v.ends_at,
                bots::Action::Close(r) | bots::Action::Challenge(r) => r,
                _ => v.close_round + mwatt_covenant::p2p::CHALLENGE_WINDOW,
            };
            let reports = round_reports(o, &keys, r).await;
            match p2p_act(&c, &k, act, &reports, &keys).await {
                Ok(m) => println!("vault {}: {m}", &u.0.transaction_id.to_string()[..8]),
                Err(e) => println!(
                    "vault {}: {act:?} not done yet: {e}",
                    &u.0.transaction_id.to_string()[..8]
                ),
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}

/// Node signer: log the 5-minute average every minute and serve signed reports on `port`.
async fn node_loop(o: &Opts, index: usize, port: u16) {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::{Arc, Mutex};
    let key = load_committee()[index]; // testnet: you run the whole registry; a real node loads only its own key
    let file = format!("mwatt-node-{index}-prices.txt");
    let log = Arc::new(Mutex::new(bots::PriceLog::from_text(
        &fs::read_to_string(&file).unwrap_or_default(),
    )));
    let now_daa = Arc::new(Mutex::new(0i64));
    let (l2, n2) = (log.clone(), now_daa.clone());
    let listener = std::net::TcpListener::bind(("0.0.0.0", port))
        .unwrap_or_else(|e| die(&format!("port {port}: {e}")));
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let mut line = String::new();
            let _ = BufReader::new(&s).read_line(&mut line);
            let round = line
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.strip_prefix("/r/"))
                .and_then(|r| r.parse::<i64>().ok());
            let now = *n2.lock().unwrap();
            let body = round
                .and_then(|r| {
                    l2.lock()
                        .unwrap()
                        .price_for(r, now, 2 * ROUND_DAA)
                        .map(|p| bots::report_line(index, &key, r, p))
                })
                .unwrap_or_default();
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let _ = write!(
                &s,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let c = connect(o).await;
    println!("node {index} signing on port {port} - one sample a minute, 5-minute average. Ctrl+C stops it.");
    loop {
        let d = daa_now(&c).await;
        *now_daa.lock().unwrap() = d;
        match market_price(o).await {
            Some(px) => {
                let mut l = log.lock().unwrap();
                l.push(d, px);
                let _ = fs::write(&file, l.to_text());
            }
            None => {
                println!("fewer than 2 exchanges answered - skipping this minute (no guess signed)")
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

const OFFER_FILE: &str = "mwatt-trade-offer.txt";
const PROPOSAL_FILE: &str = "mwatt-trade-proposal.txt";

/// Vault fields in the order the trade files carry them.
fn vault_line(v: &mwatt_covenant::p2p::P2pVault) -> String {
    format!(
        "{} {} {} {} {} {} {} {} {} {} {}",
        v.units,
        v.kwh_micro_usd,
        v.ends_at,
        v.opened_at,
        v.state,
        v.close_round,
        v.close_price,
        v.fee_per_transfer,
        hex::encode(v.holder_key),
        hex::encode(v.miner_key),
        hex::encode(v.committee_hash)
    )
}
fn vault_from(f: &[&str]) -> mwatt_covenant::p2p::P2pVault {
    let n = |i: usize| {
        f.get(i)
            .and_then(|x| x.parse::<i64>().ok())
            .unwrap_or_else(|| die("trade file is damaged"))
    };
    let k = |i: usize| -> [u8; 32] {
        f.get(i)
            .and_then(|x| hex::decode(x).ok())
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(|| die("trade file is damaged"))
    };
    mwatt_covenant::p2p::P2pVault {
        units: n(0),
        kwh_micro_usd: n(1),
        ends_at: n(2),
        opened_at: n(3),
        state: n(4),
        close_round: n(5),
        close_price: n(6),
        fee_per_transfer: n(7),
        holder_key: k(8),
        miner_key: k(9),
        committee_hash: k(10),
        ..Default::default()
    }
}

/// The miner's fee box, found on chain from the miner's key (anyone can deposit into it).
async fn find_feebox(c: &KaspaRpcClient, o: &Opts, miner: &[u8; 32]) -> cov::Utxo {
    let spk = mwatt_covenant::feebox::feebox_spk(miner);
    let hash = &spk.script()[2..34];
    let prefix = if o.net == 10 || o.net == 12 {
        Prefix::Testnet
    } else {
        Prefix::Mainnet
    };
    let a = Address::new(prefix, Version::ScriptHash, hash);
    utxos_of(c, &a)
        .await
        .into_iter()
        .filter(|u| u.1.script_public_key == spk)
        .max_by_key(|u| u.1.amount)
        .unwrap_or_else(|| {
            die("the miner's fee box is not on chain - the miner runs `feebox-create` first")
        })
}

const LISTING_FILE: &str = "mwatt-listing.txt";
const RECEIPT_FILE: &str = "mwatt-received.txt";

/// `<tx> <index> <kas> <ask> <vault fields>`: a vault someone can pick up (a listing to take, or a
/// vault sent to you), so another folder can load it.
fn vault_file(
    id: kaspa_hashes::Hash,
    index: u32,
    kas: u64,
    v: &mwatt_covenant::p2p::P2pVault,
) -> String {
    format!(
        "{} {index} {kas} {} {}\n",
        hex::encode(id.as_bytes()),
        v.ask,
        vault_line(v)
    )
}
fn read_vault_file(path: &str) -> (mwatt_covenant::p2p::P2pVault, cov::Utxo) {
    let t = fs::read_to_string(path).unwrap_or_else(|_| die(&format!("cannot read {path}")));
    let f: Vec<&str> = t.split_whitespace().collect();
    if f.len() != 15 {
        die("vault file is damaged");
    }
    let n = |i: usize| {
        f[i].parse::<u64>()
            .unwrap_or_else(|_| die("vault file is damaged"))
    };
    let mut v = vault_from(&f[4..]);
    v.ask = n(3) as i64;
    let u = (
        TransactionOutpoint::new(hash_of(f[0]), n(1) as u32),
        UtxoEntry::new(n(2), mwatt_covenant::p2p::p2p_spk(&v), 0, false, None),
    );
    (v, u)
}

/// Is this listing really on chain, unspent, with exactly these terms?
async fn listing_is_live(c: &KaspaRpcClient, o: &Opts, line: &str) -> bool {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 15 {
        return false;
    }
    let (Ok(idx), Ok(kas), Ok(ask)) = (
        f[1].parse::<u32>(),
        f[2].parse::<u64>(),
        f[3].parse::<i64>(),
    ) else {
        return false;
    };
    let mut v = vault_from(&f[4..]);
    v.ask = ask;
    let spk = mwatt_covenant::p2p::p2p_spk(&v);
    let prefix = if o.net == 10 || o.net == 12 {
        Prefix::Testnet
    } else {
        Prefix::Mainnet
    };
    let a = Address::new(prefix, Version::ScriptHash, &spk.script()[2..34]);
    let id = f[0];
    utxos_of(c, &a).await.iter().any(|u| {
        hex::encode(u.0.transaction_id.as_bytes()) == id
            && u.0.index == idx
            && u.1.amount == kas
            && u.1.script_public_key == spk
    })
}

/// The order-book indexer: holds listings in memory, accepts new ones only if they are on chain,
/// re-checks them every 30 s, and serves the live ones cheapest first. Saves nothing; touches no KAS.
async fn book_serve(o: &Opts, port: u16) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::{Arc, Mutex};
    let book: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
    let inbox: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
    let (b2, i2) = (book.clone(), inbox.clone());
    let listener = std::net::TcpListener::bind(("0.0.0.0", port))
        .unwrap_or_else(|e| die(&format!("port {port}: {e}")));
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let mut r = BufReader::new(&s);
            let mut first = String::new();
            let _ = r.read_line(&mut first);
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let body = if first.starts_with("POST /list") {
                let mut buf = vec![0u8; len.min(4096)];
                let _ = r.read_exact(&mut buf);
                if let Ok(t) = String::from_utf8(buf) {
                    i2.lock().unwrap().push(t.trim().to_string());
                }
                "queued - checked on chain within 30 s\n".to_string()
            } else {
                let lines = b2.lock().unwrap().join("\n");
                bots::sort_book(&lines)
                    .into_iter()
                    .map(|x| x.1 + "\n")
                    .collect()
            };
            let _ = write!(
                &s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let c = connect(o).await;
    println!("order book on port {port}: POST /list to add a listing, GET /book to read. Ctrl+C stops it.");
    loop {
        let new: Vec<String> = std::mem::take(&mut *inbox.lock().unwrap());
        let mut all: Vec<String> = book.lock().unwrap().clone();
        all.extend(new);
        let mut live = vec![];
        for l in all {
            if !live.contains(&l) && listing_is_live(&c, o, &l).await {
                live.push(l);
            }
        }
        println!("{} live listings", live.len());
        *book.lock().unwrap() = live;
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}

fn book_get(url: &str) -> String {
    ureq::get(&format!("{}/book", url.trim_end_matches('/')))
        .call()
        .ok()
        .and_then(|r| r.into_string().ok())
        .unwrap_or_else(|| die("cannot reach the order book"))
}

async fn daa_now(c: &KaspaRpcClient) -> i64 {
    c.get_server_info()
        .await
        .unwrap_or_else(|e| die(&format!("{e}")))
        .virtual_daa_score as i64
}

fn my_token_terms(k: &Keypair) -> mwatt_covenant::token::TokenTerms {
    mwatt_covenant::token::TokenTerms {
        miner_key: cov::xonly(k),
        fee_per_transfer: need("fee_per_transfer").parse().unwrap(),
    }
}
fn my_token(k: &Keypair, terms: &mwatt_covenant::token::TokenTerms) -> (cov::Utxo, i64) {
    let held: i64 = need("token_units").parse().unwrap();
    let u = (
        TransactionOutpoint::new(
            hash_of(&need("token_tx")),
            need("token_index").parse().unwrap(),
        ),
        UtxoEntry::new(
            need("token_kas").parse().unwrap(),
            mwatt_covenant::token::token_spk_with(
                &cov::xonly(k),
                held,
                mwatt_covenant::token::KIND_KEY,
                terms,
            ),
            0,
            false,
            Some(hash_of(&need("token_id"))),
        ),
    );
    (u, held)
}
fn my_feebox(k: &Keypair) -> cov::Utxo {
    (
        TransactionOutpoint::new(
            hash_of(&need("feebox_tx")),
            need("feebox_index").parse().unwrap(),
        ),
        UtxoEntry::new(
            need("feebox_kas").parse().unwrap(),
            mwatt_covenant::feebox::feebox_spk(&cov::xonly(k)),
            0,
            false,
            None,
        ),
    )
}
fn save_feebox(
    tx: &kaspa_consensus_core::tx::Transaction,
    id: kaspa_hashes::Hash,
) -> Vec<(&'static str, String)> {
    let last = tx.outputs.len() - 1;
    vec![
        ("feebox_tx", hex::encode(id.as_bytes())),
        ("feebox_index", last.to_string()),
        ("feebox_kas", tx.outputs[last].value.to_string()),
    ]
}
fn load_pool(terms: &mwatt_covenant::token::TokenTerms) -> cov::PoolState {
    let tid = hash_of(&need("token_id"));
    let pid = hash_of(&need("pool_id"));
    let x: i64 = need("pool_x").parse().unwrap();
    let y: i64 = need("pool_y").parse().unwrap();
    let shares: i64 = need("pool_shares").parse().unwrap();
    cov::PoolState {
        pool_utxo: (
            TransactionOutpoint::new(
                hash_of(&need("pool_tx")),
                need("pool_index").parse().unwrap(),
            ),
            UtxoEntry::new(
                x as u64,
                mwatt_covenant::pool::pool_spk(
                    &tid.as_bytes(),
                    mwatt_covenant::token::redeem_len(),
                    shares,
                ),
                0,
                false,
                Some(pid),
            ),
        ),
        token_utxo: (
            TransactionOutpoint::new(
                hash_of(&need("ptok_tx")),
                need("ptok_index").parse().unwrap(),
            ),
            UtxoEntry::new(
                need("ptok_kas").parse().unwrap(),
                mwatt_covenant::token::token_spk_with(
                    &pid.as_bytes(),
                    y,
                    mwatt_covenant::token::KIND_COVENANT,
                    terms,
                ),
                0,
                false,
                Some(tid),
            ),
        ),
        x,
        y,
        shares,
        token_id: tid.as_bytes(),
        pool_id: pid.as_bytes(),
    }
}
fn save_pool(p: &cov::PoolState) -> Vec<(&'static str, String)> {
    vec![
        (
            "pool_tx",
            hex::encode(p.pool_utxo.0.transaction_id.as_bytes()),
        ),
        ("pool_index", p.pool_utxo.0.index.to_string()),
        ("pool_x", p.x.to_string()),
        ("pool_y", p.y.to_string()),
        ("pool_shares", p.shares.to_string()),
        ("pool_id", hex::encode(p.pool_id)),
        (
            "ptok_tx",
            hex::encode(p.token_utxo.0.transaction_id.as_bytes()),
        ),
        ("ptok_index", p.token_utxo.0.index.to_string()),
        ("ptok_kas", p.token_utxo.1.amount.to_string()),
    ]
}

fn price_arg(o: &Opts, i: usize) -> i64 {
    let usd: f64 = o
        .args
        .get(i)
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| die("give the KAS price in US dollars, e.g. 0.045"));
    if !(usd > 0.0 && usd < 1000.0) {
        die("price out of range");
    }
    (1e8 / usd).round() as i64
}

fn address_of(k: &Keypair) -> Address {
    Address::new(
        Prefix::Testnet,
        Version::PubKey,
        &k.x_only_public_key().0.serialize(),
    )
}

async fn connect(o: &Opts) -> KaspaRpcClient {
    let net = NetworkId::with_suffix(NetworkType::Testnet, o.net);
    if o.rpc == "public" {
        // First the public node that worked last time (remembered in a file), if any.
        if let Ok(saved) = fs::read_to_string(NODE_FILE) {
            let url = saved.trim().to_string();
            if let Ok(c) =
                KaspaRpcClient::new(WrpcEncoding::Borsh, Some(&url), None, Some(net), None)
            {
                let opts = ConnectOptions {
                    block_async_connect: true,
                    strategy: ConnectStrategy::Fallback,
                    url: Some(url.clone()),
                    connect_timeout: Some(std::time::Duration::from_secs(15)),
                    retry_interval: None,
                };
                if c.connect(Some(opts)).await.is_ok() {
                    eprintln!("(using public node {url})");
                    return c;
                }
            }
        }
        // Otherwise a community public node over a secure (wss) connection, picked by the resolver.
        let mut last_err = String::new();
        for attempt in 1..=10 {
            let resolver = kaspa_wrpc_client::Resolver::new(None, true);
            let c = match KaspaRpcClient::new(
                WrpcEncoding::Borsh,
                None,
                Some(resolver),
                Some(net),
                None,
            ) {
                Ok(c) => c,
                Err(e) => die(&format!("resolver: {e}")),
            };
            let opts = ConnectOptions {
                block_async_connect: true,
                strategy: ConnectStrategy::Fallback,
                url: None,
                connect_timeout: Some(std::time::Duration::from_secs(20)),
                retry_interval: None,
            };
            match c.connect(Some(opts)).await {
                Ok(_) => {
                    if let Some(u) = c.url() {
                        eprintln!("(using public node {u})");
                        let _ = fs::write(NODE_FILE, &u);
                    }
                    return c;
                }
                Err(e) => {
                    last_err = e.to_string();
                    eprintln!("(public node attempt {attempt} failed: {last_err})");
                }
            }
        }
        die(&format!(
            "cannot reach a public testnet-{} node ({last_err}). Try again later, or give one directly: --rpc wss://<node>/...",
            o.net
        ));
    }
    let c = KaspaRpcClient::new(WrpcEncoding::Borsh, Some(&o.rpc), None, Some(net), None)
        .unwrap_or_else(|e| die(&format!("bad rpc url: {e}")));
    let opts = ConnectOptions {
        block_async_connect: true,
        strategy: ConnectStrategy::Fallback,
        url: Some(o.rpc.clone()),
        connect_timeout: Some(std::time::Duration::from_secs(10)),
        retry_interval: None,
    };
    c.connect(Some(opts)).await.unwrap_or_else(|e| {
        die(&format!("cannot reach your node at {} ({e}). Is kaspad running with --testnet --netsuffix={} --utxoindex --rpclisten-borsh=127.0.0.1:17210 ? No node? Add --public", o.rpc, o.net))
    });
    c
}

/// Build and sign a plain transfer from `utxos` (all owned by `k`), paying `amount` to `to`,
/// change back to `k`. Returns the signed transaction.
pub fn build_send(
    k: &Keypair,
    utxos: &[(TransactionOutpoint, UtxoEntry)],
    to: &Address,
    amount: u64,
    min_fee: u64,
) -> Result<Transaction, String> {
    // Build once to weigh it, then again paying max(min_fee, its mass x 1 sompi + 10%).
    let probe = build_send_with_fee(k, utxos, to, amount, min_fee)?;
    let entries = entries_for(&probe, utxos);
    let fee = min_fee.max(required_fee(&probe, &entries)?);
    build_send_with_fee(k, utxos, to, amount, fee)
}

fn entries_for(tx: &Transaction, utxos: &[(TransactionOutpoint, UtxoEntry)]) -> Vec<UtxoEntry> {
    tx.inputs
        .iter()
        .map(|i| {
            utxos
                .iter()
                .find(|u| u.0 == i.previous_outpoint)
                .unwrap()
                .1
                .clone()
        })
        .collect()
}

/// Fee for a transaction at the network's minimum rate (100 sompi per gram of its heaviest mass,
/// as Testnet-10 nodes enforce), plus 10%.
/// Refuses transactions over the 100,000 standard mass limit (e.g. outputs too small, KIP-9).
pub fn required_fee(tx: &Transaction, entries: &[UtxoEntry]) -> Result<u64, String> {
    use kaspa_consensus_core::{
        config::params::TESTNET_PARAMS, mass::MassCalculator, tx::PopulatedTransaction,
    };
    let mc = MassCalculator::new_with_consensus_params(&TESTNET_PARAMS);
    let nc = mc.calc_non_contextual_masses(tx);
    let ptx = PopulatedTransaction::new(tx, entries.to_vec());
    let storage = mc
        .calc_contextual_masses(&ptx)
        .ok_or("mass cannot be computed (an output is zero?)")?
        .storage_mass;
    let mass = nc.compute_mass.max(nc.transient_mass).max(storage);
    if mass > 100_000 {
        return Err(format!(
            "transaction too heavy ({mass} mass > 100,000): an output is too small (Kaspa KIP-9)"
        ));
    }
    Ok(mass * MIN_FEE_PER_GRAM * 11 / 10)
}

fn build_send_with_fee(
    k: &Keypair,
    utxos: &[(TransactionOutpoint, UtxoEntry)],
    to: &Address,
    amount: u64,
    fee: u64,
) -> Result<Transaction, String> {
    let me = address_of(k);
    let mut picked = vec![];
    let mut total = 0u64;
    for u in utxos {
        if u.1.covenant_id.is_some() {
            continue; // never spend covenant UTXOs as plain coins
        }
        picked.push(u.clone());
        total += u.1.amount;
        if total >= amount + fee {
            break;
        }
    }
    if total < amount + fee {
        return Err(format!(
            "not enough: have {} KAS, need {} KAS",
            total as f64 / SOMPI as f64,
            (amount + fee) as f64 / SOMPI as f64
        ));
    }
    let mut outputs = vec![TransactionOutput::new(amount, pay_to_address_script(to))];
    let change = total - amount - fee;
    if change > 0 {
        outputs.push(TransactionOutput::new(change, pay_to_address_script(&me)));
    }
    let inputs: Vec<TransactionInput> = picked
        .iter()
        .map(|(op, _)| TransactionInput::new(*op, vec![], 0, 1))
        .collect();
    let tx = Transaction::new(
        TX_VERSION,
        inputs,
        outputs,
        0,
        SUBNETWORK_ID_NATIVE,
        0,
        vec![],
    );
    let entries: Vec<UtxoEntry> = picked.iter().map(|(_, e)| e.clone()).collect();
    let mut mtx = MutableTransaction::with_entries(tx, entries);
    let reused = SigHashReusedValuesUnsync::new();
    let secp = Secp256k1::new();
    let mut sigs = vec![];
    for i in 0..mtx.tx.inputs.len() {
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), i, SIG_HASH_ALL, &reused);
        let mut s = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
            .serialize()
            .to_vec();
        s.push(SIG_HASH_ALL.to_u8());
        let mut b = ScriptBuilder::new();
        b.add_data(&s).unwrap();
        sigs.push(b.drain());
    }
    for (i, s) in sigs.into_iter().enumerate() {
        mtx.tx.inputs[i].signature_script = s;
    }
    mtx.tx.finalize();
    Ok(mtx.tx)
}

async fn utxos_of(c: &KaspaRpcClient, a: &Address) -> Vec<(TransactionOutpoint, UtxoEntry)> {
    let r = c
        .get_utxos_by_addresses(vec![a.clone()])
        .await
        .unwrap_or_else(|e| die(&format!("utxo query failed: {e}")));
    r.into_iter()
        .map(|e| {
            let u = e.utxo_entry;
            (
                TransactionOutpoint::new(e.outpoint.transaction_id, e.outpoint.index),
                UtxoEntry::new(
                    u.amount,
                    u.script_public_key,
                    u.block_daa_score,
                    u.is_coinbase,
                    u.covenant_id,
                ),
            )
        })
        .collect()
}

#[tokio::main]
async fn main() {
    let o = opts();
    match o.args.first().map(|s| s.as_str()) {
        Some("keygen") => {
            if Path::new(KEY_FILE).exists() {
                die("mwatt-testnet.key already exists - not overwriting it");
            }
            let (sk, _) = Secp256k1::new().generate_keypair(&mut secp256k1::rand::thread_rng());
            fs::write(KEY_FILE, hex::encode(sk.secret_bytes()))
                .unwrap_or_else(|e| die(&format!("cannot write key file: {e}")));
            let k = Keypair::from_secret_key(&Secp256k1::new(), &sk);
            println!("Testnet key saved to {KEY_FILE} (testnet only - do not reuse).");
            println!("Address: {}", address_of(&k));
            println!("Get testnet KAS from a faucet, then run `mwatt-net balance`.");
        }
        Some("address") => println!("{}", address_of(&load_key())),
        Some("status") => {
            let c = connect(&o).await;
            let s = c
                .get_server_info()
                .await
                .unwrap_or_else(|e| die(&format!("{e}")));
            println!(
                "node {}  network {}  synced {}  utxoindex {}  DAA {}",
                s.server_version, s.network_id, s.is_synced, s.has_utxo_index, s.virtual_daa_score
            );
            if !s.has_utxo_index {
                println!("warning: start kaspad with --utxoindex or balance/send will not work");
            }
        }
        Some("balance") => {
            let k = load_key();
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let total: u64 = u.iter().map(|x| x.1.amount).sum();
            for (op, e) in &u {
                let tag = if e.covenant_id.is_some() {
                    "  [covenant]"
                } else {
                    ""
                };
                println!(
                    "{}:{}  {:.8} KAS{tag}",
                    op.transaction_id,
                    op.index,
                    e.amount as f64 / SOMPI as f64
                );
            }
            println!(
                "total {:.8} KAS in {} UTXOs",
                total as f64 / SOMPI as f64,
                u.len()
            );
        }
        Some("send") => {
            let to = o.args.get(1).unwrap_or_else(|| die("send <address> <kas>"));
            let to = Address::try_from(to.as_str()).unwrap_or_else(|_| die("bad address"));
            if to.prefix != Prefix::Testnet {
                die("refusing: not a testnet address");
            }
            let kas: f64 = o
                .args
                .get(2)
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| die("send <address> <kas>"));
            let amount = (kas * SOMPI as f64).round() as u64;
            let k = load_key();
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let tx = build_send(&k, &u, &to, amount, o.fee).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            println!("sent {kas} KAS - transaction {id}");
        }
        Some("oracles-keygen") => {
            if Path::new(ORACLE_FILE).exists() {
                die("mwatt-testnet-oracles.key already exists - not overwriting it");
            }
            let mut lines = String::new();
            for _ in 0..5 {
                let (sk, _) = Secp256k1::new().generate_keypair(&mut secp256k1::rand::thread_rng());
                lines += &format!("{}\n", hex::encode(sk.secret_bytes()));
            }
            fs::write(ORACLE_FILE, lines).unwrap_or_else(|e| die(&format!("cannot write: {e}")));
            println!(
                "5 testnet oracle keys saved to {ORACLE_FILE} (you act as all five; 3 must sign)."
            );
        }
        Some("beacon-create") => {
            if Path::new(BEACON_FILE).exists() {
                die("a beacon already exists here (mwatt-testnet-beacon.txt)");
            }
            let p = price_arg(&o, 1);
            let k = load_key();
            let keys: Vec<[u8; 32]> = load_oracles().iter().map(cov::xonly).collect();
            let c = connect(&o).await;
            let d = c
                .get_server_info()
                .await
                .unwrap_or_else(|e| die(&format!("{e}")))
                .virtual_daa_score as i64;
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _, id) = cov::build_beacon_create(&k, &u, &keys, p, d, o.floor_ppm)
                .unwrap_or_else(|e| die(&e));
            let txid = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            save_beacon(id, TransactionOutpoint::new(txid, 0), p, d, o.floor_ppm);
            println!(
                "beacon created: covenant id {}  tx {txid}  price {p} sompi/USD at DAA {d}",
                hex::encode(id.as_bytes())
            );
        }
        Some("beacon-update") => {
            let p = price_arg(&o, 1);
            let (id, op, old_p, old_d) = load_beacon();
            let k = load_key();
            let oracles = load_oracles();
            let keys: Vec<[u8; 32]> = oracles.iter().map(cov::xonly).collect();
            let c = connect(&o).await;
            let d = c
                .get_server_info()
                .await
                .unwrap_or_else(|e| die(&format!("{e}")))
                .virtual_daa_score as i64;
            let entry = UtxoEntry::new(
                cov::BEACON_KAS,
                mwatt_covenant::beacon::beacon_spk_f(
                    &keys,
                    cov::ORACLE_THRESHOLD,
                    old_p,
                    old_d,
                    beacon_floor(),
                ),
                0,
                false,
                Some(id),
            );
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _) = cov::build_beacon_update(
                &k,
                &u,
                &oracles,
                &[0, 1, 2],
                &(op, entry),
                (old_p, old_d, beacon_floor()),
                p,
                d,
                o.floor_ppm,
            )
            .unwrap_or_else(|e| die(&e));
            let txid = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            save_beacon(id, TransactionOutpoint::new(txid, 0), p, d, o.floor_ppm);
            println!(
                "beacon updated: tx {txid}  price {p} sompi/USD at DAA {d}, minimum fee {}% a term",
                o.floor_ppm as f64 / 1e4
            );
        }
        Some("beacon-show") => {
            let (id, op, p, d) = load_beacon();
            println!(
                "beacon {}  at {}:{}  price {} sompi/USD (KAS ${:.5}) at DAA {d}",
                hex::encode(id.as_bytes()),
                op.transaction_id,
                op.index,
                p,
                1e8 / p as f64
            );
        }
        Some("nodebox-create") => {
            let k = load_key();
            let keys: Vec<[u8; 32]> = load_oracles().iter().map(cov::xonly).collect();
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _) = cov::build_nodebox_create(&k, &u, &keys).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            state_set(&[
                ("nodebox_tx", hex::encode(id.as_bytes())),
                ("nodebox_index", "0".into()),
                ("nodebox_kas", cov::FEEBOX_START.to_string()),
            ]);
            println!(
                "oracle nodes' fee box created with {} KAS (3 of 5 operators withdraw) - tx {id}",
                cov::FEEBOX_START as f64 / 1e8
            );
        }
        Some("feebox-create") => {
            let k = load_key();
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _) = cov::build_feebox_create(&k, &u).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            state_set(&[
                ("feebox_tx", hex::encode(id.as_bytes())),
                ("feebox_index", "0".into()),
                ("feebox_kas", cov::FEEBOX_START.to_string()),
            ]);
            println!(
                "fee box created with {} KAS - tx {id}",
                cov::FEEBOX_START as f64 / 1e8
            );
        }
        Some("offer-create") => {
            let usage =
                "offer-create <quote_percent_per_term | default> <kas>   e.g. offer-create 0.2 300";
            let kas = f64_arg(&o, 2, usage);
            let quote = match o.args.get(1).map(String::as_str) {
                Some("default") => default_quote(&o),
                _ => (f64_arg(&o, 1, usage) * 10_000.0).round() as i64,
            };
            let pct = quote as f64 / 1e4;
            let (bid, _, _, _) = load_beacon();
            let k = load_key();
            let keys: Vec<[u8; 32]> = load_oracles().iter().map(cov::xonly).collect();
            let t = cov::offer_template(&k, &keys, bid.as_bytes());
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let amount = (kas * 1e8).round() as u64;
            let (tx, _) =
                cov::build_offer_create(&k, &u, &t, quote, amount).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            state_set(&[
                ("offer_tx", hex::encode(id.as_bytes())),
                ("offer_index", "0".into()),
                ("offer_kas", amount.to_string()),
                ("offer_quote", quote.to_string()),
            ]);
            println!("offered {kas} KAS of backing at {pct}% a term - tx {id}");
            usdt_compare(quote);
            undercut_warning(quote);
        }
        Some("offer-quote") | Some("offer-withdraw") => {
            let withdraw = o.args[0] == "offer-withdraw";
            let new_quote = if withdraw {
                None
            } else {
                Some(if o.args.get(1).map(String::as_str) == Some("default") {
                    default_quote(&o)
                } else {
                    (f64_arg(
                        &o,
                        1,
                        "offer-quote <new_percent_per_term | default>   (raise or lower)",
                    ) * 10_000.0)
                        .round() as i64
                })
            };
            let (bid, _, _, _) = load_beacon();
            let k = load_key();
            let keys: Vec<[u8; 32]> = load_oracles().iter().map(cov::xonly).collect();
            let t = cov::offer_template(&k, &keys, bid.as_bytes());
            let quote: i64 = need("offer_quote").parse().unwrap();
            let offer = (
                TransactionOutpoint::new(
                    hash_of(&need("offer_tx")),
                    need("offer_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("offer_kas").parse().unwrap(),
                    cov::offer_spk_of(&k, quote, &t),
                    0,
                    false,
                    None,
                ),
            );
            let c = connect(&o).await;
            let (tx, _) =
                cov::build_offer_move(&k, &offer, &t, quote, new_quote).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            match new_quote {
                Some(q) => {
                    state_set(&[
                        ("offer_tx", hex::encode(id.as_bytes())),
                        ("offer_index", "0".into()),
                        ("offer_kas", tx.outputs[0].value.to_string()),
                        ("offer_quote", q.to_string()),
                    ]);
                    usdt_compare(q);
                    undercut_warning(q);
                    println!(
                        "offer now {}% a term ({} before) - tx {id}",
                        q as f64 / 1e4,
                        quote as f64 / 1e4
                    );
                }
                None => println!(
                    "offer withdrawn: {:.4} KAS back to you - tx {id}",
                    tx.outputs[0].value as f64 / 1e8
                ),
            }
        }
        Some("mint-offer") => {
            let usage =
                "mint-offer <mwatt> <kwh_usd>   (KAS price from the beacon; update it first)";
            let mwatt = f64_arg(&o, 1, usage);
            let kwh = f64_arg(&o, 2, usage);
            let (bid, bop, p, d) = load_beacon();
            let k = load_key();
            let keys: Vec<[u8; 32]> = load_oracles().iter().map(cov::xonly).collect();
            let t = cov::offer_template(&k, &keys, bid.as_bytes());
            let c = connect(&o).await;
            let now = c
                .get_server_info()
                .await
                .unwrap_or_else(|e| die(&format!("{e}")))
                .virtual_daa_score as i64;
            let term_daa = o.term_minutes * 600;
            if now - d > term_daa / 2 {
                die("the beacon price is too old for this term - run `beacon-update <kas_usd>` first");
            }
            let quote: i64 = need("offer_quote").parse().unwrap();
            let offer = (
                TransactionOutpoint::new(
                    hash_of(&need("offer_tx")),
                    need("offer_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("offer_kas").parse().unwrap(),
                    cov::offer_spk_of(&k, quote, &t),
                    0,
                    false,
                    None,
                ),
            );
            let beacon = (
                bop,
                UtxoEntry::new(
                    cov::BEACON_KAS,
                    mwatt_covenant::beacon::beacon_spk_f(
                        &keys,
                        cov::ORACLE_THRESHOLD,
                        p,
                        d,
                        beacon_floor(),
                    ),
                    0,
                    false,
                    Some(bid),
                ),
            );
            let node_box = (
                TransactionOutpoint::new(
                    hash_of(&state_get("nodebox_tx").unwrap_or_else(|| {
                        die("no node fee box yet - run `mwatt-net nodebox-create` first")
                    })),
                    need("nodebox_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("nodebox_kas").parse().unwrap(),
                    mwatt_covenant::nodebox::nodebox_spk(&keys, cov::ORACLE_THRESHOLD),
                    0,
                    false,
                    None,
                ),
            );
            let full_kwh = mwatt_core::fee::transfer_fee_kwh(224e15, 110.0, 20_000.0);
            let floor = beacon_floor();
            let (plan, lock) =
                cov::plan_offer_mint(&k, &t, p, d, kwh, mwatt, full_kwh, term_daa, quote, floor);
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _, tid) = cov::build_offer_mint(
                &k,
                &u,
                &plan,
                lock,
                &cov::xonly(&k),
                quote,
                &t,
                &offer,
                &beacon,
                p,
                d,
                floor,
                &node_box,
            )
            .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let nb_last = tx.outputs.len() - 1;
            save_beacon(bid, TransactionOutpoint::new(id, 3), p, d, floor);
            state_set(&[
                ("offer_tx", hex::encode(id.as_bytes())),
                ("offer_index", "2".into()),
                ("offer_kas", tx.outputs[2].value.to_string()),
                ("term_fee", plan.terms.term_fee.to_string()),
                ("nodebox_tx", hex::encode(id.as_bytes())),
                ("nodebox_index", nb_last.to_string()),
                ("nodebox_kas", tx.outputs[nb_last].value.to_string()),
                ("mint_tx", hex::encode(id.as_bytes())),
                ("token_id", hex::encode(tid)),
                ("token_tx", hex::encode(id.as_bytes())),
                ("token_index", "1".into()),
                ("token_units", plan.units.to_string()),
                ("token_kas", mwatt_covenant::mint::TOKEN_DUST.to_string()),
                (
                    "fee_per_transfer",
                    plan.token_terms.fee_per_transfer.to_string(),
                ),
                ("opened_at", d.to_string()),
                ("term_daa", (plan.terms.ends_at - d).to_string()),
                ("kwh_micro_usd", plan.terms.kwh_micro_usd.to_string()),
                ("vault_tx", hex::encode(id.as_bytes())),
                ("vault_index", "0".into()),
                ("vault_kas", plan.vault_kas.to_string()),
                ("vault_units", plan.units.to_string()),
                (
                    "vault_id",
                    hex::encode(tx.outputs[0].covenant.unwrap().covenant_id.as_bytes()),
                ),
            ]);
            let fee_ppm = quote.max(floor);
            println!(
                "fee {}% (miner quote {}%, minimum {}%): {:.4} KAS, {:.4} to the miner, {:.4} to the oracle nodes",
                fee_ppm as f64 / 1e4,
                quote as f64 / 1e4,
                floor as f64 / 1e4,
                plan.terms.term_fee as f64 / 1e8,
                (plan.terms.term_fee - mwatt_covenant::nodebox::node_share(plan.terms.term_fee)) as f64 / 1e8,
                mwatt_covenant::nodebox::node_share(plan.terms.term_fee) as f64 / 1e8
            );
            println!(
                "minted {mwatt} M-watt against the offer (no miner signature needed) - miner locked {:.4} KAS, vault {:.4} KAS, tx {id}",
                lock as f64 / 1e8,
                plan.vault_kas as f64 / 1e8
            );
        }
        Some("mint") => {
            let mwatt = f64_arg(
                &o,
                1,
                "mint <mwatt> <kwh_usd> <kas_usd>   e.g. mint 100 0.045 0.025",
            );
            let kwh = f64_arg(&o, 2, "mint <mwatt> <kwh_usd> <kas_usd>");
            let kas_usd = f64_arg(&o, 3, "mint <mwatt> <kwh_usd> <kas_usd>");
            let (beacon_id, _, _, _) = load_beacon();
            let k = load_key();
            let keys: Vec<[u8; 32]> = load_oracles().iter().map(cov::xonly).collect();
            let c = connect(&o).await;
            let d = c
                .get_server_info()
                .await
                .unwrap_or_else(|e| die(&format!("{e}")))
                .virtual_daa_score as i64;
            // Full usage fee from the December 2026 network (224 PH/s, ~110 J/TH, ~20,000 tx/hour).
            let full_kwh = mwatt_core::fee::transfer_fee_kwh(224e15, 110.0, 20_000.0);
            let term_daa = o.term_minutes * 600; // 10 blocks a second
            let plan = cov::plan_vault(
                &k,
                &keys,
                beacon_id.as_bytes(),
                d,
                kwh,
                kas_usd,
                mwatt,
                full_kwh,
                term_daa,
                o.term_fee_pct,
            );
            let node_box = (
                TransactionOutpoint::new(
                    hash_of(&state_get("nodebox_tx").unwrap_or_else(|| {
                        die("no node fee box yet - run `mwatt-net nodebox-create` first")
                    })),
                    need("nodebox_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("nodebox_kas").parse().unwrap(),
                    mwatt_covenant::nodebox::nodebox_spk(&keys, cov::ORACLE_THRESHOLD),
                    0,
                    false,
                    None,
                ),
            );
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _, tid) =
                cov::build_vault_mint(&k, &u, &plan, &node_box).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let nb_last = tx.outputs.len() - 1;
            state_set(&[
                ("term_fee", plan.terms.term_fee.to_string()),
                ("nodebox_tx", hex::encode(id.as_bytes())),
                ("nodebox_index", nb_last.to_string()),
                ("nodebox_kas", tx.outputs[nb_last].value.to_string()),
                ("mint_tx", hex::encode(id.as_bytes())),
                ("token_id", hex::encode(tid)),
                ("token_tx", hex::encode(id.as_bytes())),
                ("token_index", "1".into()),
                ("token_units", plan.units.to_string()),
                ("token_kas", mwatt_covenant::mint::TOKEN_DUST.to_string()),
                (
                    "fee_per_transfer",
                    plan.token_terms.fee_per_transfer.to_string(),
                ),
                ("opened_at", d.to_string()),
                ("term_daa", term_daa.to_string()),
                ("kwh_micro_usd", plan.terms.kwh_micro_usd.to_string()),
                ("vault_tx", hex::encode(id.as_bytes())),
                ("vault_index", "0".into()),
                ("vault_kas", plan.vault_kas.to_string()),
                ("vault_units", plan.units.to_string()),
                (
                    "vault_id",
                    hex::encode(tx.outputs[0].covenant.unwrap().covenant_id.as_bytes()),
                ),
            ]);
            println!(
                "term fee {:.4} KAS: {:.4} to the miner (in the vault), {:.4} to the oracle nodes' box",
                plan.terms.term_fee as f64 / 1e8,
                (plan.terms.term_fee - mwatt_covenant::nodebox::node_share(plan.terms.term_fee)) as f64 / 1e8,
                mwatt_covenant::nodebox::node_share(plan.terms.term_fee) as f64 / 1e8
            );
            println!(
                "minted {mwatt} M-watt (supply proof checked) - vault {:.4} KAS, tx {id}",
                plan.vault_kas as f64 / 1e8
            );
            println!(
                "token id {}  full usage fee {:.4} KAS",
                hex::encode(tid),
                plan.token_terms.fee_per_transfer as f64 / 1e8
            );
        }
        Some("transfer") => {
            let to = o
                .args
                .get(1)
                .unwrap_or_else(|| die("transfer <kaspatest:address> <mwatt>"));
            let to = Address::try_from(to.as_str()).unwrap_or_else(|_| die("bad address"));
            if to.prefix != Prefix::Testnet || to.payload.len() != 32 {
                die("need a testnet pay-to-pubkey address");
            }
            let mwatt = f64_arg(&o, 2, "transfer <kaspatest:address> <mwatt>");
            let units = (mwatt * 1000.0).round() as i64;
            let k = load_key();
            let terms = mwatt_covenant::token::TokenTerms {
                miner_key: cov::xonly(&k),
                fee_per_transfer: need("fee_per_transfer").parse().unwrap(),
            };
            let held: i64 = need("token_units").parse().unwrap();
            let token = (
                TransactionOutpoint::new(
                    hash_of(&need("token_tx")),
                    need("token_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("token_kas").parse().unwrap(),
                    mwatt_covenant::token::token_spk_with(
                        &cov::xonly(&k),
                        held,
                        mwatt_covenant::token::KIND_KEY,
                        &terms,
                    ),
                    0,
                    false,
                    Some(hash_of(&need("token_id"))),
                ),
            );
            let fee_box = (
                TransactionOutpoint::new(
                    hash_of(&need("feebox_tx")),
                    need("feebox_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("feebox_kas").parse().unwrap(),
                    mwatt_covenant::feebox::feebox_spk(&cov::xonly(&k)),
                    0,
                    false,
                    None,
                ),
            );
            let mut to_key = [0u8; 32];
            to_key.copy_from_slice(&to.payload);
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _) =
                cov::build_transfer(&k, &u, &token, held, &terms, to_key, units, &fee_box)
                    .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let last = tx.outputs.len() - 1;
            let mut st = vec![
                ("feebox_tx", hex::encode(id.as_bytes())),
                ("feebox_index", last.to_string()),
                ("feebox_kas", tx.outputs[last].value.to_string()),
                ("token_units", (held - units).to_string()),
            ];
            if held > units {
                st.push(("token_tx", hex::encode(id.as_bytes())));
                st.push(("token_index", "1".into()));
                st.push(("token_kas", tx.outputs[1].value.to_string()));
            }
            state_set(&st);
            let paid = tx.outputs[last].value - fee_box.1.amount;
            println!(
                "sent {mwatt} M-watt - usage fee {:.4} KAS into the fee box - tx {id}",
                paid as f64 / 1e8
            );
        }
        Some("redeem") => {
            let kas_usd = f64_arg(&o, 1, "redeem <kas_usd_at_term_end>   (after the term ends; 3 of 5 oracles sign that price)");
            let p = (1e8 / kas_usd).round() as i64;
            let (beacon_id, _, _, _) = load_beacon();
            let k = load_key();
            let oracles = load_oracles();
            let keys: Vec<[u8; 32]> = oracles.iter().map(cov::xonly).collect();
            let opened: i64 = need("opened_at").parse().unwrap();
            let terms = mwatt_covenant::multi::MultiVaultTerms {
                kwh_micro_usd: need("kwh_micro_usd").parse().unwrap(),
                ends_at: opened + need("term_daa").parse::<i64>().unwrap(),
                miner_spk: pay_to_address_script(&address_of(&k)),
                fee_max: 100_000,
                oracle_keys: keys,
                oracle_threshold: cov::ORACLE_THRESHOLD,
                opened_at: opened,
                beacon_id: beacon_id.as_bytes(),
                term_fee: need("term_fee").parse().unwrap_or(0),
            };
            let token_terms = mwatt_covenant::token::TokenTerms {
                miner_key: cov::xonly(&k),
                fee_per_transfer: need("fee_per_transfer").parse().unwrap(),
            };
            let tid = hash_of(&need("token_id"));
            let outstanding: i64 = need("vault_units").parse().unwrap();
            let units: i64 = need("token_units").parse().unwrap();
            if units <= 0 {
                die("you hold no M-watt here");
            }
            let vault = cov::VaultState {
                utxo: (
                    TransactionOutpoint::new(
                        hash_of(&need("vault_tx")),
                        need("vault_index").parse().unwrap(),
                    ),
                    UtxoEntry::new(
                        need("vault_kas").parse().unwrap(),
                        mwatt_covenant::multi::vault_spk(
                            &tid.as_bytes(),
                            outstanding,
                            &terms,
                            mwatt_covenant::token::redeem_len(),
                        ),
                        0,
                        false,
                        Some(hash_of(&need("vault_id"))),
                    ),
                ),
                token_id: tid.as_bytes(),
                outstanding,
                terms: terms.clone(),
            };
            let token = (
                TransactionOutpoint::new(
                    hash_of(&need("token_tx")),
                    need("token_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("token_kas").parse().unwrap(),
                    mwatt_covenant::token::token_spk_with(
                        &cov::xonly(&k),
                        units,
                        mwatt_covenant::token::KIND_KEY,
                        &token_terms,
                    ),
                    0,
                    false,
                    Some(tid),
                ),
            );
            let c = connect(&o).await;
            let now = c
                .get_server_info()
                .await
                .unwrap_or_else(|e| die(&format!("{e}")))
                .virtual_daa_score as i64;
            if now < terms.ends_at {
                die(&format!(
                    "the term ends at DAA {} (now {now}, about {} minutes left)",
                    terms.ends_at,
                    (terms.ends_at - now) / 600
                ));
            }
            let (tx, _, pay) = cov::build_redeem(
                &k,
                &vault,
                &token,
                units,
                &token_terms,
                &oracles,
                &[0, 1, 2],
                p,
            )
            .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let left = outstanding - units;
            let mut st = vec![
                ("token_units", "0".to_string()),
                ("vault_units", left.to_string()),
            ];
            if left > 0 {
                st.push(("vault_tx", hex::encode(id.as_bytes())));
                st.push(("vault_index", "1".into()));
                st.push(("vault_kas", tx.outputs[1].value.to_string()));
            }
            state_set(&st);
            println!(
                "redeemed {} M-watt for {:.4} KAS - tx {id}",
                units as f64 / 1000.0,
                pay as f64 / 1e8
            );
            if left > 0 {
                println!(
                    "the vault stays open for the other holders' {} M-watt",
                    left as f64 / 1000.0
                );
            } else {
                println!("last units redeemed - the miner received the remainder");
            }
        }
        Some("pool-create") => {
            let mwatt = f64_arg(&o, 1, "pool-create <mwatt> <kas>   e.g. pool-create 50 90");
            let kas_amt = f64_arg(&o, 2, "pool-create <mwatt> <kas>");
            let k = load_key();
            let terms = my_token_terms(&k);
            let (tok, held) = my_token(&k, &terms);
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let y = (mwatt * 1000.0).round() as i64;
            let (tx, _, pl) = cov::build_pool_create(
                &k,
                &u,
                &tok,
                held,
                &terms,
                y,
                (kas_amt * 1e8).round() as u64,
                &my_feebox(&k),
            )
            .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let mut st = save_pool(&pl);
            st.extend(save_feebox(&tx, id));
            st.push(("token_units", (held - y).to_string()));
            if held > y {
                st.push(("token_tx", hex::encode(id.as_bytes())));
                st.push(("token_index", "1".into()));
                st.push(("token_kas", tx.outputs[1].value.to_string()));
            }
            st.push(("receipt_tx", hex::encode(id.as_bytes())));
            st.push(("receipt_index", (pl.pool_utxo.0.index + 1).to_string()));
            state_set(&st);
            println!("pool created: {mwatt} M-watt + {kas_amt} KAS, your receipt holds all {} shares - tx {id}", cov::POOL_SHARES);
        }
        Some("buy") | Some("sell") => {
            let is_buy = o.args[0] == "buy";
            let k = load_key();
            let terms = my_token_terms(&k);
            let pl = load_pool(&terms);
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _, pl2) = if is_buy {
                let kas_amt = f64_arg(&o, 1, "buy <kas>");
                if need("token_units").parse::<i64>().unwrap() > 0 {
                    die("this tool tracks one M-watt UTXO: sell or transfer what you hold before buying more");
                }
                cov::build_swap(&k, &u, &pl, &terms, Some((kas_amt * 1e8).round() as i64), None, &my_feebox(&k))
            } else {
                let (tok, held) = my_token(&k, &terms);
                if held <= 0 {
                    die("you hold no M-watt here");
                }
                cov::build_swap(&k, &u, &pl, &terms, None, Some((&tok, held, held)), &my_feebox(&k))
            }
            .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let mut st = save_pool(&pl2);
            st.extend(save_feebox(&tx, id));
            if is_buy {
                let got = pl.y - pl2.y;
                st.push(("token_units", got.to_string()));
                st.push(("token_tx", hex::encode(id.as_bytes())));
                st.push(("token_index", "1".into()));
                st.push(("token_kas", tx.outputs[1].value.to_string()));
                println!("bought {:.3} M-watt - tx {id}", got as f64 / 1000.0);
            } else {
                st.push(("token_units", "0".into()));
                println!("sold for {:.4} KAS - tx {id}", (pl.x - pl2.x) as f64 / 1e8);
            }
            state_set(&st);
            println!(
                "pool now {:.3} M-watt / {:.4} KAS",
                pl2.y as f64 / 1000.0,
                pl2.x as f64 / 1e8
            );
        }
        Some("committee-keygen") => {
            if fs::metadata(COMMITTEE_FILE).is_ok() {
                die("committee file already exists - refusing to overwrite it");
            }
            let lines: Vec<String> = (0..REGISTRY)
                .map(|_| {
                    hex::encode(SecretKey::new(&mut secp256k1::rand::thread_rng()).secret_bytes())
                })
                .collect();
            fs::write(COMMITTEE_FILE, lines.join("\n") + "\n")
                .unwrap_or_else(|e| die(&format!("{e}")));
            println!("made 64 testnet committee node keys in {COMMITTEE_FILE} (testnet only; never share the file)");
        }
        Some("miner-bot") => bot_loop(&o, bots::Role::Miner).await,
        Some("watch") => bot_loop(&o, bots::Role::Holder).await,
        Some("node-sign") => {
            let i: usize = o
                .args
                .get(1)
                .and_then(|x| x.parse().ok())
                .filter(|&i| i < REGISTRY)
                .unwrap_or_else(|| die("node-sign <index 0-63> [port]"));
            let port: u16 = o
                .args
                .get(2)
                .and_then(|x| x.parse().ok())
                .unwrap_or(8160 + i as u16);
            node_loop(&o, i, port).await
        }
        Some("prices") => {
            for (n, p) in tokio::task::spawn_blocking(bots::fetch_exchanges)
                .await
                .unwrap_or_default()
            {
                println!("{n:8} {p}");
            }
        }
        Some("regbox-create") => {
            // open the registry fee box: the nodes' 8%, paid out equally to every registered node
            let k = load_key();
            let reg: Vec<[u8; 32]> = load_committee().iter().map(cov::xonly).collect();
            let c = connect(&o).await;
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _) =
                cov::build_regbox_create(&k, &u, &mwatt_covenant::p2p::committee_hash(&reg))
                    .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            state_set(&[
                ("regbox_tx", hex::encode(id.as_bytes())),
                ("regbox_index", "0".into()),
                ("regbox_kas", tx.outputs[0].value.to_string()),
            ]);
            println!("registry fee box created - tx {id}");
        }
        Some("regbox-pay") => {
            // anyone: pay the registry box out to all 64 registered nodes (needs 10 KAS each)
            let reg: Vec<[u8; 32]> = load_committee().iter().map(cov::xonly).collect();
            let rh = mwatt_covenant::p2p::committee_hash(&reg);
            let bx = (
                TransactionOutpoint::new(
                    hash_of(&need("regbox_tx")),
                    need("regbox_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("regbox_kas").parse().unwrap(),
                    mwatt_covenant::regbox::regbox_spk(&rh),
                    0,
                    false,
                    None,
                ),
            );
            let (tx, _) = cov::build_regbox_payout(&bx, &reg, &rh).unwrap_or_else(|e| die(&e));
            let c = connect(&o).await;
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let last = tx.outputs.len() - 1;
            state_set(&[
                ("regbox_tx", hex::encode(id.as_bytes())),
                ("regbox_index", last.to_string()),
                ("regbox_kas", tx.outputs[last].value.to_string()),
            ]);
            println!(
                "paid {:.4} KAS to each of {} nodes - tx {id}",
                tx.outputs[0].value as f64 / 1e8,
                last
            );
        }
        Some("p2p-mint") => {
            let usage = "p2p-mint <mwatt> <kwh_usd> <kas_usd> [--miner-price <kas_usd>]";
            let mwatt = f64_arg(&o, 1, usage);
            let kwh = f64_arg(&o, 2, usage);
            let price = kas_price(&o, 3, usage);
            let miner_price = match o.args.iter().position(|a| a == "--miner-price") {
                Some(i) => kas_price(&o, i + 1, usage),
                None => price,
            };
            if !cov::miner_accepts(price, miner_price, 10_000) {
                die("the miner bot refuses: your price is more than 1% from its own - nothing minted");
            }
            let k = load_key();
            let keys: Vec<[u8; 32]> = load_oracles().iter().map(cov::xonly).collect();
            // every registered node counts: the vault stores the registry's fingerprint
            let committee: Vec<[u8; 32]> = load_committee().iter().map(cov::xonly).collect();
            // the offer's template must match the one it was created with (it names the beacon)
            let bid = load_beacon().0;
            let t = cov::offer_template(&k, &keys, bid.as_bytes());
            let c = connect(&o).await;
            let now = daa_now(&c).await;
            let opened = now / ROUND_DAA * ROUND_DAA;
            let ends = opened + (o.term_minutes * 600).max(ROUND_DAA) / ROUND_DAA * ROUND_DAA;
            let quote: i64 = need("offer_quote").parse().unwrap();
            let offer = (
                TransactionOutpoint::new(
                    hash_of(&need("offer_tx")),
                    need("offer_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("offer_kas").parse().unwrap(),
                    cov::offer_spk_of(&k, quote, &t),
                    0,
                    false,
                    None,
                ),
            );
            let reg_hash = mwatt_covenant::p2p::committee_hash(&committee);
            let node_box = (
                TransactionOutpoint::new(
                    hash_of(&need("regbox_tx")),
                    need("regbox_index").parse().unwrap(),
                ),
                UtxoEntry::new(
                    need("regbox_kas").parse().unwrap(),
                    mwatt_covenant::regbox::regbox_spk(&reg_hash),
                    0,
                    false,
                    None,
                ),
            );
            let full_kwh = mwatt_core::fee::transfer_fee_kwh(224e15, 110.0, 20_000.0);
            let fee_sompi = mwatt_core::fee::transfer_fee_sompi(full_kwh, kwh, 1e8 / price as f64);
            let v = mwatt_covenant::p2p::P2pVault {
                units: (mwatt * 1000.0).round() as i64,
                kwh_micro_usd: (kwh * 1e6).round() as i64,
                ends_at: ends,
                opened_at: opened,
                state: mwatt_covenant::p2p::STATE_OPEN,
                close_round: 0,
                close_price: 0,
                fee_per_transfer: fee_sompi,
                holder_key: cov::xonly(&k),
                miner_key: cov::xonly(&k),
                committee_hash: mwatt_covenant::p2p::committee_hash(&committee),
                ..Default::default()
            };
            let owed = mwatt_covenant::p2p::owed_at(&v, price);
            let term_fee = owed / 1000 * quote / 1000;
            let u = utxos_of(&c, &address_of(&k)).await;
            let (tx, _, plan) = cov::build_p2p_mint(
                &k, &u, &k, &offer, &t, quote, &v, price, term_fee, &node_box,
            )
            .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let nb = tx.outputs.len() - 1;
            save_p2p(&v, id, 0, plan.vault_kas as u64);
            state_set(&[
                ("offer_tx", hex::encode(id.as_bytes())),
                ("offer_index", "1".into()),
                ("offer_kas", tx.outputs[1].value.to_string()),
                ("regbox_tx", hex::encode(id.as_bytes())),
                ("regbox_index", nb.to_string()),
                ("regbox_kas", tx.outputs[nb].value.to_string()),
            ]);
            println!(
                "minted {mwatt} M-watt peer to peer at KAS ${:.5} (miner bot agreed): owed {:.4} KAS, miner locked {:.4}, vault {:.4} KAS, term ends at DAA {ends} - tx {id}",
                1e8 / price as f64,
                plan.owed as f64 / 1e8,
                plan.miner_lock as f64 / 1e8,
                plan.vault_kas as f64 / 1e8
            );
        }
        Some("p2p-show") => {
            let (v, u) = load_p2p();
            println!(
                "vault {}:{}  {:.3} M-watt  {:.4} KAS  kWh ${:.4}  ends DAA {}  state {}{}",
                u.0.transaction_id,
                u.0.index,
                v.units as f64 / 1000.0,
                u.1.amount as f64 / 1e8,
                v.kwh_micro_usd as f64 / 1e6,
                v.ends_at,
                if v.state == 0 { "open" } else { "closing" },
                if v.state == 1 {
                    format!(
                        " (round {}, KAS ${:.5})",
                        v.close_round,
                        1e8 / v.close_price as f64
                    )
                } else {
                    String::new()
                }
            );
        }
        Some("p2p-send") => {
            let usage = "p2p-send <kaspatest:address> <mwatt>";
            let to = Address::try_from(
                o.args
                    .get(1)
                    .map(String::as_str)
                    .unwrap_or_else(|| die(usage)),
            )
            .unwrap_or_else(|_| die("not a Kaspa address"));
            let to_key: [u8; 32] = to
                .payload
                .as_slice()
                .try_into()
                .unwrap_or_else(|_| die("send to a normal (Schnorr) address"));
            let units = (f64_arg(&o, 2, usage) * 1000.0).round() as i64;
            let k = load_key();
            let (v, u) = load_p2p();
            let c = connect(&o).await;
            let coins = utxos_of(&c, &address_of(&k)).await;
            let fb = my_feebox(&k);
            let (tx, _, _theirs, mine) =
                cov::build_p2p_transfer(&k, &v, &u, to_key, units, &coins, &fb)
                    .unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            let last = tx.outputs.len() - 1;
            state_set(&[
                ("feebox_tx", hex::encode(id.as_bytes())),
                ("feebox_index", last.to_string()),
                ("feebox_kas", tx.outputs[last].value.to_string()),
            ]);
            if _theirs.miner_key == cov::xonly(&k) {
                // this folder backs it too: its miner bot can settle it
                wallet_upsert(&_theirs, id, 0, tx.outputs[0].value);
            }
            fs::write(
                RECEIPT_FILE,
                vault_file(id, 0, tx.outputs[0].value, &_theirs),
            )
            .unwrap_or_else(|e| die(&format!("{e}")));
            println!("the recipient loads it with `mwatt-net p2p-receive {RECEIPT_FILE}` in their folder");
            match mine {
                Some(m) => save_p2p(&m, id, 1, tx.outputs[1].value),
                None => state_set(&[("p2p_tx", String::new())]),
            }
            println!(
                "sent {:.3} M-watt; usage fee {:.6} KAS to your fee box - tx {id}",
                units as f64 / 1000.0,
                mwatt_covenant::p2p::usage_fee(&v, units) as f64 / 1e8
            );
        }
        Some("p2p-sell") => {
            // seller: offer part of this folder's vault for a KAS price; writes a file for the buyer
            let usage = "p2p-sell <mwatt> <kas>";
            let units = (f64_arg(&o, 1, usage) * 1000.0).round() as i64;
            let price = (f64_arg(&o, 2, usage) * SOMPI as f64).round() as u64;
            let (v, u) = load_p2p();
            if units <= 0 || units > v.units {
                die("sell between 0 and all of your vault's M-watt");
            }
            if v.tally_round != 0 || v.state != mwatt_covenant::p2p::STATE_OPEN {
                die("this vault is settling or closing - it can't be sold now");
            }
            let line = format!(
                "{} {} {} {units} {price} {}\n",
                hex::encode(u.0.transaction_id.as_bytes()),
                u.0.index,
                u.1.amount,
                vault_line(&v)
            );
            fs::write(OFFER_FILE, line).unwrap_or_else(|e| die(&format!("{e}")));
            state_set(&[
                ("sell_units", units.to_string()),
                ("sell_price", price.to_string()),
            ]);
            println!(
                "offer written to {OFFER_FILE}: {:.3} M-watt for {:.4} KAS",
                units as f64 / 1000.0,
                price as f64 / 1e8
            );
            println!("give that file to the buyer; they run `mwatt-net p2p-buy {OFFER_FILE}`");
        }
        Some("p2p-buy") => {
            // buyer: read the offer, build the trade, sign your KAS; writes a file back for the seller
            let t = fs::read_to_string(o.args.get(1).map(String::as_str).unwrap_or(OFFER_FILE))
                .unwrap_or_else(|_| die("p2p-buy <offer file>"));
            let f: Vec<&str> = t.split_whitespace().collect();
            if f.len() != 16 {
                die("offer file is damaged");
            }
            let n = |i: usize| {
                f[i].parse::<u64>()
                    .unwrap_or_else(|_| die("offer file is damaged"))
            };
            let v = vault_from(&f[5..]);
            let u = (
                TransactionOutpoint::new(hash_of(f[0]), n(1) as u32),
                UtxoEntry::new(n(2), mwatt_covenant::p2p::p2p_spk(&v), 0, false, None),
            );
            let (units, price) = (n(3) as i64, n(4));
            let k = load_key();
            let c = connect(&o).await;
            let coins = utxos_of(&c, &address_of(&k)).await;
            let fb = find_feebox(&c, &o, &v.miner_key).await;
            let (mut tx, e) = cov::trade_propose(&k, &v, &u, units, price, &coins, &fb)
                .unwrap_or_else(|e| die(&e));
            tx.finalize();
            let blob = hex::encode(borsh::to_vec(&(tx.clone(), e)).unwrap());
            fs::write(
                PROPOSAL_FILE,
                format!("{} {units} {blob}\n", hex::encode(cov::xonly(&k))),
            )
            .unwrap_or_else(|e| die(&format!("{e}")));
            // the new vault is yours once the seller accepts (same transaction id)
            save_p2p(
                &v.part(units, cov::xonly(&k)),
                tx.id(),
                0,
                tx.outputs[0].value,
            );
            println!(
                "proposal written to {PROPOSAL_FILE}: {:.4} KAS + usage fee {:.6} KAS for {:.3} M-watt",
                price as f64 / 1e8,
                mwatt_covenant::p2p::usage_fee(&v, units) as f64 / 1e8,
                units as f64 / 1000.0
            );
            println!(
                "give it to the seller; once they run `p2p-accept`, the vault is yours (tx {})",
                tx.id()
            );
        }
        Some("p2p-accept") => {
            // seller: check the buyer's proposal against your offer, sign, and submit
            let t = fs::read_to_string(o.args.get(1).map(String::as_str).unwrap_or(PROPOSAL_FILE))
                .unwrap_or_else(|_| die("p2p-accept <proposal file>"));
            let f: Vec<&str> = t.split_whitespace().collect();
            let to: [u8; 32] = f
                .first()
                .and_then(|x| hex::decode(x).ok())
                .and_then(|b| b.try_into().ok())
                .unwrap_or_else(|| die("proposal file is damaged"));
            let units: i64 = f
                .get(1)
                .and_then(|x| x.parse().ok())
                .unwrap_or_else(|| die("proposal file is damaged"));
            let (tx, e): (Transaction, Vec<UtxoEntry>) = f
                .get(2)
                .and_then(|x| hex::decode(x).ok())
                .and_then(|b| borsh::from_slice(&b).ok())
                .unwrap_or_else(|| die("proposal file is damaged"));
            let k = load_key();
            let (v, u) = load_p2p();
            if tx.inputs.first().map(|i| i.previous_outpoint) != Some(u.0) {
                die("this proposal is not for your current vault");
            }
            let min_price: u64 = need("sell_price")
                .parse()
                .unwrap_or_else(|_| die("run `p2p-sell` first"));
            let max_units: i64 = need("sell_units")
                .parse()
                .unwrap_or_else(|_| die("run `p2p-sell` first"));
            let signed = cov::trade_accept(&k, &v, tx, e, to, units, min_price, max_units)
                .unwrap_or_else(|e| die(&e));
            let c = connect(&o).await;
            let id = c
                .submit_transaction(RpcTransaction::from(&signed), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            if units < v.units {
                save_p2p(
                    &v.part(v.units - units, v.holder_key),
                    id,
                    1,
                    signed.outputs[1].value,
                );
            } else {
                state_set(&[("p2p_tx", String::new())]);
            }
            state_set(&[("sell_units", String::new()), ("sell_price", String::new())]);
            println!(
                "sold {:.3} M-watt for {:.4} KAS - tx {id}",
                units as f64 / 1000.0,
                min_price as f64 / 1e8
            );
        }
        Some("p2p-mutual") => {
            // holder and miner agree a split at a KAS price; no committee (testnet: you are both)
            let usage = "p2p-mutual <kas_usd>";
            let price = kas_price(&o, 1, usage);
            let k = load_key();
            let (v, u) = load_p2p();
            let tx = cov::build_p2p_mutual(&k, &k, &v, &u, price).unwrap_or_else(|e| die(&e));
            let c = connect(&o).await;
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            state_set(&[("p2p_tx", String::new())]);
            println!(
                "closed by mutual agreement - holder {:.4} KAS - tx {id}",
                tx.outputs[0].value as f64 / 1e8
            );
        }
        Some("book-serve") => {
            let port: u16 = o.args.get(1).and_then(|x| x.parse().ok()).unwrap_or(8170);
            book_serve(&o, port).await
        }
        Some("book") => {
            // show the live listings, cheapest first (each re-checked on chain here)
            let url = o
                .args
                .get(1)
                .cloned()
                .unwrap_or_else(|| die("book <order book url>"));
            let text = tokio::task::spawn_blocking(move || book_get(&url))
                .await
                .unwrap_or_default();
            let c = connect(&o).await;
            for (ask, line) in bots::sort_book(&text) {
                if listing_is_live(&c, &o, &line).await {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    let units: f64 = f[4].parse().unwrap_or(0.0);
                    println!(
                        "{:>8.4} KAS per M-watt  {:>8.3} M-watt  vault {}:{}",
                        ask as f64 / 1e8,
                        units / 1000.0,
                        &f[0][..12],
                        f[1]
                    );
                }
            }
        }
        Some("book-post") => {
            // post this folder's listing to an order book
            let url = o
                .args
                .get(1)
                .cloned()
                .unwrap_or_else(|| die("book-post <order book url>"));
            let line = fs::read_to_string(LISTING_FILE)
                .unwrap_or_else(|_| die("no listing here - run `p2p-list` first"));
            let r = tokio::task::spawn_blocking(move || {
                ureq::post(&format!("{}/list", url.trim_end_matches('/')))
                    .send_string(line.trim())
                    .ok()
                    .and_then(|r| r.into_string().ok())
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| die("cannot reach the order book"));
            print!("{r}");
        }
        Some("book-take") => {
            // buy from the cheapest live listing in an order book
            let usage = "book-take <order book url> <mwatt>";
            let url = o.args.get(1).cloned().unwrap_or_else(|| die(usage));
            let units = (f64_arg(&o, 2, usage) * 1000.0).round() as i64;
            let text = tokio::task::spawn_blocking(move || book_get(&url))
                .await
                .unwrap_or_default();
            let c = connect(&o).await;
            let mut pick = None;
            for (_, line) in bots::sort_book(&text) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f[4].parse::<i64>().unwrap_or(0) >= units && listing_is_live(&c, &o, &line).await
                {
                    pick = Some(line);
                    break;
                }
            }
            let line = pick.unwrap_or_else(|| die("no live listing has that many M-watt"));
            fs::write(LISTING_FILE, line + "\n").unwrap_or_else(|e| die(&format!("{e}")));
            println!("cheapest live listing saved to {LISTING_FILE}; now run `p2p-take {LISTING_FILE} {}`", units as f64 / 1000.0);
        }
        Some("p2p-vaults") => {
            // every vault this folder holds or backs, still live on chain, with one total
            let k = load_key();
            let c = connect(&o).await;
            let me = cov::xonly(&k);
            let (mut held, mut n) = (0i64, 0);
            for (i, (v, u)) in wallet_live(&c, &o).await.iter().enumerate() {
                let role = if v.holder_key == me {
                    "held"
                } else if v.miner_key == me {
                    "backed"
                } else {
                    "other"
                };
                if v.holder_key == me {
                    held += v.units;
                    n += 1;
                }
                let ask = if v.ask > 0 {
                    format!("  listed at {:.4} KAS", v.ask as f64 / 1e8)
                } else {
                    String::new()
                };
                println!(
                    "{i:>2}  {role:6}  {:>9.3} M-watt  {:>10.4} KAS  ends DAA {}  {}:{}{ask}",
                    v.units as f64 / 1000.0,
                    u.1.amount as f64 / 1e8,
                    v.ends_at,
                    &u.0.transaction_id.to_string()[..12],
                    u.0.index
                );
            }
            println!(
                "total held: {:.3} M-watt in {n} vaults",
                held as f64 / 1000.0
            );
        }
        Some("p2p-use") => {
            // make vault <n> (from p2p-vaults) the active one for send, list, settle
            let i: usize = o
                .args
                .get(1)
                .and_then(|x| x.parse().ok())
                .unwrap_or_else(|| die("p2p-use <n from p2p-vaults>"));
            let c = connect(&o).await;
            let live = wallet_live(&c, &o).await;
            let (v, u) = live
                .get(i)
                .unwrap_or_else(|| die("no vault with that number"));
            write_active(v, u.0.transaction_id, u.0.index, u.1.amount);
            println!(
                "active vault: {:.3} M-watt {}:{}",
                v.units as f64 / 1000.0,
                u.0.transaction_id,
                u.0.index
            );
        }
        Some("p2p-list") | Some("p2p-unlist") => {
            // holder: put the vault up for sale on chain at a price per M-watt (or take it down)
            let ask = if o.args[0] == "p2p-unlist" {
                0
            } else {
                (f64_arg(&o, 1, "p2p-list <kas per M-watt>") * SOMPI as f64).round() as i64
            };
            let k = load_key();
            let (v, u) = load_p2p();
            let c = connect(&o).await;
            let coins = utxos_of(&c, &address_of(&k)).await;
            let (tx, _, next) =
                cov::build_p2p_list(&k, &v, &u, ask, &coins).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            save_p2p(&next, id, 0, tx.outputs[0].value);
            if ask > 0 {
                fs::write(LISTING_FILE, vault_file(id, 0, tx.outputs[0].value, &next))
                    .unwrap_or_else(|e| die(&format!("{e}")));
                println!(
                    "listed {:.3} M-watt at {:.4} KAS each - tx {id}\nbuyers take it with `mwatt-net p2p-take {LISTING_FILE} <mwatt>` (no signature from you needed)",
                    v.units as f64 / 1000.0,
                    ask as f64 / 1e8
                );
            } else {
                println!("unlisted - tx {id}");
            }
        }
        Some("p2p-take") => {
            // anyone: buy part or all of a listed vault; the seller is paid by the covenant's rules
            let usage = "p2p-take <listing file> <mwatt>";
            let path = o.args.get(1).cloned().unwrap_or_else(|| die(usage));
            let units = (f64_arg(&o, 2, usage) * 1000.0).round() as i64;
            let (v, u) = read_vault_file(&path);
            let k = load_key();
            let c = connect(&o).await;
            let coins = utxos_of(&c, &address_of(&k)).await;
            let fb = find_feebox(&c, &o, &v.miner_key).await;
            let (tx, _, theirs, rest) =
                cov::build_p2p_take(&k, &v, &u, units, &coins, &fb).unwrap_or_else(|e| die(&e));
            let id = c
                .submit_transaction(RpcTransaction::from(&tx), false)
                .await
                .unwrap_or_else(|e| die(&format!("node refused: {e}")));
            save_p2p(&theirs, id, 0, tx.outputs[0].value);
            let receipt = match &rest {
                Some(r) => vault_file(id, 1, tx.outputs[1].value, r),
                None => format!("{} sold-out\n", hex::encode(id.as_bytes())),
            };
            fs::write("mwatt-take-receipt.txt", receipt).unwrap_or_else(|e| die(&format!("{e}")));
            println!(
                "bought {:.3} M-watt for {:.4} KAS (+ usage fee {:.6}) - tx {id}\ngive mwatt-take-receipt.txt to the seller (`p2p-receive` it) so their folder follows what is left",
                units as f64 / 1000.0,
                mwatt_covenant::p2p::take_price(v.ask, units) as f64 / 1e8,
                mwatt_covenant::p2p::usage_fee(&v, units) as f64 / 1e8
            );
        }
        Some("p2p-receive") => {
            // load a vault file into this folder: a vault sent to you, or what is left of your listing
            let path = o
                .args
                .get(1)
                .cloned()
                .unwrap_or_else(|| die("p2p-receive <file>"));
            if fs::read_to_string(&path)
                .unwrap_or_default()
                .contains("sold-out")
            {
                state_set(&[("p2p_tx", String::new())]);
                println!("your listing sold out - no vault left in this folder");
                return;
            }
            let (v, u) = read_vault_file(&path);
            let k = load_key();
            if v.holder_key != cov::xonly(&k) {
                die("that vault is not held by this folder's key");
            }
            save_p2p(&v, u.0.transaction_id, u.0.index, u.1.amount);
            println!(
                "loaded {:.3} M-watt vault {}:{}",
                v.units as f64 / 1000.0,
                u.0.transaction_id,
                u.0.index
            );
        }
        Some("p2p-settle") | Some("p2p-close") | Some("p2p-challenge") | Some("p2p-finalize") => {
            // testnet: you run the whole registry, so all 64 nodes sign here at the price you give;
            // the prices are collected into the vault 13 per transaction, then the step runs
            let cmd = o.args[0].clone();
            let usage = "p2p-settle|p2p-close|p2p-challenge|p2p-finalize <kas_usd>";
            let price = kas_price(&o, 1, usage);
            let k = load_key();
            let (v, _) = load_p2p();
            let reg = load_committee();
            let keys: Vec<[u8; 32]> = reg.iter().map(cov::xonly).collect();
            let c = connect(&o).await;
            let now = daa_now(&c).await;
            let round = now / ROUND_DAA * ROUND_DAA - ROUND_DAA;
            let act = match cmd.as_str() {
                "p2p-settle" => bots::Action::Settle,
                "p2p-close" => bots::Action::Close(round),
                "p2p-challenge" => bots::Action::Challenge(round),
                _ => bots::Action::Finalize,
            };
            let r = match act {
                bots::Action::Settle => v.ends_at,
                bots::Action::Close(r) | bots::Action::Challenge(r) => r,
                _ => v.close_round + mwatt_covenant::p2p::CHALLENGE_WINDOW,
            };
            let reports = cov::committee_reports(&reg, r, price, REGISTRY);
            match p2p_act(&c, &k, act, &reports, &keys).await {
                Ok(m) => println!("{m}"),
                Err(e) => die(&e),
            }
        }
        Some("budgets") => {
            println!("Compute budget declared per covenant input = 2 + 10 x signatures checked");
            println!(
                "(each signature check ~{} script units; everything else < 10,000):",
                mwatt_covenant::exec::UNITS_PER_SIGNATURE
            );
            for (what, sigs) in [
                ("pool swap / add (pool + pool's M-watt)", 0),
                ("M-watt transfer or burn (owner signs)", 1),
                ("pool receipt (owner signs)", 1),
                ("beacon use", 0),
                ("vault / beacon update, 2 oracle signatures", 2),
                ("vault / beacon update, 3 of 5 oracles", 3),
            ] {
                println!("  {what:<44} {}", 2 + 10 * sigs);
            }
        }
        _ => {
            println!("mwatt-net - M-watt testnet tool (TESTNET ONLY)\n");
            println!("  keygen | address | status | balance | send <address> <kas> | budgets");
            println!("  oracles-keygen | beacon-create <kas_usd> | beacon-update <kas_usd> | beacon-show");
            println!("  offer-create | offer-quote | offer-withdraw | mint-offer | nodebox-create | feebox-create | mint <mwatt> <kwh_usd> <kas_usd> | transfer <kaspatest:address> <mwatt> | redeem <kas_usd>");
            println!("  pool-create <mwatt> <kas> | buy <kas> | sell");
            println!("  options: --public (use a community testnet node) | --rpc ws://127.0.0.1:17210   --net 10|12   --fee <sompi>   --term <minutes> (mint; default 1440)   --term-fee <percent> (mint; default 0.3)");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
    use kaspa_consensus_core::tx::PopulatedTransaction;
    use kaspa_hashes::Hash;
    use kaspa_txscript::{caches::Cache, EngineCtx, TxScriptEngine};

    /// A signed send passes rusty-kaspa's script engine for every input.
    #[test]
    fn send_is_signed_correctly() {
        let k = Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[7u8; 32]).unwrap(),
        );
        let me = pay_to_address_script(&address_of(&k));
        let utxos = vec![
            (
                TransactionOutpoint::new(Hash::from_bytes([1; 32]), 0),
                UtxoEntry::new(3 * SOMPI, me.clone(), 10, false, None),
            ),
            (
                TransactionOutpoint::new(Hash::from_bytes([2; 32]), 1),
                UtxoEntry::new(2 * SOMPI, me.clone(), 10, false, None),
            ),
        ];
        let to = Address::new(Prefix::Testnet, Version::PubKey, &[9u8; 32]);
        let tx = build_send(&k, &utxos, &to, 4 * SOMPI, 0).unwrap();
        assert_eq!(tx.outputs[0].value, 4 * SOMPI);
        let fee = 5 * SOMPI - tx.outputs.iter().map(|o| o.value).sum::<u64>();
        assert!(fee > 100_000 && fee < 10_000_000, "fee {fee}");
        let entries: Vec<UtxoEntry> = utxos.iter().map(|u| u.1.clone()).collect();
        let ptx = PopulatedTransaction::new(&tx, entries.clone());
        for i in 0..tx.inputs.len() {
            let cache = Cache::new(10);
            let reused = SigHashReusedValuesUnsync::new();
            TxScriptEngine::from_transaction_input(
                &ptx,
                &tx.inputs[i],
                i,
                &entries[i],
                EngineCtx::new(&cache).with_reused(&reused),
                Default::default(),
            )
            .execute()
            .unwrap();
        }
    }

    #[test]
    fn refuses_to_overspend() {
        let k = Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[7u8; 32]).unwrap(),
        );
        let me = pay_to_address_script(&address_of(&k));
        let utxos = vec![(
            TransactionOutpoint::new(Hash::from_bytes([1; 32]), 0),
            UtxoEntry::new(SOMPI, me, 10, false, None),
        )];
        let to = Address::new(Prefix::Testnet, Version::PubKey, &[9u8; 32]);
        assert!(build_send(&k, &utxos, &to, SOMPI, 20_000).is_err());
    }
}

#[cfg(test)]
mod mass_tests {
    use super::*;
    use kaspa_hashes::Hash;

    /// Sending a tiny amount is refused locally (KIP-9 storage mass), before reaching the node.
    #[test]
    fn dust_sends_are_refused() {
        let k = Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[7u8; 32]).unwrap(),
        );
        let me = pay_to_address_script(&address_of(&k));
        let utxos = vec![(
            TransactionOutpoint::new(Hash::from_bytes([1; 32]), 0),
            UtxoEntry::new(10 * SOMPI, me, 10, false, None),
        )];
        let to = Address::new(Prefix::Testnet, Version::PubKey, &[9u8; 32]);
        assert!(build_send(&k, &utxos, &to, 1_000, 0).is_err());
        assert!(build_send(&k, &utxos, &to, 2 * SOMPI, 0).is_ok());
    }
}

#[cfg(test)]
mod wallet_tests {
    use super::*;

    #[test]
    fn a_wallet_line_round_trips_with_its_tally_and_ask() {
        let v = mwatt_covenant::p2p::P2pVault {
            units: 250_000,
            kwh_micro_usd: 45_000,
            ends_at: 900_000,
            opened_at: 36_000,
            fee_per_transfer: 5_500_000,
            holder_key: [1; 32],
            miner_key: [2; 32],
            committee_hash: [3; 32],
            ask: 30_000_000,
            tally_round: 900_000,
            tally: vec![(4, 4_000_000_000), (9, 4_100_000_000)],
            ..Default::default()
        };
        let id = kaspa_hashes::Hash::from_bytes([7; 32]);
        let line = wallet_line(&v, id, 1, 782_000_000);
        let (back, u) = wallet_parse(&line).unwrap();
        assert_eq!(back, v);
        assert_eq!((u.0.index, u.1.amount), (1, 782_000_000));
        assert_eq!(u.1.script_public_key, mwatt_covenant::p2p::p2p_spk(&v));
        let empty = mwatt_covenant::p2p::P2pVault {
            tally: vec![],
            tally_round: 0,
            ask: 0,
            ..v
        };
        assert_eq!(
            wallet_parse(&wallet_line(&empty, id, 0, 1)).unwrap().0,
            empty
        );
        assert!(wallet_parse("junk line").is_none());
    }
}
