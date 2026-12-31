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
//!
//! Options: --rpc ws://127.0.0.1:17210 (your node's wRPC Borsh port), --net 10 | 12 (testnet).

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
const SOMPI: u64 = 100_000_000;

struct Opts {
    rpc: String,
    net: u32,
    fee: u64,
    args: Vec<String>,
}

fn opts() -> Opts {
    let mut o = Opts {
        rpc: "ws://127.0.0.1:17210".into(),
        net: 10,
        fee: 20_000,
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

fn address_of(k: &Keypair) -> Address {
    Address::new(
        Prefix::Testnet,
        Version::PubKey,
        &k.x_only_public_key().0.serialize(),
    )
}

async fn connect(o: &Opts) -> KaspaRpcClient {
    let net = NetworkId::with_suffix(NetworkType::Testnet, o.net);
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
        die(&format!("cannot reach your node at {} ({e}). Is kaspad running with --testnet --netsuffix={} --utxoindex --rpclisten-borsh=127.0.0.1:17210 ?", o.rpc, o.net))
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

/// Fee for a transaction at the minimum rate (1 sompi per gram of its heaviest mass), plus 10%.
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
    Ok(mass + mass / 10)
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
            println!("  options: --rpc ws://127.0.0.1:17210   --net 10|12   --fee <sompi>");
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
        assert!(fee > 1_000 && fee < 100_000, "fee {fee}");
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
