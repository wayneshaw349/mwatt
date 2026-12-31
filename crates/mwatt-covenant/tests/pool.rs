//! The M-watt pool covenant: swaps checked by rusty-kaspa's script engine.

use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::tx::{
    CovenantBinding, MutableTransaction, PopulatedTransaction, ScriptPublicKey, Transaction,
    TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
};
use kaspa_hashes::Hash;
use kaspa_txscript::caches::Cache;
use kaspa_txscript::covenants::CovenantsContext;
use kaspa_txscript::{pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine};
use mwatt_covenant::pool::*;
use mwatt_covenant::token::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const T_ID: [u8; 32] = [7u8; 32];
const P_ID: [u8; 32] = [5u8; 32];
const KAS: i64 = 100_000_000;

fn trader() -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[2u8; 32]).unwrap(),
    )
}
fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}
fn plain(tag: u8) -> ScriptPublicKey {
    let mut s = vec![0x20];
    s.extend([tag; 32]);
    s.push(0xac);
    ScriptPublicKey::from_vec(0, s)
}
fn bind(mut o: TransactionOutput, auth: u16, id: [u8; 32]) -> TransactionOutput {
    o.covenant = Some(CovenantBinding::new(auth, Hash::from_bytes(id)));
    o
}

/// Pool holds `x` sompi and `y` M-watt (thousandths). `trade` describes the swap.
enum Trade {
    /// Trader pays `dx` sompi, takes `dy` M-watt.
    Buy { dx: i64, dy: i64 },
    /// Trader pays `dy` M-watt, takes `dx` sompi.
    Sell { dy: i64, dx: i64 },
}

fn swap(
    x: i64,
    y: i64,
    trade: Trade,
    pool_out_spk: Option<ScriptPublicKey>,
    claim_owner: Option<[u8; 32]>,
    n_override: Option<i64>,
) -> Result<(), String> {
    let tlen = redeem_len();
    let pool_redeem = pool_script(&T_ID, tlen, 1_000_000);
    let pspk = pool_spk(&T_ID, tlen, 1_000_000);
    let t = trader();
    let (x_new, y_new, trader_token_in, out1) = match trade {
        Trade::Buy { dx, dy } => {
            let o1 = bind(
                TransactionOutput::new(500, token_spk(&xonly(&t), dy, KIND_KEY)),
                1,
                T_ID,
            );
            (x + dx, y - dy, None, o1)
        }
        Trade::Sell { dy, dx } => (
            x - dx,
            y + dy,
            Some(dy),
            TransactionOutput::new(dx as u64, plain(0xAA)),
        ),
    };
    let mut utxos = vec![
        UtxoEntry::new(
            x as u64,
            pspk.clone(),
            0,
            false,
            Some(Hash::from_bytes(P_ID)),
        ),
        UtxoEntry::new(
            500,
            token_spk(&P_ID, y, KIND_COVENANT),
            0,
            false,
            Some(Hash::from_bytes(T_ID)),
        ),
    ];
    match trader_token_in {
        Some(dy) => utxos.push(UtxoEntry::new(
            500,
            token_spk(&xonly(&t), dy, KIND_KEY),
            0,
            false,
            Some(Hash::from_bytes(T_ID)),
        )),
        None => utxos.push(UtxoEntry::new(
            (x_new - x + KAS) as u64,
            plain(0xDD),
            0,
            false,
            None,
        )),
    }
    let outputs = vec![
        bind(
            TransactionOutput::new(500, token_spk(&P_ID, y_new, KIND_COVENANT)),
            1,
            T_ID,
        ),
        out1,
        bind(
            TransactionOutput::new(x_new as u64, pool_out_spk.unwrap_or(pspk)),
            0,
            P_ID,
        ),
    ];
    let owner_a = claim_owner.unwrap_or(P_ID);
    let b_claim = match trade {
        Trade::Buy { dy, .. } => Some((xonly(&t), dy)),
        Trade::Sell { .. } => None,
    };
    let pushes = |sig: &[u8]| {
        let b = b_claim.as_ref().map(|(o, u)| (o, *u, KIND_KEY));
        let mut p = transfer_pushes(sig, (&owner_a, y_new, KIND_COVENANT), b);
        if let Some(n) = n_override {
            // Replace the trailing n push (one opcode byte).
            p.pop();
            p.push(if n == 0 { 0x00 } else { 0x50 + n as u8 });
        }
        p
    };
    let n = utxos.len();
    let mut inputs: Vec<TransactionInput> = (0..n)
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i as u32),
                vec![],
                0,
                1,
            )
        })
        .collect();
    inputs[0].signature_script =
        pay_to_script_hash_signature_script(pool_redeem, swap_pushes()).unwrap();
    inputs[1].signature_script =
        pay_to_script_hash_signature_script(token_redeem(&P_ID, y, KIND_COVENANT), pushes(&[]))
            .unwrap();
    if let Some(dy) = trader_token_in {
        let tx0 = Transaction::new(
            1,
            inputs.clone(),
            outputs.clone(),
            0,
            Default::default(),
            0,
            vec![],
        );
        let mtx = MutableTransaction::with_entries(tx0, utxos.clone());
        let reused = SigHashReusedValuesUnsync::new();
        let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), 2, SIG_HASH_ALL, &reused);
        let mut s = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), &t)
            .serialize()
            .to_vec();
        s.push(SIG_HASH_ALL.to_u8());
        inputs[2].signature_script =
            pay_to_script_hash_signature_script(token_redeem(&xonly(&t), dy, KIND_KEY), pushes(&s))
                .unwrap();
    }
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    let run_inputs = if trader_token_in.is_some() { 3 } else { 2 };
    for i in 0..run_inputs {
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&cov);
        {
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &ptx,
                &inputs[i],
                i,
                &utxos[i],
                ctx,
                Default::default(),
                mwatt_covenant::exec::limit(&inputs[i]),
            );
            let r = vm.execute();
            mwatt_covenant::exec::record(i, vm.used_script_units().0);
            r
        }
        .map_err(|e| format!("input {i}: {e}"))?;
    }
    Ok(())
}

// Pool: 1,000 KAS and 450 M-watt (450,000 thousandths).
const X: i64 = 1_000 * KAS;
const Y: i64 = 450_000;

#[test]
fn buy_m_watt_with_kas() {
    let dx = 100 * KAS;
    let dy = max_mwatt_out(X, Y, dx);
    assert!(
        dy > 40_000 && dy < 41_000,
        "100 KAS buys {} M-watt",
        dy as f64 / 1000.0
    );
    assert_eq!(swap(X, Y, Trade::Buy { dx, dy }, None, None, None), Ok(()));
    // One thousandth more than the curve allows is refused.
    assert!(swap(X, Y, Trade::Buy { dx, dy: dy + 1 }, None, None, None).is_err());
}

#[test]
fn sell_m_watt_for_kas() {
    let dy = 40_000; // 40 M-watt
    let dx = max_kas_out(X, Y, dy);
    assert!(
        dx > 81 * KAS && dx < 82 * KAS,
        "40 M-watt sells for {} KAS",
        dx as f64 / 1e8
    );
    assert_eq!(swap(X, Y, Trade::Sell { dy, dx }, None, None, None), Ok(()));
    // Taking 1 KAS more than the curve allows is refused.
    assert!(swap(X, Y, Trade::Sell { dy, dx: dx + KAS }, None, None, None).is_err());
}

#[test]
fn the_fee_stays_in_the_pool() {
    // Buying then immediately selling back loses about 0.6% to the pool.
    let dx = 100 * KAS;
    let dy = max_mwatt_out(X, Y, dx);
    let back = max_kas_out(X + dx, Y - dy, dy);
    assert!(
        back < dx && back > dx * 99 / 100,
        "round trip returns {} of 100 KAS",
        back as f64 / 1e8
    );
}

#[test]
fn pool_cannot_be_redirected() {
    let dx = 100 * KAS;
    let dy = max_mwatt_out(X, Y, dx);
    // The pool's KAS sent to a different script instead of the pool.
    assert!(swap(X, Y, Trade::Buy { dx, dy }, Some(plain(0xCC)), None, None).is_err());
}

#[test]
fn pool_m_watt_cannot_be_given_away_or_burned() {
    let dx = 100 * KAS;
    let dy = max_mwatt_out(X, Y, dx);
    // Claiming output 0 belongs to someone else.
    assert!(swap(
        X,
        Y,
        Trade::Buy { dx, dy },
        None,
        Some(xonly(&trader())),
        None
    )
    .is_err());
    // Burning the pool's units (n = 0).
    assert!(swap(X, Y, Trade::Buy { dx, dy }, None, None, Some(0)).is_err());
}

#[test]
fn free_m_watt_is_refused() {
    // Taking M-watt without paying any KAS.
    assert!(swap(X, Y, Trade::Buy { dx: 0, dy: 1_000 }, None, None, None).is_err());
}
