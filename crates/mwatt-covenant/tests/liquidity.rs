//! Pool v2: adding and removing liquidity with receipts.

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
const X: i64 = 1_000 * KAS;
const Y: i64 = 450_000;
const O: i64 = 1_000_000;

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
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
fn cov(id: [u8; 32]) -> Option<Hash> {
    Some(Hash::from_bytes(id))
}

/// One input to build: utxo, redeem script, pushes (a closure of the signature if `signer`).
struct In {
    utxo: UtxoEntry,
    redeem: Vec<u8>,
    pushes: Box<dyn Fn(&[u8]) -> Vec<u8>>,
    signer: Option<Keypair>,
}

fn run(ins: Vec<In>, outputs: Vec<TransactionOutput>) -> Result<(), String> {
    let utxos: Vec<UtxoEntry> = ins.iter().map(|i| i.utxo.clone()).collect();
    let mut inputs: Vec<TransactionInput> = (0..ins.len())
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i as u32),
                vec![],
                0,
                1,
            )
        })
        .collect();
    for (k, i) in ins.iter().enumerate() {
        if i.signer.is_none() && !i.redeem.is_empty() {
            inputs[k].signature_script =
                pay_to_script_hash_signature_script(i.redeem.clone(), (i.pushes)(&[])).unwrap();
        }
    }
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
    for (k, i) in ins.iter().enumerate() {
        if let Some(kp) = &i.signer {
            let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), k, SIG_HASH_ALL, &reused);
            let mut s = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), kp)
                .serialize()
                .to_vec();
            s.push(SIG_HASH_ALL.to_u8());
            inputs[k].signature_script =
                pay_to_script_hash_signature_script(i.redeem.clone(), (i.pushes)(&s)).unwrap();
        }
    }
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cc = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    for k in 0..inputs.len() {
        if ins[k].redeem.is_empty() {
            continue; // plain KAS input, not run here
        }
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache)
            .with_reused(&reused)
            .with_covenants_ctx(&cc);
        {
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &ptx,
                &inputs[k],
                k,
                &utxos[k],
                ctx,
                Default::default(),
                mwatt_covenant::exec::limit(&inputs[k]),
            );
            let r = vm.execute();
            mwatt_covenant::exec::record(k, vm.used_script_units().0);
            r
        }
        .map_err(|e| format!("input {k}: {e}"))?;
    }
    Ok(())
}

fn pool_in(o: i64) -> In {
    let tl = redeem_len();
    In {
        utxo: UtxoEntry::new(X as u64, pool_spk(&T_ID, tl, o), 0, false, cov(P_ID)),
        redeem: pool_script(&T_ID, tl, o),
        pushes: Box::new(|_| swap_pushes()),
        signer: None,
    }
}
fn plain_in(amount: i64) -> In {
    In {
        utxo: UtxoEntry::new(amount as u64, plain(0xDD), 0, false, None),
        redeem: vec![],
        pushes: Box::new(|_| vec![]),
        signer: None,
    }
}

/// Add `dx` KAS and `dy` M-watt; claim `m` shares for `owner` (receipt at output 1).
fn add(dx: i64, dy: i64, m: i64, receipt_override: Option<ScriptPublicKey>) -> Result<(), String> {
    add_d(dx, dy, m, receipt_override, 500)
}

fn add_d(
    dx: i64,
    dy: i64,
    m: i64,
    receipt_override: Option<ScriptPublicKey>,
    pool_tok_out: u64,
) -> Result<(), String> {
    let lp = key(3);
    let owner = xonly(&lp);
    let tl = redeem_len();
    let mut pool = pool_in(O);
    pool.pushes = Box::new(move |_| add_pushes(m, &owner));
    let y2 = Y + dy;
    let pool_tok = In {
        utxo: UtxoEntry::new(500, token_spk(&P_ID, Y, KIND_COVENANT), 0, false, cov(T_ID)),
        redeem: token_redeem(&P_ID, Y, KIND_COVENANT),
        pushes: Box::new(move |s| transfer_pushes(s, (&P_ID, y2, KIND_COVENANT), None)),
        signer: None,
    };
    let lp_tok = In {
        utxo: UtxoEntry::new(500, token_spk(&owner, dy, KIND_KEY), 0, false, cov(T_ID)),
        redeem: token_redeem(&owner, dy, KIND_KEY),
        pushes: Box::new(move |s| transfer_pushes(s, (&P_ID, y2, KIND_COVENANT), None)),
        signer: Some(lp),
    };
    let outputs = vec![
        bind(
            TransactionOutput::new(pool_tok_out, token_spk(&P_ID, y2, KIND_COVENANT)),
            1,
            T_ID,
        ),
        bind(
            TransactionOutput::new(500, receipt_override.unwrap_or(receipt_spk(m, &owner))),
            0,
            P_ID,
        ),
        bind(
            TransactionOutput::new((X + dx) as u64, pool_spk(&T_ID, tl, O + m)),
            0,
            P_ID,
        ),
    ];
    run(vec![pool, pool_tok, lp_tok, plain_in(dx + KAS)], outputs)
}

/// Burn a receipt of `b` shares; take `dx` KAS and `dy` M-watt. `signer` signs the receipt.
fn remove(b: i64, dx: i64, dy: i64, signer: Keypair, pool_o_after: i64) -> Result<(), String> {
    let lp = key(3);
    let owner = xonly(&lp);
    let tl = redeem_len();
    let mut pool = pool_in(O);
    pool.pushes = Box::new(|_| remove_pushes());
    let y2 = Y - dy;
    let pool_tok = In {
        utxo: UtxoEntry::new(500, token_spk(&P_ID, Y, KIND_COVENANT), 0, false, cov(T_ID)),
        redeem: token_redeem(&P_ID, Y, KIND_COVENANT),
        pushes: Box::new(move |s| {
            transfer_pushes(s, (&P_ID, y2, KIND_COVENANT), Some((&owner, dy, KIND_KEY)))
        }),
        signer: None,
    };
    let receipt = In {
        utxo: UtxoEntry::new(500, receipt_spk(b, &owner), 0, false, cov(P_ID)),
        redeem: receipt_redeem(b, &owner),
        pushes: Box::new(|s| {
            let mut sb = kaspa_txscript::script_builder::ScriptBuilder::new();
            sb.add_data(s).unwrap();
            sb.drain()
        }),
        signer: Some(signer),
    };
    let outputs = vec![
        bind(
            TransactionOutput::new(500, token_spk(&P_ID, y2, KIND_COVENANT)),
            1,
            T_ID,
        ),
        bind(
            TransactionOutput::new(500, token_spk(&owner, dy, KIND_KEY)),
            1,
            T_ID,
        ),
        bind(
            TransactionOutput::new((X - dx) as u64, pool_spk(&T_ID, tl, pool_o_after)),
            0,
            P_ID,
        ),
        TransactionOutput::new(dx as u64, plain(0xAA)),
    ];
    run(vec![pool, pool_tok, receipt], outputs)
}

#[test]
fn add_liquidity_mints_fair_shares() {
    // Add 10% of each reserve: 100 KAS and 45 M-watt -> 10% more shares.
    let (dx, dy) = (100 * KAS, 45_000);
    let m = shares_for_add(X, Y, O, dx, dy);
    assert_eq!(m, 100_000);
    assert_eq!(add(dx, dy, m, None), Ok(()));
}

#[test]
fn add_cannot_mint_too_many_shares() {
    let (dx, dy) = (100 * KAS, 45_000);
    assert!(add(dx, dy, 100_001, None).is_err());
    // Lopsided deposit: only the smaller side counts.
    let m = shares_for_add(X, Y, O, dx, 4_500);
    assert_eq!(m, 10_000);
    assert!(add(dx, 4_500, 10_001, None).is_err());
    assert_eq!(add(dx, 4_500, m, None), Ok(()));
}

#[test]
fn receipt_must_go_to_the_depositor() {
    let (dx, dy) = (100 * KAS, 45_000);
    let thief = xonly(&key(9));
    assert!(add(dx, dy, 100_000, Some(receipt_spk(100_000, &thief))).is_err());
}

#[test]
fn remove_liquidity_pays_fair_share() {
    // Burn 10% of shares -> take 10% of each reserve.
    let b = 100_000;
    let (dx, dy) = withdraw_for(X, Y, O, b);
    assert_eq!((dx, dy), (100 * KAS, 45_000));
    assert_eq!(remove(b, dx, dy, key(3), O - b), Ok(()));
}

#[test]
fn remove_cannot_take_more_than_its_share() {
    let b = 100_000;
    let (dx, dy) = withdraw_for(X, Y, O, b);
    assert!(remove(b, dx + 1, dy, key(3), O - b).is_err());
    assert!(remove(b, dx, dy + 1, key(3), O - b).is_err());
}

#[test]
fn only_the_owner_can_remove() {
    let b = 100_000;
    let (dx, dy) = withdraw_for(X, Y, O, b);
    assert!(remove(b, dx, dy, key(9), O - b).is_err());
}

#[test]
fn share_count_must_drop_by_the_receipt() {
    let b = 100_000;
    let (dx, dy) = withdraw_for(X, Y, O, b);
    // Pool continues claiming the shares were never burned.
    assert!(remove(b, dx, dy, key(3), O).is_err());
}

#[test]
fn pool_token_dust_cannot_be_skimmed() {
    let (dx, dy) = (100 * KAS, 45_000);
    // The pool's M-watt UTXO held 500 sompi; giving it back only 400 is refused.
    assert!(add_d(dx, dy, 100_000, None, 400).is_err());
    assert_eq!(add_d(dx, dy, 100_000, None, 500), Ok(()));
}
