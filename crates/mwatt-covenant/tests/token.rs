//! M-watt token v2 (KIP-20 covenant ids) on rusty-kaspa's script engine.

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
use kaspa_txscript::{
    pay_to_script_hash_script, pay_to_script_hash_signature_script, EngineCtx, TxScriptEngine,
};
use mwatt_covenant::token::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};

const MWATT_ID: [u8; 32] = [7u8; 32];
const POOL_ID: [u8; 32] = [5u8; 32];

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}
fn xonly(k: &Keypair) -> [u8; 32] {
    k.x_only_public_key().0.serialize()
}

/// A token input: owner, units, kind, and who signs it (None for covenant-owned).
struct In<'a> {
    owner: [u8; 32],
    units: i64,
    kind: i64,
    signer: Option<&'a Keypair>,
}
fn key_in(k: &Keypair, units: i64) -> In<'_> {
    In {
        owner: xonly(k),
        units,
        kind: KIND_KEY,
        signer: Some(k),
    }
}

struct Out {
    owner: [u8; 32],
    units: i64,
    kind: i64,
    id: [u8; 32],
}
fn out(owner: [u8; 32], units: i64) -> Out {
    Out {
        owner,
        units,
        kind: KIND_KEY,
        id: MWATT_ID,
    }
}

/// Spend `ins` (all M-watt) plus optional extra non-token inputs into `outs`; run every token
/// input's script. `claims` are which outputs the signature scripts describe.
fn run(
    ins: &[In],
    extra_inputs: &[(ScriptPublicKey, Option<[u8; 32]>)],
    outs: &[Out],
    claims: (usize, Option<usize>),
) -> Result<(), String> {
    let mut utxos: Vec<UtxoEntry> = ins
        .iter()
        .map(|i| {
            UtxoEntry::new(
                1000,
                token_spk(&i.owner, i.units, i.kind),
                0,
                false,
                Some(Hash::from_bytes(MWATT_ID)),
            )
        })
        .collect();
    for (spk, id) in extra_inputs {
        utxos.push(UtxoEntry::new(
            5000,
            spk.clone(),
            0,
            false,
            id.map(Hash::from_bytes),
        ));
    }
    let outputs: Vec<TransactionOutput> = outs
        .iter()
        .map(|o| {
            let mut t = TransactionOutput::new(400, token_spk(&o.owner, o.units, o.kind));
            t.covenant = Some(CovenantBinding::new(0, Hash::from_bytes(o.id)));
            t
        })
        .collect();
    let a = &outs[claims.0];
    let b = claims
        .1
        .map(|i| (&outs[i].owner, outs[i].units, outs[i].kind));
    let n_in = utxos.len();
    let blank: Vec<TransactionInput> = (0..n_in)
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(Default::default(), i as u32),
                vec![],
                0,
                1,
            )
        })
        .collect();
    let tx0 = Transaction::new(
        1,
        blank.clone(),
        outputs.clone(),
        0,
        Default::default(),
        0,
        vec![],
    );
    let mtx = MutableTransaction::with_entries(tx0, utxos.clone());
    let reused = SigHashReusedValuesUnsync::new();
    let mut inputs = blank;
    for (i, t) in ins.iter().enumerate() {
        let sig = match t.signer {
            Some(k) => {
                let h = calc_schnorr_signature_hash(&mtx.as_verifiable(), i, SIG_HASH_ALL, &reused);
                let mut s = Secp256k1::new()
                    .sign_schnorr_no_aux_rand(&Message::from_digest(h.as_bytes()), k)
                    .serialize()
                    .to_vec();
                s.push(SIG_HASH_ALL.to_u8());
                s
            }
            None => vec![],
        };
        let redeem = token_redeem(&t.owner, t.units, t.kind);
        inputs[i].signature_script = pay_to_script_hash_signature_script(
            redeem,
            transfer_pushes(&sig, (&a.owner, a.units, a.kind), b),
        )
        .unwrap();
    }
    let tx = Transaction::new(1, inputs.clone(), outputs, 0, Default::default(), 0, vec![]);
    let ptx = PopulatedTransaction::new(&tx, utxos.clone());
    let cov = CovenantsContext::from_tx(&ptx).map_err(|e| e.to_string())?;
    for i in 0..ins.len() {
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

#[test]
fn send_with_change_conserves_units() {
    let (alice, bob) = (key(1), key(2));
    assert_eq!(
        run(
            &[key_in(&alice, 100)],
            &[],
            &[out(xonly(&bob), 30), out(xonly(&alice), 70)],
            (0, Some(1))
        ),
        Ok(())
    );
}

#[test]
fn send_everything_to_one_person() {
    let (alice, bob) = (key(1), key(2));
    assert_eq!(
        run(
            &[key_in(&alice, 100)],
            &[],
            &[out(xonly(&bob), 100)],
            (0, None)
        ),
        Ok(())
    );
}

#[test]
fn merge_three_inputs_from_two_owners() {
    let (alice, bob, carol) = (key(1), key(2), key(3));
    let ins = [key_in(&alice, 40), key_in(&bob, 25), key_in(&alice, 35)];
    assert_eq!(
        run(&ins, &[], &[out(xonly(&carol), 100)], (0, None)),
        Ok(())
    );
    // Merging but claiming one unit more than the inputs hold is refused.
    assert!(run(&ins, &[], &[out(xonly(&carol), 101)], (0, None)).is_err());
}

#[test]
fn cannot_create_units_out_of_thin_air() {
    let (alice, bob) = (key(1), key(2));
    assert!(run(
        &[key_in(&alice, 100)],
        &[],
        &[out(xonly(&bob), 60), out(xonly(&alice), 70)],
        (0, Some(1))
    )
    .is_err());
}

#[test]
fn only_the_owner_can_send() {
    let (alice, bob, mallory) = (key(1), key(2), key(3));
    let stolen = In {
        owner: xonly(&alice),
        units: 100,
        kind: KIND_KEY,
        signer: Some(&mallory),
    };
    assert!(run(&[stolen], &[], &[out(xonly(&bob), 100)], (0, None)).is_err());
    // In a merge, every input needs its own owner's signature.
    let ins = [
        key_in(&bob, 10),
        In {
            owner: xonly(&alice),
            units: 90,
            kind: KIND_KEY,
            signer: Some(&bob),
        },
    ];
    assert!(run(&ins, &[], &[out(xonly(&bob), 100)], (0, None)).is_err());
}

#[test]
fn no_extra_hidden_m_watt_outputs() {
    let (alice, bob, mallory) = (key(1), key(2), key(3));
    assert!(run(
        &[key_in(&alice, 100)],
        &[],
        &[out(xonly(&bob), 100), out(xonly(&mallory), 50)],
        (0, None)
    )
    .is_err());
}

#[test]
fn zero_unit_outputs_are_refused() {
    let (alice, bob) = (key(1), key(2));
    assert!(run(
        &[key_in(&alice, 100)],
        &[],
        &[out(xonly(&bob), 100), out(xonly(&alice), 0)],
        (0, Some(1))
    )
    .is_err());
}

#[test]
fn pool_owned_tokens_need_the_pool_in_the_transaction() {
    let bob = key(2);
    let pool_input = (pay_to_script_hash_script(&[0x51]), Some(POOL_ID));
    let to_bob_and_back = [
        out(xonly(&bob), 40),
        Out {
            owner: POOL_ID,
            units: 460,
            kind: KIND_COVENANT,
            id: MWATT_ID,
        },
    ];
    // A pool covenant input is present: the pool's tokens may move (the pool's own rules decide how).
    let pool_tokens = In {
        owner: POOL_ID,
        units: 500,
        kind: KIND_COVENANT,
        signer: None,
    };
    assert_eq!(
        run(
            &[pool_tokens],
            &[pool_input.clone()],
            &to_bob_and_back,
            (0, Some(1))
        ),
        Ok(())
    );
    // Without the pool's input, nobody can touch the pool's tokens.
    let pool_tokens = In {
        owner: POOL_ID,
        units: 500,
        kind: KIND_COVENANT,
        signer: None,
    };
    assert!(run(&[pool_tokens], &[], &to_bob_and_back, (0, Some(1))).is_err());
}

#[test]
fn user_and_pool_tokens_can_merge_in_one_swap() {
    let bob = key(2);
    // Bob sells 40 M-watt to the pool: his 40 and the pool's 500 merge into the pool's new 540.
    let ins = [
        key_in(&bob, 40),
        In {
            owner: POOL_ID,
            units: 500,
            kind: KIND_COVENANT,
            signer: None,
        },
    ];
    let pool_input = (pay_to_script_hash_script(&[0x51]), Some(POOL_ID));
    let outs = [Out {
        owner: POOL_ID,
        units: 540,
        kind: KIND_COVENANT,
        id: MWATT_ID,
    }];
    assert_eq!(run(&ins, &[pool_input], &outs, (0, None)), Ok(()));
}

#[test]
fn outputs_must_stay_m_watt() {
    let (alice, bob) = (key(1), key(2));
    let mut o = out(xonly(&bob), 100);
    o.id = [9u8; 32];
    // A different covenant id is refused (by covenant-id validation and by the output count check).
    assert!(run(&[key_in(&alice, 100)], &[], &[o], (0, None)).is_err());
}
