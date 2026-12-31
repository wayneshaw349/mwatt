//! Minting a multi-holder vault and its M-watt in **one transaction**, and the wallet check that
//! proves the vault's `outstanding` equals every M-watt unit that can ever exist for it.
//!
//! Why a check and not a covenant rule: on Kaspa (KIP-20) a covenant id is a hash of its genesis
//! transaction's authorizing outpoint and the **exact list of outputs it created** (index, value,
//! script). Nothing constrains a genesis transaction itself, so no script can stop someone from
//! minting a token; but the token id *commits* to everything minted. Any later token with id `T`
//! descends from those outputs, and the token covenant conserves units from then on. So checking
//! the one mint transaction once is a complete proof of supply:
//!
//! 1. every output bound to `T` is listed, and `T == covenant_id(auth outpoint, those outputs)`
//!    (a genesis; it cannot be a continuation of something older);
//! 2. each token output's script is P2SH of a token redeem script we are shown; summing their
//!    units gives the total supply;
//! 3. the vault output's script is the multi-holder vault with header `(T, total)`.
//!
//! Layout built here: output 0 the vault (its own genesis), outputs 1..=k the tokens.

use kaspa_consensus_core::hashing::covenant_id::covenant_id;
use kaspa_consensus_core::tx::{
    GenesisCovenantGroup, Transaction, TransactionInput, TransactionOutpoint, TransactionOutput,
};
use kaspa_hashes::Hash;
use kaspa_txscript::pay_to_script_hash_script;

use crate::multi::{vault_spk, MultiVaultTerms};
use crate::token::{redeem_len, token_redeem_with, TokenTerms, KIND_COVENANT, KIND_KEY};

/// One holder's allocation at mint.
#[derive(Clone, Debug)]
pub struct Allocation {
    pub owner: [u8; 32],
    pub units: i64,
    pub kind: i64,
}

/// KAS carried by each token UTXO (refunded when it is spent or burned). Kaspa's storage-mass
/// rule (KIP-9) makes small outputs very heavy: a 1,000-sompi output weighs about 4 billion mass,
/// far over the 100,000 per-transaction limit, while 2 KAS keeps a transfer near 16,000.
pub const TOKEN_DUST: u64 = 200_000_000;

/// Build the mint transaction: `inputs[0]` (the miner's funding) authorizes both genesis groups.
/// Returns the transaction (covenant bindings set) and the token id `T`.
/// The oracle nodes' fee box, spent and recreated last in the mint to receive their share of the
/// term fee (`crate::nodebox`).
pub struct NodeBoxDeposit {
    /// The box UTXO as an input (its signature script = deposit pushes + redeem).
    pub input: TransactionInput,
    /// KAS currently in the box.
    pub amount: u64,
}

pub fn build_mint(
    mut inputs: Vec<TransactionInput>,
    vault_amount: u64,
    vault: &MultiVaultTerms,
    allocations: &[Allocation],
    token_terms: &TokenTerms,
    change: Vec<TransactionOutput>,
    node_box: Option<NodeBoxDeposit>,
) -> (Transaction, [u8; 32]) {
    assert!(!allocations.is_empty());
    let token_outs: Vec<TransactionOutput> = allocations
        .iter()
        .map(|a| {
            TransactionOutput::new(
                TOKEN_DUST,
                pay_to_script_hash_script(&token_redeem_with(
                    &a.owner,
                    a.units,
                    a.kind,
                    token_terms,
                )),
            )
        })
        .collect();
    // T depends only on the funding outpoint and the token outputs (indices 1..=k).
    let t: [u8; 32] = covenant_id(
        inputs[0].previous_outpoint,
        token_outs
            .iter()
            .enumerate()
            .map(|(i, o)| (i as u32 + 1, o)),
    )
    .as_bytes();
    let total: i64 = allocations.iter().map(|a| a.units).sum();
    let mut outputs = vec![TransactionOutput::new(
        vault_amount,
        vault_spk(&t, total, vault, redeem_len()),
    )];
    outputs.extend(token_outs);
    outputs.extend(change);
    if let Some(nb) = node_box {
        // The nodes' share of the term fee goes into their box (last input -> last output).
        let share = crate::nodebox::node_share(vault.term_fee) as u64;
        outputs.push(TransactionOutput::new(
            nb.amount + share,
            crate::nodebox::nodebox_spk(&vault.oracle_keys, vault.oracle_threshold),
        ));
        inputs.push(nb.input);
    }
    let k = allocations.len() as u32;
    // Covenant bindings need a Toccata (version 1) transaction; its inputs must carry compute
    // budgets (`TransactionInput::new_with_compute_budget`, see `crate::exec::budget`).
    let mut tx = Transaction::new(
        kaspa_consensus_core::constants::TX_VERSION_TOCCATA,
        inputs,
        outputs,
        0,
        Default::default(),
        0,
        vec![],
    );
    tx.populate_genesis_covenants(&[
        GenesisCovenantGroup::new(0, vec![0]),
        GenesisCovenantGroup::new(0, (1..=k).collect()),
    ])
    .expect("genesis groups are valid");
    (tx, t)
}

/// What a verified mint proves.
#[derive(Debug, PartialEq, Eq)]
pub struct MintProof {
    pub token_id: [u8; 32],
    pub vault_id: [u8; 32],
    pub total_units: i64,
}

/// Wallet check of a mint transaction, given the token redeem scripts (from the minter) in
/// output order. Fails unless the vault's `outstanding` equals all units ever minted under `T`,
/// and, when the vault records a term fee, unless the oracle nodes' fee box (the last input,
/// holding `node_box_in` KAS) gained at least their share of it.
pub fn verify_mint(
    tx: &Transaction,
    vault: &MultiVaultTerms,
    token_redeems: &[Vec<u8>],
    node_box_in: Option<u64>,
) -> Result<MintProof, String> {
    if vault.term_fee > 0 {
        let held =
            node_box_in.ok_or("this vault records a term fee: give the node box's prior amount")?;
        let last = tx.outputs.last().ok_or("no outputs")?;
        if last.script_public_key
            != crate::nodebox::nodebox_spk(&vault.oracle_keys, vault.oracle_threshold)
        {
            return Err("the last output is not the oracle nodes' fee box".into());
        }
        let share = crate::nodebox::node_share(vault.term_fee) as u64;
        if last.value < held + share {
            return Err(format!(
                "the nodes' box gained {} sompi, less than their share of {share}",
                last.value.saturating_sub(held)
            ));
        }
    }
    let vault_out = tx.outputs.first().ok_or("no outputs")?;
    let vb = vault_out
        .covenant
        .ok_or("vault output has no covenant binding")?;
    // Token outputs: every output bound to some id other than the vault's.
    let mut tok: Vec<(u32, &TransactionOutput)> = vec![];
    let mut t_id: Option<Hash> = None;
    let mut auth: Option<u16> = None;
    for (i, o) in tx.outputs.iter().enumerate().skip(1) {
        if let Some(b) = o.covenant {
            // The price beacon passing through (a mint against a miner's offer) is not a token.
            if b.covenant_id.as_bytes() == vault.beacon_id {
                continue;
            }
            if b.covenant_id == vb.covenant_id {
                return Err(format!("output {i} claims the vault's covenant id"));
            }
            match t_id {
                None => {
                    t_id = Some(b.covenant_id);
                    auth = Some(b.authorizing_input);
                }
                Some(t) if t != b.covenant_id => {
                    return Err(format!("output {i} is bound to a third covenant"))
                }
                _ if auth != Some(b.authorizing_input) => {
                    return Err(format!("output {i} has a different authorizing input"))
                }
                _ => {}
            }
            tok.push((i as u32, o));
        }
    }
    let t = t_id.ok_or("no token outputs")?;
    let auth = auth.unwrap() as usize;
    let auth_outpoint: TransactionOutpoint = tx
        .inputs
        .get(auth)
        .ok_or("authorizing input missing")?
        .previous_outpoint;
    // 1. T is the genesis id of exactly these outputs.
    if covenant_id(auth_outpoint, tok.iter().map(|(i, o)| (*i, *o))) != t {
        return Err("token id is not the genesis of the listed outputs".into());
    }
    if covenant_id(
        tx.inputs[vb.authorizing_input as usize].previous_outpoint,
        [(0u32, vault_out)].into_iter(),
    ) != vb.covenant_id
    {
        return Err("vault is not a fresh genesis".into());
    }
    // 2. Each token output is one of the shown redeem scripts; sum the units.
    if token_redeems.len() != tok.len() {
        return Err(format!(
            "{} token outputs but {} redeem scripts shown",
            tok.len(),
            token_redeems.len()
        ));
    }
    let mut total: i64 = 0;
    for ((i, o), r) in tok.iter().zip(token_redeems) {
        if pay_to_script_hash_script(r) != o.script_public_key {
            return Err(format!("output {i} does not match its redeem script"));
        }
        if r.len() != redeem_len() || r[0] != 0x20 || r[33] != 0x08 {
            return Err(format!("output {i} is not an M-watt token"));
        }
        let units = i64::from_le_bytes(r[34..42].try_into().unwrap());
        let kind = r[42] as i64 - 0x50;
        if units <= 0 || !(kind == KIND_KEY || kind == KIND_COVENANT) {
            return Err(format!("output {i} has bad units or kind"));
        }
        total = total.checked_add(units).ok_or("overflow")?;
    }
    // 3. The vault holds exactly that many units outstanding, for this T, with these terms.
    let t_bytes = t.as_bytes();
    if vault_out.script_public_key != vault_spk(&t_bytes, total, vault, redeem_len()) {
        return Err("vault header does not match the token id and total minted".into());
    }
    Ok(MintProof {
        token_id: t_bytes,
        vault_id: vb.covenant_id.as_bytes(),
        total_units: total,
    })
}
