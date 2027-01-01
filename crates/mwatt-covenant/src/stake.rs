//! **Node stake**: each oracle node's own 50,000 KAS bond, in its own covenant UTXO.
//!
//! There is no shared registry UTXO: the "registry" is simply every UTXO on chain with this
//! covenant's code, one per node, holding at least `MIN_STAKE`. Nobody starts it but the node
//! itself (it sends its stake to its stake address), so there is no genesis to twin, and a second
//! stake under the same key counts for nothing extra (a committee lists each key once). Wallets and
//! miner bots read the live stakes on chain when they agree a vault's 64-node committee at mint.
//!
//! Redeem script: `<0x20 KEY32> <0x08 STATE8> BODY`, STATE 0 = active, 1 = exiting. Paths:
//!
//! * **exit** (`sig 0`, active only): the node starts leaving; output 0 is the same stake, state 1,
//!   at least the same KAS. The new UTXO's age starts at zero.
//! * **withdraw** (`sig 1`, exiting only): once the exiting UTXO is `EXIT_DELAY` DAA old (relative
//!   lock time, CSV), the node takes the stake. A node that signed prices for a vault can't leave
//!   before that vault (24 h at most) has settled and its prices could be checked.
//!
//! **No slashing.** A stake is never taken or burned. A node that doesn't do the work, or whose
//! price lands outside the middle, simply isn't paid for that round (node fee box); a node that
//! signed two prices for one round can be left out of future committees by wallets (both
//! signatures are public proof). The stake makes fake nodes expensive; it is not there to be seized.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::pay_to_script_hash_script;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};

pub const PATH_EXIT: i64 = 0;
pub const PATH_WITHDRAW: i64 = 1;
pub const STATE_ACTIVE: i64 = 0;
pub const STATE_EXITING: i64 = 1;
/// Smallest stake a committee seat accepts (checked by wallets and miner bots).
pub const MIN_STAKE: u64 = 50_000 * 100_000_000;
/// Waiting time before an exiting node can withdraw: 7 days of DAA score at 10 per second.
pub const EXIT_DELAY: i64 = 7 * 24 * 3600 * 10;
/// Header: 0x20 KEY32 (33 bytes) + 0x08 STATE8 (9 bytes).
const HDR: i64 = 42;

fn body(own_len: i64) -> Result<Vec<u8>, ScriptBuilderError> {
    let mut b = ScriptBuilder::new();
    // Stack at entry: args.. path KEY STATE8
    b.add_op(OpBin2Num)?; // .. path KEY state
    b.add_i64(2)?.add_op(OpRoll)?; // .. KEY state path
    {
        // ---- exit / withdraw: sig KEY state path ----
        b.add_op(OpDup)?.add_i64(PATH_EXIT)?.add_op(OpNumEqual)?;
        b.add_op(OpIf)?;
        {
            // exit: must be active; output 0 = same stake with state 1, at least our KAS.
            b.add_op(OpDrop)?; // sig KEY state
            b.add_i64(STATE_ACTIVE)?.add_op(OpNumEqualVerify)?; // sig KEY
            b.add_data(&[0x20])?
                .add_i64(1)?
                .add_op(OpPick)?
                .add_op(OpCat)?;
            let mut st = vec![0x08];
            st.extend(STATE_EXITING.to_le_bytes());
            b.add_data(&st)?.add_op(OpCat)?;
            // + our BODY, read from our own signature script
            b.add_op(OpTxInputIndex)?;
            b.add_op(OpTxInputIndex)?
                .add_op(OpTxInputScriptSigLen)?
                .add_op(OpDup)?;
            b.add_i64(own_len - HDR)?.add_op(OpSub)?.add_op(OpSwap)?;
            b.add_op(OpTxInputScriptSigSubstr)?.add_op(OpCat)?;
            b.add_op(OpBlake2b)?;
            b.add_data(&[0x00, 0x00, OpBlake2b, 0x20])?
                .add_op(OpSwap)?
                .add_op(OpCat)?;
            b.add_data(&[OpEqual])?.add_op(OpCat)?;
            b.add_i64(0)?.add_op(OpTxOutputSpk)?.add_op(OpEqualVerify)?;
            b.add_i64(0)?.add_op(OpTxOutputAmount)?;
            b.add_op(OpTxInputIndex)?.add_op(OpTxInputAmount)?;
            b.add_op(OpGreaterThanOrEqual)?.add_op(OpVerify)?;
        }
        b.add_op(OpElse)?;
        {
            // withdraw: path must be 1, state exiting, and the exiting UTXO EXIT_DELAY old.
            b.add_i64(PATH_WITHDRAW)?.add_op(OpNumEqualVerify)?; // sig KEY state
            b.add_i64(STATE_EXITING)?.add_op(OpNumEqualVerify)?; // sig KEY
            b.add_i64(EXIT_DELAY)?.add_op(OpCheckSequenceVerify)?;
        }
        b.add_op(OpEndIf)?;
        // sig KEY: the node signs either spend.
        b.add_op(OpCheckSig)?;
    }
    Ok(b.drain())
}

/// Stake redeem script for `key` in `state`.
pub fn stake_redeem(key: &[u8; 32], state: i64) -> Vec<u8> {
    let mut len = HDR + body(0).unwrap().len() as i64;
    loop {
        let bd = body(len).expect("stake builds");
        let n = HDR + bd.len() as i64;
        if n == len {
            let mut r = vec![0x20];
            r.extend(key);
            r.push(0x08);
            r.extend(state.to_le_bytes());
            r.extend(bd);
            return r;
        }
        len = n;
    }
}

pub fn stake_spk(key: &[u8; 32], state: i64) -> ScriptPublicKey {
    pay_to_script_hash_script(&stake_redeem(key, state))
}

pub fn exit_pushes(sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(sig).unwrap().add_i64(PATH_EXIT).unwrap();
    b.drain()
}

pub fn withdraw_pushes(sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(sig).unwrap().add_i64(PATH_WITHDRAW).unwrap();
    b.drain()
}
