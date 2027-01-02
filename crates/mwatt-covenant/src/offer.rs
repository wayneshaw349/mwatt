//! A miner's **offer**: his backing KAS waiting on chain, with his fee quote in it.
//!
//! Redeem script: `<0x08 quote_ppm8> <0x20 miner_key32> BODY`. The UTXO's KAS is the backing he
//! is willing to lock. One path:
//!
//! * **miner** (`sig 1`): only the miner can spend it — to back a peer-to-peer mint that he and
//!   the holder both sign (`p2p-mint`), to change his quote, or to withdraw.
//!
//! There is no longer a path that mints without the miner's signature. That old path priced the
//! mint from a shared oracle beacon, and had two holes (reported by goonboycrypto): the beacon's
//! creator could make a second copy under the same covenant id at genesis (offers only checked
//! the id), and a mint could use a stale beacon price with a term that had already ended (Kaspa
//! lock time is only a lower bound, so a script can't say "not after"). Both are gone because
//! every mint now needs the miner's own signature, and his bot sets the term from live chain time
//! and checks the price against its own.

use kaspa_consensus_core::tx::ScriptPublicKey;
use kaspa_txscript::opcodes::codes::*;
use kaspa_txscript::script_builder::{ScriptBuilder, ScriptBuilderError};
use kaspa_txscript::{pay_to_script_hash_script, serialize_i64};

use crate::multi::MultiVaultTerms;

/// The only spend path: the miner's signature.
pub const PATH_MINER: i64 = 1;

/// Entry: `sig path quote key`. Checks path == 1, then the miner's signature.
fn body() -> Result<Vec<u8>, ScriptBuilderError> {
    let mut b = ScriptBuilder::new();
    b.add_op(OpNip)?; // sig path key
    b.add_op(OpSwap)?; // sig key path
    b.add_i64(PATH_MINER)?.add_op(OpNumEqualVerify)?; // sig key
    b.add_op(OpCheckSig)?;
    Ok(b.drain())
}

pub fn offer_redeem(
    quote_ppm: i64,
    miner_key: &[u8; 32],
    t: &MultiVaultTerms,
    token_redeem_len: usize,
) -> Vec<u8> {
    let mut r = vec![0x08];
    r.extend_from_slice(&serialize_i64(quote_ppm, Some(8)).unwrap());
    r.push(0x20);
    r.extend_from_slice(miner_key);
    let _ = (t, token_redeem_len); // kept so callers need no change; no longer part of the script
    r.extend(body().expect("offer script builds"));
    r
}

pub fn offer_spk(
    quote_ppm: i64,
    miner_key: &[u8; 32],
    t: &MultiVaultTerms,
    token_redeem_len: usize,
) -> ScriptPublicKey {
    pay_to_script_hash_script(&offer_redeem(quote_ppm, miner_key, t, token_redeem_len))
}

/// Pushes for the miner's own spend (requote or withdraw).
pub fn miner_pushes(sig: &[u8]) -> Vec<u8> {
    let mut b = ScriptBuilder::new();
    b.add_data(sig).unwrap();
    b.add_i64(PATH_MINER).unwrap();
    b.drain()
}
