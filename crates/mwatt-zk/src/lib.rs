//! Groth16 proof of the M-watt daily kWh price, verifiable on Kaspa with `OP_ZKPRECOMPILE`
//! (KIP-16, tag 0x20: generic Groth16 over BN254).
//!
//! **Research demo only - do not deploy.** On 6 December 2026 the Ethereum Foundation advised that
//! BN254 should be treated as insecure, and kaspa-txscript 2.3.0 deprecates `OP_ZKPRECOMPILE` for
//! new scripts. M-watt's covenants use two-key oracle signatures instead. The circuit logic
//! (median of three hubs, +/-20% guard, bound to a day) carries over to a future sound,
//! hash-based proof system when Kaspa supports one.
//!
//! **What this proof shows (v0):** given three private hub prices (NYISO, ERCOT, CAISO day-ahead
//! averages), the public `price` is their median, and it is within the +/-20% spike guard of the
//! public `prev` price. The public `day` binds the proof to one term day so it cannot be replayed.
//!
//! **What it does not show yet:** that the three hub prices really came from the grid operators'
//! websites. That is the zkTLS step: a RISC Zero program that checks a TLSNotary presentation of
//! each operator's response and extracts the price, wrapped into a Groth16 proof. Because Kaspa
//! verifies any Groth16/BN254 proof through the same opcode and tag, the covenant side built here
//! stays the same; only the verifying key and public inputs change.

use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::gr1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, SynthesisError,
};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use std::cmp::Ordering;

/// Private witness and public inputs for one day's kWh price.
#[derive(Clone, Default)]
pub struct KwhPriceCircuit {
    /// Private: the three hubs' 24-hour day-ahead averages (nano-dollars per kWh).
    pub hubs: Option<[u64; 3]>,
    /// Public: the published price (median of the hubs).
    pub price: Option<u64>,
    /// Public: the previous day's published price (for the spike guard).
    pub prev: Option<u64>,
    /// Public: the term day this price is for.
    pub day: Option<u64>,
}

fn fr(x: Option<u64>) -> Result<Fr, SynthesisError> {
    x.map(Fr::from).ok_or(SynthesisError::AssignmentMissing)
}

impl ConstraintSynthesizer<Fr> for KwhPriceCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // Public inputs, in this order: price, prev, day.
        let price = FpVar::new_input(cs.clone(), || fr(self.price))?;
        let prev = FpVar::new_input(cs.clone(), || fr(self.prev))?;
        let _day = FpVar::new_input(cs.clone(), || fr(self.day))?;
        let h: Vec<FpVar<Fr>> = (0..3)
            .map(|i| FpVar::new_witness(cs.clone(), || fr(self.hubs.map(|a| a[i]))))
            .collect::<Result<_, _>>()?;

        // price is one of the hubs: (price-h0)(price-h1)(price-h2) == 0
        let prod = (&price - &h[0]) * (&price - &h[1]) * (&price - &h[2]);
        prod.enforce_equal(&FpVar::zero())?;

        // price is the median: at least two hubs <= price and at least two hubs >= price.
        let mut le = FpVar::zero();
        let mut ge = FpVar::zero();
        for hi in &h {
            le += FpVar::from(hi.is_cmp(&price, Ordering::Less, true)?);
            ge += FpVar::from(hi.is_cmp(&price, Ordering::Greater, true)?);
        }
        let two = FpVar::constant(Fr::from(2u64));
        let three = FpVar::constant(Fr::from(3u64));
        ((&le - &two) * (&le - &three)).enforce_equal(&FpVar::zero())?;
        ((&ge - &two) * (&ge - &three)).enforce_equal(&FpVar::zero())?;

        // Spike guard: 0.8 x prev <= price <= 1.2 x prev  (as 10 x price vs 8/12 x prev)
        let ten_p = &price * Fr::from(10u64);
        ten_p.enforce_cmp(&(&prev * Fr::from(12u64)), Ordering::Less, true)?;
        ten_p.enforce_cmp(&(&prev * Fr::from(8u64)), Ordering::Greater, true)?;
        Ok(())
    }
}

/// The median of three values.
pub fn median3(mut a: [u64; 3]) -> u64 {
    a.sort_unstable();
    a[1]
}

/// One-time setup. **Testnet only:** a real deployment needs a multi-party trusted-setup ceremony
/// so nobody holds the toxic waste.
pub fn setup<R: rand::RngCore + rand::CryptoRng>(
    rng: &mut R,
) -> (ProvingKey<Bn254>, VerifyingKey<Bn254>) {
    Groth16::<Bn254>::circuit_specific_setup(KwhPriceCircuit::default(), rng).expect("setup")
}

/// Prove a day's price. Fails if the hubs do not support it (not the median, or outside the guard).
pub fn prove<R: rand::RngCore + rand::CryptoRng>(
    pk: &ProvingKey<Bn254>,
    hubs: [u64; 3],
    price: u64,
    prev: u64,
    day: u64,
    rng: &mut R,
) -> Result<Proof<Bn254>, SynthesisError> {
    let circuit = KwhPriceCircuit {
        hubs: Some(hubs),
        price: Some(price),
        prev: Some(prev),
        day: Some(day),
    };
    // Refuse up front if the claim is false (not the median, or outside the spike guard).
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.clone().generate_constraints(cs.clone())?;
    if !cs.is_satisfied()? {
        return Err(SynthesisError::Unsatisfiable);
    }
    Groth16::<Bn254>::prove(pk, circuit, rng)
}

/// Verify off-chain (nodes and wallets can pre-check before submitting).
pub fn verify(
    vk: &VerifyingKey<Bn254>,
    proof: &Proof<Bn254>,
    price: u64,
    prev: u64,
    day: u64,
) -> bool {
    Groth16::<Bn254>::verify(vk, &[Fr::from(price), Fr::from(prev), Fr::from(day)], proof)
        .unwrap_or(false)
}

/// Compressed verifying key, in the format `OP_ZKPRECOMPILE` expects.
pub fn vk_bytes(vk: &VerifyingKey<Bn254>) -> Vec<u8> {
    let mut v = vec![];
    vk.serialize_compressed(&mut v).unwrap();
    v
}

/// Compressed proof, in the format `OP_ZKPRECOMPILE` expects.
pub fn proof_bytes(p: &Proof<Bn254>) -> Vec<u8> {
    let mut v = vec![];
    p.serialize_compressed(&mut v).unwrap();
    v
}

/// A public input as the 32-byte field element `OP_ZKPRECOMPILE` expects.
pub fn input_bytes(x: u64) -> Vec<u8> {
    let mut v = vec![];
    Fr::from(x).serialize_uncompressed(&mut v).unwrap();
    v
}

/// Kaspa's tag for generic Groth16 proofs.
pub const GROTH16_TAG: u8 = 0x20;
