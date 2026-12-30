//! M-watt reference engine.
//!
//! M-watt is a miner-backed, volatility-resistant energy token: one unit tracks the value
//! of one kilowatt-hour (kWh) of electricity for a single term of 18 to 24 hours, and is then
//! settled into KAS and destroyed.
//!
//! This crate is a plain-Rust model of the covenant rules. It is the executable specification
//! that Kaspa covenant scripts must match; it does not talk to a node. See SPEC.md.

pub mod amounts;
pub mod engine;
pub mod fee;
pub mod oracle;

pub use amounts::*;
pub use engine::*;
pub use fee::*;
pub use oracle::*;
