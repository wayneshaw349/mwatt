//! Fixed-point amounts. Integers only, so results match a covenant exactly.

/// KAS amounts in sompi (1 KAS = 100,000,000 sompi).
pub type Sompi = u128;
pub const SOMPI_PER_KAS: u128 = 100_000_000;

/// Prices in nano-dollars (1e-9 $). $0.045/kWh = 45_000_000.
pub type NanoUsd = u128;
pub const NANO_PER_USD: u128 = 1_000_000_000;

/// M-watt amounts in micro-units (1 M-watt = 1,000,000 micro-units = 1 kWh of value).
pub type MicroUnits = u128;
pub const MICRO_PER_UNIT: u128 = 1_000_000;

/// Rates in parts per million (1% = 10,000 ppm).
pub type Ppm = u128;
pub const PPM: u128 = 1_000_000;

/// KAS needed for `units` at the given kWh and KAS prices:
/// units x (kWh price / KAS price), rounded down.
pub fn kas_for_units(units: MicroUnits, kwh_price: NanoUsd, kas_price: NanoUsd) -> Sompi {
    assert!(kas_price > 0, "KAS price must be positive");
    units * kwh_price * SOMPI_PER_KAS / (MICRO_PER_UNIT * kas_price)
}

/// `amount` x `rate` ppm, rounded down.
pub fn apply_ppm(amount: u128, rate: Ppm) -> u128 {
    amount * rate / PPM
}

pub fn kas(k: f64) -> Sompi {
    (k * SOMPI_PER_KAS as f64).round() as Sompi
}
pub fn usd(d: f64) -> NanoUsd {
    (d * NANO_PER_USD as f64).round() as NanoUsd
}
pub fn units(u: f64) -> MicroUnits {
    (u * MICRO_PER_UNIT as f64).round() as MicroUnits
}
pub fn to_kas(s: Sompi) -> f64 {
    s as f64 / SOMPI_PER_KAS as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_unit_at_equal_prices_is_one_kas() {
        assert_eq!(kas_for_units(units(1.0), usd(0.05), usd(0.05)), kas(1.0));
    }

    #[test]
    fn halving_kas_price_doubles_kas_needed() {
        let a = kas_for_units(units(100.0), usd(0.045), usd(0.0221));
        let b = kas_for_units(units(100.0), usd(0.045), usd(0.01105));
        assert_eq!(b, a * 2);
    }
}
