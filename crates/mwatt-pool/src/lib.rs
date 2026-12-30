//! The M-watt trading pool: a constant-product (x * y = k) KAS <-> M-watt pool with no operator.
//!
//! Trading fees stay in the pool and belong to liquidity providers pro rata through pool shares.
//! Expiry handling (staggered terms, rollover from fees) is described in SPEC.md; this crate
//! models the swap and liquidity math the covenant must enforce.

pub type Amount = u128;
pub const FEE_PPM: u128 = 3_000; // 0.3%
const PPM: u128 = 1_000_000;

#[derive(Debug, PartialEq)]
pub enum PoolError {
    Slippage,
    Empty,
    Zero,
    NotEnoughShares,
}

#[derive(Clone, Debug, Default)]
pub struct Pool {
    pub kas: Amount,
    pub mwatt: Amount,
    pub shares: Amount,
}

fn isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = (n as f64).sqrt() as u128;
    while x * x > n {
        x -= 1;
    }
    while (x + 1) * (x + 1) <= n {
        x += 1;
    }
    x
}

/// Output for `dx` in, given reserves `x` (in) and `y` (out), after the fee.
pub fn amount_out(dx: Amount, x: Amount, y: Amount) -> Amount {
    let dx_fee = dx * (PPM - FEE_PPM);
    y * dx_fee / (x * PPM + dx_fee)
}

impl Pool {
    /// Add liquidity. The first provider sets the price; later ones add in proportion.
    /// Returns shares minted.
    pub fn add(&mut self, kas: Amount, mwatt: Amount) -> Result<Amount, PoolError> {
        if kas == 0 || mwatt == 0 {
            return Err(PoolError::Zero);
        }
        let minted = if self.shares == 0 {
            isqrt(kas * mwatt)
        } else {
            (kas * self.shares / self.kas).min(mwatt * self.shares / self.mwatt)
        };
        self.kas += kas;
        self.mwatt += mwatt;
        self.shares += minted;
        Ok(minted)
    }

    /// Burn shares for a pro-rata share of both reserves (fees included).
    pub fn remove(&mut self, shares: Amount) -> Result<(Amount, Amount), PoolError> {
        if shares == 0 || shares > self.shares {
            return Err(PoolError::NotEnoughShares);
        }
        let k = self.kas * shares / self.shares;
        let m = self.mwatt * shares / self.shares;
        self.kas -= k;
        self.mwatt -= m;
        self.shares -= shares;
        Ok((k, m))
    }

    pub fn swap_kas_for_mwatt(
        &mut self,
        kas_in: Amount,
        min_out: Amount,
    ) -> Result<Amount, PoolError> {
        if kas_in == 0 {
            return Err(PoolError::Zero);
        }
        if self.kas == 0 || self.mwatt == 0 {
            return Err(PoolError::Empty);
        }
        let out = amount_out(kas_in, self.kas, self.mwatt);
        if out < min_out {
            return Err(PoolError::Slippage);
        }
        self.kas += kas_in;
        self.mwatt -= out;
        Ok(out)
    }

    pub fn swap_mwatt_for_kas(
        &mut self,
        mwatt_in: Amount,
        min_out: Amount,
    ) -> Result<Amount, PoolError> {
        if mwatt_in == 0 {
            return Err(PoolError::Zero);
        }
        if self.kas == 0 || self.mwatt == 0 {
            return Err(PoolError::Empty);
        }
        let out = amount_out(mwatt_in, self.mwatt, self.kas);
        if out < min_out {
            return Err(PoolError::Slippage);
        }
        self.mwatt += mwatt_in;
        self.kas -= out;
        Ok(out)
    }

    /// When pool-held M-watt reaches the end of its term and no miner backs a rollover, it settles
    /// into KAS inside the pool: `units` leave, `kas` arrives.
    pub fn settle_units(&mut self, units: Amount, kas: Amount) {
        self.mwatt -= units.min(self.mwatt);
        self.kas += kas;
    }

    pub fn k(&self) -> u128 {
        self.kas * self.mwatt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_keeps_k_growing_by_fee() {
        let mut p = Pool::default();
        p.add(1_000_000, 500_000).unwrap();
        let k0 = p.k();
        let out = p.swap_kas_for_mwatt(10_000, 0).unwrap();
        assert!(out > 4_900 && out < 4_950, "out {out}");
        assert!(p.k() >= k0);
    }

    #[test]
    fn slippage_limit_rejects() {
        let mut p = Pool::default();
        p.add(1_000_000, 500_000).unwrap();
        assert_eq!(
            p.swap_kas_for_mwatt(10_000, 5_000),
            Err(PoolError::Slippage)
        );
    }

    #[test]
    fn providers_earn_fees_pro_rata() {
        let mut p = Pool::default();
        let a = p.add(1_000_000, 1_000_000).unwrap();
        let b = p.add(1_000_000, 1_000_000).unwrap();
        for _ in 0..50 {
            let m = p.swap_kas_for_mwatt(20_000, 0).unwrap();
            p.swap_mwatt_for_kas(m, 0).unwrap();
        }
        let (ka, ma) = p.remove(a).unwrap();
        let (kb, mb) = p.remove(b).unwrap();
        assert!(ka + ma > 2_000_000, "provider A earned nothing");
        assert!((ka as i128 - kb as i128).abs() <= 1 && (ma as i128 - mb as i128).abs() <= 1);
    }

    #[test]
    fn expired_units_turn_into_kas_in_pool() {
        let mut p = Pool::default();
        p.add(1_000, 1_000).unwrap();
        p.settle_units(100, 105);
        assert_eq!((p.kas, p.mwatt), (1_105, 900));
    }
}
