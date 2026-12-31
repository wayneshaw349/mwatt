//! The M-watt state machine: backing offers, mint, transfer, early close, settlement, rollover
//! and pauses. Every rule here corresponds to a covenant rule in SPEC.md.

use crate::amounts::*;
use crate::fee::*;
use crate::oracle::*;
use std::collections::{BTreeMap, BTreeSet};

pub type Addr = String;
pub const HOUR: u64 = 3600;
pub const DAY: u64 = 24 * HOUR;

/// Early close at or below 110% backing.
pub const EARLY_CLOSE_PCT: u128 = 110;
/// Volatility pause: 7-day mean absolute daily move above 10%.
pub const VOL_PAUSE: f64 = 0.10;
/// Oracle pause: oracle and exchange prices more than 5% apart.
pub const ORACLE_GAP_PAUSE_PPM: Ppm = 50_000;
/// Expiry settles at the average oracle price over this many hours, so a flash move in the
/// final hour cannot swing a payout.
pub const SETTLE_TWAP_HOURS: u64 = 4;
/// Clear days needed to restart minting.
pub const RESTART_CLEAR_DAYS: u32 = 3;

#[derive(Clone, Debug, PartialEq)]
pub enum Error {
    Paused,
    NoBacking,
    InsufficientKas,
    InsufficientUnits,
    UnknownVault,
    VaultClosed,
    ZeroAmount,
    NoKwhPrice,
}

/// A miner's standing offer to back future terms.
#[derive(Clone, Debug)]
pub struct Offer {
    pub id: u64,
    pub miner: Addr,
    pub locked: Sompi,
    pub max_units: MicroUnits,
    pub min_fee_ppm: Ppm,
}

#[derive(Clone, Debug, PartialEq)]
pub enum CloseReason {
    Expired,
    EarlyClose,
}

/// One term: holders' M-watt backed by one miner's vault.
#[derive(Clone, Debug)]
pub struct Vault {
    pub id: u64,
    pub miner: Addr,
    /// The offer this vault was drawn from; the miner's remainder returns to it at settlement.
    pub offer_id: u64,
    pub kwh_price: NanoUsd,
    pub vault_kas: Sompi,
    pub opened_at: u64,
    pub ends_at: u64,
    pub fee_ppm: Ppm,
    /// Full usage fee per transfer (sompi), fixed at mint from `fee::transfer_fee_kwh`.
    pub transfer_fee_cap: Sompi,
    pub holders: BTreeMap<Addr, MicroUnits>,
    pub rollover: BTreeSet<Addr>,
    pub closed: Option<CloseReason>,
}

impl Vault {
    pub fn units(&self) -> MicroUnits {
        self.holders.values().sum()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Minted {
        vault: u64,
        holder: Addr,
        units: MicroUnits,
        paid: Sompi,
        fee: Sompi,
    },
    Transferred {
        vault: u64,
        from: Addr,
        to: Addr,
        units: MicroUnits,
        usage_fee: Sompi,
    },
    Settled {
        vault: u64,
        reason: CloseReason,
        paid_holders: Sompi,
        miner_back: Sompi,
        shortfall: Sompi,
    },
    RolledOver {
        from_vault: u64,
        to_vault: u64,
        holder: Addr,
        units: MicroUnits,
    },
    RolloverFailed {
        vault: u64,
        holder: Addr,
    },
    /// A rollover guardrail settled the holder's units to KAS instead of rolling them.
    RolloverStopped {
        vault: u64,
        holder: Addr,
        reason: RollStop,
        /// Fees paid over the rolled terms so far (ppm of value); compare `USDT_ROUND_TRIP_PPM`.
        total_fee_ppm: Ppm,
    },
    PauseChanged {
        paused: bool,
    },
}

#[derive(Clone, Debug, Default)]
pub struct PauseState {
    pub paused: bool,
    pub clear_days: u32,
}

/// Why a rollover stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RollStop {
    /// Already rolled `MAX_ROLL_TERMS` terms: past that, a USDT round trip is cheaper.
    MaxTerms,
    /// The next term would cost more than `ROLL_QUOTE_CAP_PPM` (a falling market).
    QuoteAboveCap,
}

/// Rollover runs at most this many terms in a row (the first included) unless renewed: with the
/// usage fee included, past three days at the minimum a USDT round trip is cheaper.
pub const MAX_ROLL_TERMS: u32 = 3;
/// Rollover stops if the next term's fee is above this: 0.245% a day, where a day of M-watt plus
/// a full transfer fee costs about the same as a USDT round trip. The steady 6.4% default (0.213%)
/// rolls; a miner quoting above the cap does not.
pub const ROLL_QUOTE_CAP_PPM: Ppm = 2_450;

/// Full system state.
pub struct Engine {
    pub now: u64,
    pub wallets: BTreeMap<Addr, Sompi>,
    pub offers: Vec<Offer>,
    pub vaults: Vec<Vault>,
    pub kas_oracle: KasOracle,
    pub exchange_price: NanoUsd,
    pub kwh_today: Option<NanoUsd>,
    pub daily_closes: Vec<NanoUsd>,
    pub stats: Option<Stats>,
    pub pause: PauseState,
    pub node_pool: Sompi,
    pub events: Vec<Event>,
    /// Oracle prices recorded at each tick: (time, price).
    pub oracle_log: Vec<(u64, NanoUsd)>,
    /// Current energy fee per transfer (sompi); copied into each vault at mint.
    pub transfer_fee_cap: Sompi,
    /// Terms rolled in a row per holder, and fees paid over them (ppm).
    pub roll_terms: BTreeMap<Addr, u32>,
    pub roll_fee_ppm: BTreeMap<Addr, Ppm>,
    /// Holders exempt from the rollover guardrails (the trading pool).
    pub always_roll: BTreeSet<Addr>,
    next_id: u64,
}

impl Engine {
    pub fn new(kas_price: NanoUsd, kwh_price: NanoUsd, history: Vec<NanoUsd>) -> Self {
        let mut e = Self {
            now: 0,
            wallets: BTreeMap::new(),
            offers: vec![],
            vaults: vec![],
            kas_oracle: KasOracle::new(kas_price, 0),
            exchange_price: kas_price,
            kwh_today: Some(kwh_price),
            daily_closes: history,
            stats: None,
            pause: PauseState::default(),
            node_pool: 0,
            events: vec![],
            oracle_log: vec![(0, kas_price)],
            // December 2026 network: ~224 PH/s, ~110 J/TH fleet, ~20,000 transactions an hour.
            transfer_fee_cap: transfer_fee_sompi(
                transfer_fee_kwh(224e15, 110.0, 20_000.0),
                kwh_price as f64 / NANO_PER_USD as f64,
                kas_price as f64 / NANO_PER_USD as f64,
            ) as Sompi,
            roll_terms: BTreeMap::new(),
            roll_fee_ppm: BTreeMap::new(),
            always_roll: BTreeSet::new(),
            next_id: 1,
        };
        e.refresh_stats();
        e
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }

    pub fn fund(&mut self, who: &str, amount: Sompi) {
        *self.wallets.entry(who.into()).or_default() += amount;
    }

    pub fn balance(&self, who: &str) -> Sompi {
        self.wallets.get(who).copied().unwrap_or(0)
    }

    fn debit(&mut self, who: &str, amount: Sompi) -> Result<(), Error> {
        let b = self.wallets.entry(who.into()).or_default();
        if *b < amount {
            return Err(Error::InsufficientKas);
        }
        *b -= amount;
        Ok(())
    }

    fn credit(&mut self, who: &str, amount: Sompi) {
        *self.wallets.entry(who.into()).or_default() += amount;
    }

    fn refresh_stats(&mut self) {
        self.stats = (self.daily_closes.len() >= 8).then(|| stats(&self.daily_closes));
    }

    /// Term length and trend now. Without enough history: 24 hours, no trend.
    pub fn term_and_trend(&self) -> (u64, f64) {
        self.stats
            .as_ref()
            .map(|s| (s.term_hours, s.trend))
            .unwrap_or((24, 0.0))
    }

    // ----- backing offers -----

    /// A miner locks KAS to back up to `max_units`, accepting fees of at least `min_fee_ppm`.
    pub fn post_offer(
        &mut self,
        miner: &str,
        locked: Sompi,
        max_units: MicroUnits,
        min_fee_ppm: Ppm,
    ) -> Result<u64, Error> {
        self.debit(miner, locked)?;
        let id = self.id();
        self.offers.push(Offer {
            id,
            miner: miner.into(),
            locked,
            max_units,
            min_fee_ppm,
        });
        Ok(id)
    }

    /// Withdraw an offer's unused KAS.
    pub fn withdraw_offer(&mut self, offer_id: u64) {
        if let Some(i) = self.offers.iter().position(|o| o.id == offer_id) {
            let o = self.offers.remove(i);
            self.credit(&o.miner, o.locked);
        }
    }

    /// Units that offers could still back at today's prices.
    pub fn offered_units(&self) -> MicroUnits {
        let kwh = self.kwh_today.unwrap_or(0);
        let per_unit_half = kas_for_units(MICRO_PER_UNIT, kwh, self.kas_oracle.price) / 2;
        self.offers
            .iter()
            .map(|o| {
                let by_kas = if per_unit_half == 0 {
                    o.max_units
                } else {
                    o.locked * MICRO_PER_UNIT / per_unit_half
                };
                o.max_units.min(by_kas)
            })
            .sum()
    }

    pub fn used_units(&self) -> MicroUnits {
        self.vaults
            .iter()
            .filter(|v| v.closed.is_none())
            .map(|v| v.units())
            .sum()
    }

    /// The fee a mint would pay right now, in ppm.
    /// The default quote a miner's wallet suggests (see `fee::default_quote_ppm`).
    pub fn default_quote_ppm(&self) -> Ppm {
        match self.stats.as_ref() {
            Some(st) => crate::fee::default_quote_ppm(st, self.used_units(), self.offered_units()),
            None => self.current_fee_ppm(),
        }
    }

    pub fn current_fee_ppm(&self) -> Ppm {
        fee_ppm(
            self.term_and_trend().1,
            self.used_units(),
            self.offered_units(),
        )
    }

    // ----- mint -----

    /// Mint `units` for `holder`. The holder pays units x KAS per M-watt plus the fee; the cheapest
    /// acceptable offer adds 50%. Returns the new vault id.
    /// Mint for `holder`. With `rollover`, the units roll into new terms when this one ends,
    /// within the guardrails (`MAX_ROLL_TERMS`, `ROLL_QUOTE_CAP_PPM`); minting again renews them.
    pub fn mint(&mut self, holder: &str, units: MicroUnits, rollover: bool) -> Result<u64, Error> {
        let id = self.mint_term(holder, units, rollover)?;
        self.roll_terms.insert(holder.into(), 1);
        let fee = self
            .vaults
            .iter()
            .find(|v| v.id == id)
            .map(|v| v.fee_ppm)
            .unwrap_or(0);
        self.roll_fee_ppm.insert(holder.into(), fee);
        Ok(id)
    }

    /// Exempt `who` (the trading pool) from the rollover guardrails, or not.
    pub fn set_always_roll(&mut self, who: &str, on: bool) {
        if on {
            self.always_roll.insert(who.into());
        } else {
            self.always_roll.remove(who);
        }
    }

    /// The fee (ppm) a mint of `units` would pay right now: the cheapest miner quote with enough
    /// backing, lifted to the minimum.
    pub fn quote_ppm(&self, units: MicroUnits) -> Option<Ppm> {
        let kwh = self.kwh_today?;
        let floor = self.current_fee_ppm();
        let miner_lock = kas_for_units(units, kwh, self.kas_oracle.price) / 2;
        self.offers
            .iter()
            .filter(|o| o.locked >= miner_lock && o.max_units >= units)
            .map(|o| o.min_fee_ppm.max(floor))
            .min()
    }

    fn mint_term(&mut self, holder: &str, units: MicroUnits, rollover: bool) -> Result<u64, Error> {
        if units == 0 {
            return Err(Error::ZeroAmount);
        }
        if self.pause.paused {
            return Err(Error::Paused);
        }
        let kwh = self.kwh_today.ok_or(Error::NoKwhPrice)?;
        let (term_hours, _) = self.term_and_trend();
        // The formula is the minimum; each miner quotes his own fee on top of it.
        let floor = self.current_fee_ppm();
        let user_lock = kas_for_units(units, kwh, self.kas_oracle.price);
        let miner_lock = user_lock / 2;
        // Cheapest quote first, among miners with enough backing left.
        let mut candidates: Vec<usize> = (0..self.offers.len())
            .filter(|&i| {
                let o = &self.offers[i];
                o.locked >= miner_lock && o.max_units >= units
            })
            .collect();
        candidates.sort_by_key(|&i| (self.offers[i].min_fee_ppm.max(floor), self.offers[i].id));
        let oi = *candidates.first().ok_or(Error::NoBacking)?;
        let fee = self.offers[oi].min_fee_ppm.max(floor);
        let fee_kas = apply_ppm(user_lock, fee);
        if self.balance(holder) < user_lock + fee_kas {
            return Err(Error::InsufficientKas);
        }

        self.debit(holder, user_lock + fee_kas)?;
        let (miner, offer_id) = {
            let o = &mut self.offers[oi];
            o.locked -= miner_lock;
            o.max_units -= units;
            (o.miner.clone(), o.id)
        };
        let node_cut = apply_ppm(fee_kas, NODE_SHARE_PPM);
        self.node_pool += node_cut;
        self.credit(&miner, fee_kas - node_cut);

        let id = self.id();
        let mut holders = BTreeMap::new();
        holders.insert(holder.to_string(), units);
        let mut ro = BTreeSet::new();
        if rollover {
            ro.insert(holder.to_string());
        }
        self.vaults.push(Vault {
            id,
            miner,
            offer_id,
            kwh_price: kwh,
            vault_kas: user_lock + miner_lock,
            opened_at: self.now,
            ends_at: self.now + term_hours * HOUR,
            fee_ppm: fee,
            transfer_fee_cap: self.transfer_fee_cap,
            holders,
            rollover: ro,
            closed: None,
        });
        self.events.push(Event::Minted {
            vault: id,
            holder: holder.into(),
            units,
            paid: user_lock,
            fee: fee_kas,
        });
        Ok(id)
    }

    fn vault_mut(&mut self, id: u64) -> Result<&mut Vault, Error> {
        let v = self
            .vaults
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or(Error::UnknownVault)?;
        if v.closed.is_some() {
            return Err(Error::VaultClosed);
        }
        Ok(v)
    }

    pub fn vault(&self, id: u64) -> Option<&Vault> {
        self.vaults.iter().find(|v| v.id == id)
    }

    // ----- transfer -----

    /// Send units of a vault's M-watt. The sender pays the usage fee in KAS to the backing miner:
    /// the vault's energy fee scaled by size (`fee::usage_fee_sompi`).
    pub fn transfer(
        &mut self,
        vault_id: u64,
        from: &str,
        to: &str,
        units: MicroUnits,
    ) -> Result<(), Error> {
        if units == 0 {
            return Err(Error::ZeroAmount);
        }
        let price = self.kas_oracle.price;
        let (miner, cap, have) = {
            let v = self.vault_mut(vault_id)?;
            (
                v.miner.clone(),
                v.transfer_fee_cap,
                v.holders.get(from).copied().unwrap_or(0),
            )
        };
        if have < units {
            return Err(Error::InsufficientUnits);
        }
        let _ = price;
        let usage_fee = usage_fee_sompi(cap, units);
        self.debit(from, usage_fee)?;
        self.credit(&miner, usage_fee);
        let v = self.vault_mut(vault_id)?;
        *v.holders.get_mut(from).unwrap() -= units;
        if v.holders[from] == 0 {
            v.holders.remove(from);
        }
        *v.holders.entry(to.into()).or_default() += units;
        self.events.push(Event::Transferred {
            vault: vault_id,
            from: from.into(),
            to: to.into(),
            units,
            usage_fee,
        });
        Ok(())
    }

    /// Opt a holder in or out of rollover for a vault.
    pub fn set_rollover(&mut self, vault_id: u64, holder: &str, on: bool) -> Result<(), Error> {
        let v = self.vault_mut(vault_id)?;
        if on {
            v.rollover.insert(holder.into());
        } else {
            v.rollover.remove(holder);
        }
        Ok(())
    }

    // ----- time, closes, settlement -----

    /// Backing ratio of a vault at the oracle price, in percent x 100 (e.g. 15000 = 150%).
    pub fn backing_bp(&self, v: &Vault) -> u128 {
        let owed_value = v.units() * v.kwh_price / MICRO_PER_UNIT; // nano-USD
        if owed_value == 0 {
            return u128::MAX;
        }
        let vault_value = v.vault_kas * self.kas_oracle.price / SOMPI_PER_KAS; // nano-USD
        vault_value * 10_000 / owed_value
    }

    /// Time-weighted average oracle price over the last `SETTLE_TWAP_HOURS`.
    pub fn settlement_price(&self) -> NanoUsd {
        let from = self.now.saturating_sub(SETTLE_TWAP_HOURS * HOUR);
        let log = &self.oracle_log;
        if log.len() < 2 || self.now <= from {
            return self.kas_oracle.price;
        }
        // Each recorded price holds until the next record.
        let mut weighted: u128 = 0;
        let mut span: u128 = 0;
        for i in 0..log.len() {
            let (t0, p) = log[i];
            let t1 = if i + 1 < log.len() {
                log[i + 1].0
            } else {
                self.now
            };
            let a = t0.max(from);
            let b = t1.min(self.now);
            if b > a {
                weighted += p * (b - a) as u128;
                span += (b - a) as u128;
            }
        }
        if span == 0 {
            self.kas_oracle.price
        } else {
            weighted / span
        }
    }

    /// Advance the clock to `now` with a new voted KAS median and exchange price.
    /// Applies early closes first, then settles every term that has ended.
    pub fn tick(&mut self, now: u64, voted_kas: NanoUsd, exchange: NanoUsd) {
        self.now = now;
        let p = self.kas_oracle.update(voted_kas, now);
        self.oracle_log.push((now, p));
        let keep_from = now.saturating_sub(SETTLE_TWAP_HOURS * HOUR);
        let first_kept = self
            .oracle_log
            .iter()
            .position(|(t, _)| *t >= keep_from)
            .unwrap_or(0);
        self.oracle_log.drain(..first_kept.saturating_sub(1));
        self.exchange_price = exchange;
        let ids: Vec<u64> = self
            .vaults
            .iter()
            .filter(|v| v.closed.is_none())
            .map(|v| v.id)
            .collect();
        for id in ids {
            let v = self.vault(id).unwrap();
            if self.backing_bp(v) <= EARLY_CLOSE_PCT * 100 {
                self.settle(id, CloseReason::EarlyClose);
            } else if v.ends_at <= now {
                self.settle(id, CloseReason::Expired);
            }
        }
    }

    /// Settle a vault: pay holders their kWh value in KAS (holders first), miner gets the rest,
    /// units are destroyed. Holders who opted into rollover start a new term with the same units.
    fn settle(&mut self, id: u64, reason: CloseReason) {
        // Early close acts on the current oracle; normal expiry uses the 4-hour average.
        let price = match reason {
            CloseReason::EarlyClose => self.kas_oracle.price,
            CloseReason::Expired => self.settlement_price(),
        };
        let kwh_next = self.kwh_today;
        let v = self.vault(id).unwrap().clone();

        // What each holder is owed. Rolling holders settle at the newest published day-ahead price.
        // Rollover guardrails, decided before settling: a stopped holder is paid at this term's
        // kWh price like any other; one who rolls is valued at the next term's.
        let mut stops: BTreeMap<Addr, RollStop> = BTreeMap::new();
        if reason == CloseReason::Expired {
            for (h, &u) in v.holders.iter().filter(|(h, _)| v.rollover.contains(*h)) {
                if self.always_roll.contains(h) {
                    continue;
                }
                if self.roll_terms.get(h).copied().unwrap_or(1) >= MAX_ROLL_TERMS {
                    stops.insert(h.clone(), RollStop::MaxTerms);
                } else if self.quote_ppm(u).is_some_and(|q| q > ROLL_QUOTE_CAP_PPM) {
                    stops.insert(h.clone(), RollStop::QuoteAboveCap);
                }
            }
        }
        let owed: Vec<(Addr, MicroUnits, Sompi)> = v
            .holders
            .iter()
            .map(|(h, &u)| {
                let kwh = if v.rollover.contains(h)
                    && !stops.contains_key(h)
                    && reason == CloseReason::Expired
                {
                    kwh_next.unwrap_or(v.kwh_price)
                } else {
                    v.kwh_price
                };
                (h.clone(), u, kas_for_units(u, kwh, price))
            })
            .collect();
        let total_owed: Sompi = owed.iter().map(|o| o.2).sum();
        let pay_total = total_owed.min(v.vault_kas);

        let mut paid = 0;
        let n = owed.len();
        for (i, (h, _, o)) in owed.iter().enumerate() {
            let share = if i + 1 == n {
                pay_total - paid
            } else if total_owed == 0 {
                0
            } else {
                o * pay_total / total_owed
            };
            paid += share;
            self.credit(h, share);
        }
        let miner_back = v.vault_kas - pay_total;
        // The miner's remainder goes back into their standing offer (or wallet if withdrawn).
        if let Some(o) = self.offers.iter_mut().find(|o| o.id == v.offer_id) {
            o.locked += miner_back;
            o.max_units += v.units();
        } else {
            self.credit(&v.miner, miner_back);
        }
        {
            let vm = self.vaults.iter_mut().find(|x| x.id == id).unwrap();
            vm.closed = Some(reason.clone());
            vm.holders.clear();
            vm.vault_kas = 0;
        }
        self.events.push(Event::Settled {
            vault: id,
            reason: reason.clone(),
            paid_holders: pay_total,
            miner_back,
            shortfall: total_owed - pay_total,
        });

        if reason == CloseReason::Expired {
            for (h, u, _) in owed {
                if v.rollover.contains(&h) {
                    let done = self.roll_terms.get(&h).copied().unwrap_or(1);
                    let paid = self.roll_fee_ppm.get(&h).copied().unwrap_or(0);
                    if let Some(reason) = stops.remove(&h) {
                        self.events.push(Event::RolloverStopped {
                            vault: id,
                            holder: h,
                            reason,
                            total_fee_ppm: paid,
                        });
                        continue;
                    }
                    match self.mint_term(&h, u, true) {
                        Ok(new_id) => {
                            let fee = self
                                .vaults
                                .iter()
                                .find(|x| x.id == new_id)
                                .map(|x| x.fee_ppm)
                                .unwrap_or(0);
                            self.roll_terms.insert(h.clone(), done + 1);
                            self.roll_fee_ppm.insert(h.clone(), paid + fee);
                            self.events.push(Event::RolledOver {
                                from_vault: id,
                                to_vault: new_id,
                                holder: h,
                                units: u,
                            })
                        }
                        Err(_) => self.events.push(Event::RolloverFailed {
                            vault: id,
                            holder: h,
                        }),
                    }
                }
            }
        }
    }

    /// Start a new day: record yesterday's close, publish today's day-ahead kWh price from node
    /// reports, pay nodes, and update statistics and pauses.
    pub fn new_day(&mut self, reports: &[NodeReport]) -> Option<KwhDay> {
        self.daily_closes.push(self.kas_oracle.price);
        let day = aggregate_kwh(reports, self.kwh_today);
        if let Some(d) = &day {
            self.kwh_today = Some(d.price);
            if !d.paid_nodes.is_empty() && self.node_pool > 0 {
                let each = self.node_pool / d.paid_nodes.len() as u128;
                for n in &d.paid_nodes {
                    self.credit(n, each);
                }
                self.node_pool -= each * d.paid_nodes.len() as u128;
            }
        }
        self.refresh_stats();
        self.update_pause();
        day
    }

    fn update_pause(&mut self) {
        let vol_bad = self
            .stats
            .as_ref()
            .map(|s| s.mean_abs_7d > VOL_PAUSE)
            .unwrap_or(false);
        let gap = self.kas_oracle.price.abs_diff(self.exchange_price);
        let oracle_bad = gap * PPM > ORACLE_GAP_PAUSE_PPM * self.exchange_price.max(1);
        let was = self.pause.paused;
        if vol_bad || oracle_bad {
            self.pause.paused = true;
            self.pause.clear_days = 0;
        } else {
            self.pause.clear_days += 1;
            if self.pause.paused && self.pause.clear_days >= RESTART_CLEAR_DAYS {
                self.pause.paused = false;
            }
        }
        if was != self.pause.paused {
            self.events.push(Event::PauseChanged {
                paused: self.pause.paused,
            });
        }
    }

    // ----- invariants -----

    /// All KAS in the system: wallets + offers + open vaults + node pool.
    pub fn total_kas(&self) -> Sompi {
        self.wallets.values().sum::<Sompi>()
            + self.offers.iter().map(|o| o.locked).sum::<Sompi>()
            + self.vaults.iter().map(|v| v.vault_kas).sum::<Sompi>()
            + self.node_pool
    }

    /// M-watt units still outstanding anywhere.
    pub fn outstanding_units(&self) -> MicroUnits {
        self.used_units()
    }

    /// Units outstanding in terms that should already have ended. Must always be zero after a tick.
    pub fn overdue_units(&self) -> MicroUnits {
        self.vaults
            .iter()
            .filter(|v| v.closed.is_none() && v.ends_at <= self.now)
            .map(|v| v.units())
            .sum()
    }
}
