# M-watt specification (v0.1)

Wording: M-watt is a **volatility-resistant energy token**. It is never described as a stablecoin,
pegged, dollar, savings, investment or yield product.

Amounts are integers: KAS in sompi (1 KAS = 10^8), prices in nano-dollars, M-watt in micro-units
(1 M-watt = 10^6). Rates are parts per million (ppm). The reference implementation is `mwatt-core`.

## 1. Prices

```
KAS_per_unit = kWh_price / KAS_price
```

- **KAS price:** the miner-voted median oracle. It may move at most 25% per elapsed hour toward the
  voted median (`KasOracle::update`).
- **kWh price:** oracle nodes fetch the published day-ahead price for the term day from three grid
  operators with open data terms, NYISO (New York), ERCOT (Texas North hub) and CAISO (California SP15),
  and submit it with a zkTLS proof. Take each node's median across hubs,
  then the median across nodes with valid proofs. Clamp to +/-20% of the previous day
  (`aggregate_kwh`). The price is fixed at mint for the whole term.
- Miners vote only the KAS price. Exchange prices are used only for the oracle pause. No price is
  ever read from the M-watt pool.

## 2. Backing offers

A miner locks KAS in an offer covenant stating `max_units` and `min_fee_ppm`. Unused KAS can be
withdrawn at any time. A mint uses the cheapest acceptable offer (lowest `min_fee_ppm`, then oldest)
that has enough KAS and capacity. At settlement, the miner's remainder returns to the same offer.

## 3. Mint

```
user_lock  = KAS_per_unit(mint) x units
miner_lock = user_lock / 2
fee_kas    = user_lock x fee_ppm
vault_KAS  = user_lock + miner_lock            (1.5x)
ends_at    = now + term_hours
```

The holder pays `user_lock + fee_kas`. The fee is computed and shown before the holder confirms and
is locked for the term. Of `fee_kas`, 8% goes to the node pool and the rest to the backing miner.
Minting is refused while paused or when no offer can back the units.

## 4. Fee

```
vol_ratio = vol_7d / vol_90d
window    = clamp(round(60 / vol_ratio^2), 14, 60) days
term      = clamp(round(24 / vol_ratio), 18, 24) hours
trend     = max(0, -mean(daily KAS % change, last window days) - 2 x std / sqrt(window))
util      = used / (used + offered)
fee_term  = max(0.005%, 0.05% + 1.0 x trend + 0.05% x min(util, 0.8) + 2.0% x max(0, util - 0.8))

The trend term only counts a fall larger than daily noise (two standard errors), so holders do
not pay for random swings in a flat market. The formula is the minimum fee: each miner quotes
his own fee per term (`min_fee_ppm` on his offer), and a mint uses the cheapest quote among
miners with enough backing, lifted to the formula if it is below it. Miners who expect a falling
market charge more; competition sets the price. The usage fee is unchanged.
```

Usage fee: every on-chain send pays part of the network's electricity per on-chain transaction,
in tenths by size: `fee = full x min(10, ceil(M-watt moved / 100)) / 10` (1-100 M-watt pay a tenth,
1,000 and up pay it all), counting only what is transferred (not change). The full fee is fixed
in kWh at mint:
`fee_kwh = hashrate (30-day avg) x fleet J/TH x 1 hour / on-chain transactions per hour (30-day avg)`,
converted to KAS at the term's kWh and KAS prices. Lower hashrate lowers it; more traffic lowers
it. Oracles report hashrate and the transaction count (3 of 5 must agree). About 1.2 kWh
(~2.2 KAS) at December 2026 figures (224 PH/s, ~110 J/TH, ~20,000 transactions an hour).

## 5. Early close

```
backing = vault_KAS x KAS_price_oracle / (units x kWh_price_term)
```

If `backing <= 110%` the vault settles immediately at the oracle price. Exchange prices never
trigger a close.

## 6. Settlement

At `ends_at` the KAS price used is the **4-hour time-weighted average** of the oracle, so a flash
move in the final hour cannot swing a payout. An early close uses the current oracle price.

```
owed      = units x kWh_price / KAS_price_settle   (per holder)
paid      = min(vault_KAS, sum(owed))              (holders pro rata)
miner_get = vault_KAS - paid
```

All units of the vault are destroyed. No unit may remain after `ends_at`. If `paid < sum(owed)`
the holders split the whole vault and the miner receives nothing. Nobody tops up the vault and no
outside party covers a shortfall.

## 7. Rollover

Holders who opted in start a new term in the same step with the same unit count. Rolling holders
settle at the newest published day-ahead kWh price. If the new term cannot open (paused, or no
backing), those holders keep their settlement in KAS.

## 8. Pauses

Checked once a day:

- volatility pause: mean absolute daily KAS move over 7 days > 10%,
- oracle pause: |oracle - exchange| / exchange > 5%.

While paused, no new terms open; running terms finish normally. Minting restarts after 3 clear
days in a row.

## 9. Node rewards

Each day the node pool is split equally among nodes whose proven price is within +/-2% of the
median. Nodes with no proof or an outlier price receive nothing that day.

## 10. Pool

Constant product with a 0.3% fee kept in the pool:

```
amount_out = y x (dx x (1 - fee)) / (x + dx x (1 - fee))
```

Every swap carries a minimum-received limit. Liquidity shares redeem pro rata. Pool-held M-watt is
minted across the day so a slice expires each hour; expiring units are rolled over from trading
fees, or settle into KAS inside the pool if no miner backs them. There is no front-end: access is
through a locally signing command-line tool and this specification.

## 11. Vault covenant (v0, `mwatt-covenant`)

A P2SH output per term. The settlement transaction's signature script pushes `P D sigB sigA path`:
`P` = KAS price in sompi per US dollar (4-hour average), `D` = the DAA score it applies to,
`sig_0..sig_{n-1}` = one slot per oracle key (empty if that oracle is absent); at least
`threshold` (e.g. 3 of 5) must be valid Schnorr signatures over `blake2b256(P8 || D8)`, each slot
checked against its own key, so one oracle cannot fill several slots.

- Vault must be input 0 (one vault per transaction).
- Transaction lock time >= `D` (`OP_CHECKLOCKTIMEVERIFY`).
- At least `threshold` oracle signatures valid (`OP_CHECKSIGFROMSTACK`, one per key).
- `owed = (P / 1000) x value_micro_usd / 1000`.
- Path 1 (expiry): `D == ENDS_AT`. Path 0 (early close): `P` and `D` must equal the
  current **price beacon**'s (input 1, covenant id fixed in the vault, spent and recreated in the
  same transaction), `D >= OPENED_AT`, and `vault x 100 <= owed x 110`. A lock-time window alone
  cannot stop replays (Kaspa lock time is only a lower bound); the beacon can, because once the
  oracles post a newer price the UTXO holding the old one no longer exists.

### Price beacon (`mwatt-covenant::beacon`)

One UTXO, redeem script `<P> <D> BODY`, its own covenant id. **Use** (anyone): output `k`
recreates it exactly (same script, covenant id, at least the same KAS). **Update**: `threshold`
oracle signatures over `blake2b(P'8 || D'8)` with `D' > D`; output 0 is the beacon with the new
header. Exactly one beacon input and one beacon output in either path, so it cannot be split.
Oracles post about once a minute; if they stop, early closes use the last posted price.
- Output 0: holder's script, amount >= `min(owed, vault)`.
- Output 1: miner's script, amount >= `vault - paid - FEE_MAX` (skipped if that is not positive).

Anyone may submit. Later versions: M-watt units as a covenant-ID token (KIP-20) with many holders
per vault, and a ZK proof only once Kaspa has a sound, hash-based verifier
(BN254/Groth16 was deprecated in December 2026).

## 11b. M-watt token v2 (`mwatt-covenant::token`)

Each token UTXO: P2SH of `<owner, 32 bytes> <units, 8 bytes> <kind: OP_1 | OP_2> <miner key, 32
bytes> <fee rate, 8 bytes> BODY`, carrying the M-watt covenant id (KIP-20). The miner key and fee
rate are the vault's terms, copied unchanged into every output.

- **Usage fee:** every transfer pays `rate x min(10, ceil(units / 100,000)) / 10` sompi on the
  units **transferred** = what output owners gained: for each output, its units minus what the
  transaction's M-watt inputs held for the same owner (two outputs to one owner count together),
  floored at zero. Change back to yourself and splitting your own coin are free; merging someone
  else's coin into yours is charged. Burns pay nothing. The fee is (`rate` from the vault's terms) into the backing miner's **fee box**: the box is the transaction's last
  input and comes back as its last output holding at least `old + fee`. Pool-owned reserves are
  not charged; the trader's side of a swap is. (A separate fee output would be far too small for
  Kaspa's storage-mass rule, KIP-9.)
- **Fee box** (`mwatt-covenant::feebox`, redeem `<miner key> BODY`): deposit (anyone) requires it
  to be the last input and recreated as the last output with at least as much KAS; withdraw needs
  the miner's signature and leaves a box with at least 1 KAS, so holders can always pay. A miner
  may keep several boxes to avoid queueing on one UTXO.

- Kind 1 (key-owned): spending needs the owner's Schnorr signature.
- Kind 2 (covenant-owned): owner is a covenant id; spending needs an input of that covenant in the
  same transaction (how the pool or a vault holds M-watt).
- Up to 3 M-watt inputs may merge; each is authorized by its own owner.
- Exactly `n` (1 or 2) M-watt outputs, each with a script rebuilt on chain from the same BODY, the
  same covenant id, and the first M-watt input as authorizer.
- Every amount > 0; total input units == total output units.

- `n = 0` burns: no M-watt outputs at all (used to redeem against a vault).

## 11c. Multi-holder vault v1 (`mwatt-covenant::multi`)

Vault: P2SH of `<T: token covenant id> <outstanding units, 8 bytes> REST`, carrying its own
covenant id. Redemption (any holder, any order, alone or batched): vault is input 0; every `T`
input is burned (no `T` outputs); `B` = burned units read from the tokens' scripts; oracle price
signed for exactly `ENDS_AT`; output 0 >= `min(owed(B), vault x B / outstanding)`; if units remain,
output 1 = the vault rebuilt with `outstanding - B`, same covenant id, >= `vault - paid - FEE_MAX`;
otherwise output 1 pays the miner the remainder. Units are thousandths of an M-watt.

Not yet: early close for multi-holder vaults, on-chain-enforced minting (wallets check at mint
that `T` and `outstanding` match the tokens created), and a miner sweep for units never redeemed.

**Early close (path 0).** Before term end, holders may redeem the same way at the current beacon
price (the beacon is the transaction's last input, spent and recreated) when that price shows the
whole vault backed at or below 110%: `vault x 100 <= owed(O) x 110`, and `D >= OPENED_AT`. Each
early redeemer gets `min(owed(B), vault x B / O)`, so no one is paid ahead of the others; the
miner's remainder still leaves with the last redemption. Early close requires `D < ENDS_AT`
(after the term, the term-end price applies to everyone).

**Miner sweep (path 2).** After the term (term-end oracle price, `D == ENDS_AT`), with no M-watt
inputs: output 0 is the vault again (same script and units outstanding) holding at least
`keep = owed(O)`, output 1 pays the miner at least `vault - keep - FEE_MAX` (> 0). Holders who
have not redeemed lose nothing; a second sweep finds nothing to take.

## 11h. Rollover guardrails (wallet / `mwatt-core`)

Rollover is opt-in. It runs at most 3 terms in a row (with the usage fee included, past three days at the
minimum a USDT round trip is cheaper) and stops early if the next term would cost more than 0.245% (where a day of
M-watt plus a transfer costs about the same as a USDT round trip). A stopped holder is paid at the ending term's kWh
price like any other holder, and the wallet reports the fees paid over the rolled terms beside the
USDT cost. Minting again renews it. The trading pool is exempt and always rolls, paid from its
trading fees. On chain a rollover is a redemption and a new mint in one transaction, so these are
wallet rules, not covenant rules.

## 11g. Miner offers and the fee market (`mwatt-covenant::offer`)

Each miner's backing waits on chain in an **offer** UTXO: `<quote_ppm8> <miner_key32> BODY`. The
quote is his fee per term. Anyone can mint against an offer without the miner's signature; the
offer's script checks the mint:

- the offer is input 1 and the current price beacon is input 2, and the mint uses the beacon's
  price `P` and DAA score `D` (the beacon is a single continuing UTXO, so this is the latest price);
- the term starts no earlier than `D` and ends within 24 hours of it;
- the miner locks exactly half of what holders are owed at `P` (`owed(O) / 2`), and the offer
  continues at output `k` with what is left (at least 1 KAS);
- the term fee is at least `owed x max(quote, F) / 1,000,000`, where `F` is the oracles' minimum
  fee published in the beacon header (`<P8> <D8> <F8>`, signed with the price);
- output 0 is this miner's vault (rebuilt from the per-mint fields and the miner's fixed vault
  code) holding at least `owed + miner lock + 92% of the fee`.

The vault keeps its per-mint fields (kWh price, term start and end, fee) in a fixed block at the
start of its code, so the rest of its code is the same for every vault of one miner and the offer
can rebuild it. The miner raises, lowers or withdraws his quote at any time with his signature;
doing so spends the offer, so a pending mint against the old quote simply fails and can't be
overcharged. A script can't see other UTXOs, so choosing the cheapest offer is the wallet's job;
the minimum is enforced on chain through `F`, and a quote below it is lifted to it.

Default quote: a miner's wallet suggests a steady 6.4% a month (about 0.213% a day) in every
market, never below the minimum. M-watt is built for value that stays on Kaspa: one day stays
under a USDT round trip, and on 2026's real KAS prices the default kept miners ahead through a
-50% year. Miners may quote lower or higher, or stop backing, as they choose. The miner can quote lower or higher. Wallets show him the comparison with a USDT round
trip (about 0.3% once): a quote of `q` per day is cheaper than USDT for `0.3% / q` days of
protection; past that, holders use USDT, and at those times that is the best choice for them.

## 11f. Term fee and the oracle nodes' fee box (`mwatt-covenant::nodebox`)

The holder pays the term fee at mint. 92% stays in the vault (the miner receives it with the
remainder); 8% is deposited into the oracle nodes' fee box, spent and recreated as the mint's last
input and output. The vault script records the term fee, and `verify_mint` checks that the box
gained at least 8% of it. The node box accepts deposits from anyone; withdrawing needs signatures
from a threshold of the oracle operators (e.g. 3 of 5) and always leaves at least 1 KAS.

## 11e. Mint and supply check (`mwatt-covenant::mint`)

One transaction mints the vault (output 0, its own genesis) and every M-watt token (outputs
1..=k, one genesis group) from the miner's funding input. Kaspa does not constrain a genesis
transaction, so supply cannot be capped by a script; instead the token id commits to it: `T =
covenant_id(funding outpoint, [(index, value, script) of each token output])`. `verify_mint` (run by
any wallet once, on that one transaction) checks that every output bound to `T` is listed and `T`
is their genesis id, that each output is P2SH of a shown M-watt redeem script, and that the vault's
header is `(T, sum of units)`. After that, the token covenant conserves units, so the vault's
`outstanding` always equals the units in existence.

## 11d. Pool covenant v1 (`mwatt-covenant::pool`)

Pool UTXO (P2SH, covenant id `P`, KAS reserve = its amount) plus one M-watt UTXO owned by `P`
(kind 2, reserve `y`). Swap layout: inputs 0 pool, 1 pool's M-watt, 2+ trader; outputs 0 pool's
M-watt (`y'`), 1 trader's M-watt or KAS, 2 pool again (`x'`). The pool script requires: output 2
has the same script and covenant id; input 1 is M-watt owned by `P`; its claim for output 0 is
owned by `P`, kind 2, `n >= 1`; and constant product with a 0.3% fee: KAS in ->
`(x + 0.997 dx) y' >= x y`, else M-watt in -> `x' (y + 0.997 dy) >= x y` (KAS scaled by 10,000
sompi to fit 64 bits; pools up to about 90,000 KAS).

**Liquidity (v2).** The pool redeem script is `<outstanding shares O> REST`; every spend rebuilds
output 2 with the new `O'` and requires the same covenant id. Liquidity positions are **receipts**
(`<shares> <owner key> RECEIPT_BODY`) carrying covenant id `P`, so only the pool can create them;
a receipt is spendable only by its owner, as a non-first input next to the pool. Paths (pushed
first in the pool's signature script):
- `0` swap: `O' = O`; exactly one `P` input and one `P` output (no receipts touched).
- `1` add (`m`, owner): `x' > x`, `y' > y`, `m > 0`, `m (x/S) <= O ((x'-x)/S)`, `m y <= O (y'-y)`;
  receipt for `m` shares to that owner at output 1; `O' = O + m`.
- `2` remove: the receipt (`b` shares) is input 2; `b <= O`; `ceil((x-x')/S) O <= b (x/S)`;
  `(y-y') O <= b y`; `O' = O - b`. Swap fees stay in the reserves, so each share's claim grows.
The first provider's receipt and the starting `O` are set when the pool is created (check them
before using a pool).

## 11i. Round collector: the oracle as pure math (`mwatt-covenant::collector`)

The oracle price is computed by the covenant from what registered nodes submit. Nodes never
agree with each other and nobody chooses which prices count.

- **One collector UTXO per round** holds the registered node keys, the round number `R`, its
  close DAA score, a sorted list of the prices submitted so far and one flag per node.
- **Submit:** node `i` signs `blake2b(R8 || p8)` and spends the collector, inserting `p` at a
  position that keeps the list sorted. The covenant checks the signature against key `i`, that
  node `i` hasn't submitted this round, and the sort order. One submission per node per round.
- **Close:** allowed once the transaction's lock time reaches the round's close (CLTV, never
  early) with at least 3 prices. The covenant drops `floor(n/8)` prices from each end (12.5%
  each side) and averages the rest. The next round's collector, empty, carries that average as
  the latest price `PLAST` for DAA `DLAST` = this close.
- **Never split:** one collector in, one out, on every spend.
- Late submissions (after the close time but before someone closes) still count; the round
  ends when it is closed.

Measured on rusty-kaspa's engine (tests/collector.rs), at the smallest compute budget each step
needs, fee at 100 sompi/gram + 10%:

| Nodes per collector | Redeem | Submit mass | Submit fee | Close mass |
| --- | --- | --- | --- | --- |
| 32 | 2.9 KB | 13,012 | 0.014 KAS | 12,724 |
| 64 | 5.4 KB | 22,744 | 0.025 KAS | 22,452 |
| 128 | 10.2 KB | 42,216 | 0.046 KAS | 41,924 |
| 250 | 19.8 KB | 80,288 | 0.088 KAS | 79,988 |

**Cap: 64 nodes per collector (`MAX_PER_ROUND`).** The 100,000 mass limit would allow about
300, but 64 already gives about 0.02% accuracy (simulation) at about 0.025 KAS per submission.
More nodes run as several collectors per round (combined afterwards) or a rotating committee
of 64.

Still to build: a registry with deposits (so "any node" can't mean any number of fake nodes),
commit-reveal (so late submitters can't copy the middle), paying the nodes in the middle from the
node fee box at close, reading `PLAST` from offers and vaults in place of the beacon, a launcher
that checks the collector's genesis creates exactly one collector, and a stale switch.

## 11j. Peer-to-peer design (target; replaces the shared beacon)

Chosen after review (two questions: a twin beacon at genesis, and minting at a stale price for a
term that already ended). Both come from one shared price UTXO, so the design removes it.

| Moment | Price | Shared UTXO |
| --- | --- | --- |
| Start | User proposes the KAS price; a miner or his bot co-signs the mint only if it is within 1% of his own price. No match: the request expires. The bot refreshes its offer UTXO every minute or so, which voids old signatures. | none |
| 110% early close | Node signatures for round r showing backing <= 110% move the vault to *closing*. For a challenge window (about 10 minutes, CLTV) anyone may cancel it with 48-of-64 signatures for a newer round above 110%; otherwise it pays out at round r's price, holders first. | none |
| End (18 or 24 h) | At least 48 of the round's 64 node signatures for the round the term ends in; the covenant drops 12.5% each side and averages the rest. A price signed for an exact round is harmless to replay. | none |

Nodes: registered in a registry covenant with a 5,000 KAS refundable stake (lowered from 50,000 on 1 Jan 2027) (raised as volume
grows), 64 per round (random committee when more join). Each node signs one price per round: its
own 30-minute average over several exchanges, bound to the round number. Signatures are messages,
not transactions. Outliers and no-shows are not paid for that round; nodes in the middle are paid from
the 8% node share.

Costs (KAS $0.03; 100 sompi/gram + 10%; one signature check ~1,000 mass):

| Who | What | Cost |
| --- | --- | --- |
| Node | Join / leave the registry | one small transaction each, about 0.01-0.02 KAS |
| Node | Signing each round | no transaction; a server or an existing Kaspa node |
| Settler (paid from the vault) | Settlement checking 48 signatures | about 0.05 KAS (~$0.0016) |
| Challenger (miner bot) | Cancelling a stale early close | about 0.05 KAS |

One transaction fits roughly 90 signature checks, so a settlement checks one round (48 of 64).

Who may act (only the two parties; the covenant decides):

- **Miner bot** (ships with the miner software): signs mints within 1%, refreshes the offer
  (expiry), closes its vaults at 110%, challenges a stale close.
- **User's wallet** (built in, no setup): triggers the 110% close and settles at term end.
- **No third-party keepers.** Early close, challenge and settlement need the holder's or the
  miner's signature. When the two disagree, the covenant is the tie-breaker: it takes the node
  signatures (bell-curve trimmed mean) and a newer round overrides an older one.
- Risk accepted: if both parties are offline during a crash, no one closes at 110%. The miner has
  the strongest reason to keep his bot running (his backing is what is lost first).

Built: **settlement from node signatures** (`mwatt-covenant::p2p`, tests/p2p.rs, 12 tests). The vault
holds the committee hash fixed at mint; the holder or the miner settles after CLTV(ends) with the
64 keys and at least 48 signed prices sorted low to high; the covenant checks every signature,
refuses a reused slot or an unsorted list, takes the median, and pays the holder first. Measured: 48 signatures = mass 66,860 (0.074 KAS), 64 = mass 83,981 (0.092 KAS), under
the 100,000 limit. Cherry-picking: with quorum 48 the settler could pick the 48 friendliest of
64 honest prices and move the price about 0.07% (56: 0.04%, 64: 0); raising the quorum trades
that for needing more nodes online.

Built: **node stake** (`mwatt-covenant::stake`, tests/stake.rs, 8 tests). No shared registry UTXO:
the registry is every UTXO with the stake code, one per node, holding at least 5,000 KAS. The
node starts its own stake by sending to its stake address; nothing to twin. Exit: the node signs,
the stake moves to an exiting state; withdraw only once that UTXO is 7 days old (CSV). **No
slashing:** a stake is never taken or burned. A node that doesn't do the work, or lands outside the
middle, just isn't paid that round; one that signs two prices for one round can be left out of
future committees (the two signatures are public proof). The minimum stake can rise with M-watt
volume (wallets enforce it). Committees can be sampled across several groups of nodes
("clusters") for diversity. Wallets and miner
bots read the live stakes when they agree a vault's 64-node committee at mint.

Built: **challenge-window early close** in the same P2P vault (tests/p2p.rs, 22 tests in all).
Paths: 0 settle, 1 close (median for a round OPENED <= r < ENDS, CLTV(r), backing <= 110%: the
vault moves to *closing* with r and that price), 2 challenge (a newer round r' > r with backing
above 110%: the vault reopens), 3 finalize (after CLTV(r + 10 min): pay at the stored price). Only
the holder or the miner may spend. Measured mass: settle/close/challenge with 48 prices about
68,000; finalize about 49,000 (all under 100,000).

Built: **peer-to-peer mint** (`mwatt-net::cov::build_p2p_mint`, lifecycle test): the user's coins
(user signs), the miner's offer (miner signs through its miner path) and the node fee box (deposit)
in one transaction at the agreed price; outputs the P2P vault (owed + half again + the miner's 92%
of the term fee), the offer's continuation, change and the fee box plus the nodes' 8%. Without the
miner's signature the offer can't be used. Transfers: the P2P vault itself is the M-watt position (path 4). The holder moves any number of
units to a new key: output 0 is a vault for the new holder with those units and their pro-rata
KAS, output 1 the rest for the old holder; the usage fee (fixed at mint in sompi, one tenth per
100 M-watt moved, all of it from 1,000 M-watt) goes into the miner's fee box (last input and last
output). The vault header now carries units, the kWh price and the fee instead of a dollar value.
The trading pool still works only with the older token vault.

Adversarial pass (tests/p2p.rs "attack_" and "edge_" tests, 12 more): a different committee, out-of-range
slots, a junk extra signature, transferring 0 or more than held, transferring during a close,
closing at/after the term end, finalizing or challenging an open vault, the holder posing as the
miner, and rewriting terms (end, kWh price, committee, holder) in a transfer or close are all
refused. **Bug found and fixed:** owed x price could overflow 64 bits if KAS collapsed, which would
have made the vault impossible to spend; owed is now computed capped at the vault (the holder gets
the whole vault) without overflow. Tightened after the pass: **quorum 56 of 64** (a settler cherry-picking the friendliest prices
moves the price about 0.04% instead of 0.07%) and **FEE_MAX 0.1 KAS** (a 56-signature settlement
measures mass about 77,500, fee about 0.085 KAS, so the most a holder can shift from the miner's
remainder is about 0.015 KAS).

Fallbacks (after the bad-actor simulation showed 9 non-signing nodes could freeze settlement):
**late settle** (path 5) after ENDS + 24 h needs only 33 of 64 signatures, and **mutual** (path 6)
lets the holder and the miner both sign any split at any time, with no oracle. Trade-off measured:
a settler cherry-picking 33 of 64 holds up to 16 colluding liars (0.44% off) but 17 capture it, so
the late path is a backstop only; either party can settle with 56 signatures from the moment the
term ends, and the miner bot and wallet watcher should do so. Liveness: settles on time with up to
8 nodes silent, and after 24 h with up to 31 silent.

Finalize re-pricing (after the full crash simulation): finalize no longer pays at the stored
close price. It needs 56 committee reports for exactly round CR + 10 min, so the holder is paid at
the price when the window ends, not the stale one, and nobody can choose the round. Nodes now sign
a 5-minute average (was 30), so a close in a fast crash is priced near the real price. Simulated:
-60% in an hour pays $89.88 (was $64.82); flash -40% that stays pays $91.69 (was $83.30); normal
days unchanged.

Trading with P2P vaults: the constant-product pool does not port. P2P vaults are separate
agreements (each with its own miner, end time and a key as holder) that expire daily, so they are
not one fungible token a pool could hold. Replaced by **peer-to-peer trades**: the buyer pays KAS
and receives part of the seller's vault in one transaction through the existing transfer path
(`trade_propose` by the buyer, `trade_accept` by the seller, who checks the payment and the vault
split before signing). Atomic, no pool, no server, no covenant change. The legacy multi vault also
got the overflow-safe owed (capped at the vault).

13-node committees (after the first testnet settle was refused): Kaspa nodes do not relay an
input whose redeem script holds more than 15 signature checks, counted statically
(`p2sh_sig_scanner`, from-stack checks included). The 64-slot vault had 66, so every path was
non-standard. Each vault is now priced by **13 nodes picked from the staked registry** at mint:
11 of 13 settle on time, 7 of 13 after 24 h; 13 + holder + miner = exactly 15 (a test guards it).
The pick is commit-reveal: the wallet commits to a nonce, the miner bot reveals its own, the
wallet reveals, and the mix selects 13 distinct registry nodes; both check it, the vault stores
the committee hash. Capture needs 6 liars in one vault's 13; with random picks, if 10% of the
registry lies a given vault has a 0.09% chance of that (20%: 3%). Upgrade path: a threshold
signature from 64+ nodes (one check on chain).

Batch collection (replaces the 13-node committees the same day): every registered node counts.
The vault stores a **tally** in its own header: the round, a sorted list of up to 64 prices and a
flag per registry node. Path 7 **collect** adds up to 13 signed prices per transaction (13
signature checks + holder/miner + mutual = 15, the relay limit), so the whole registry fits in 5
batches. Anyone may add a batch (reports are node-signed; the adder pays about 0.04 KAS), both
bots add everything they can fetch, and settle and finalize wait a 10-minute collection window,
so no settler can pick a friendly subset: the price is the median of every node that signed.
Quorum 33 of 64 (22 after 24 h). A newer round resets the tally, an older one is refused; close,
challenge and finalize read the tally too, and finalize needs a fresh full tally for exactly
CR + 10 min. Capturing a vault now takes a majority of the whole registry. Costs: collect 0.041
KAS per batch, settle 0.028 KAS; all 64 nodes about 0.23 KAS per vault.

On-chain order book (replaces the pool for P2P vaults): the vault header gains ASK (sompi per
whole M-watt, 0 = not listed). Path 8 **list** (holder signs; open, no tally) sets or clears it.
Path 9 **take** (anyone, no signature): output 0 is the taker's part (unlisted), output 1 the
seller's remainder still listed at the same ask, then an output paying the seller at least
ceil(ask x units / 1000), the usage fee to the miner's fee box last. Buy side = miner offers.
No new signature checks (still 15).

Settlement fees, split: settling one vault with all 64 nodes costs about 0.233 KAS in network fees
(5 collect batches + the settle). The user pays half at mint (about 0.12 KAS, added to the vault
and reaching the miner at payout); the miner's bot settles at term end and pays the fees, so each
side pays half. The holder's watcher waits 5 minutes for the miner's bot and then settles itself.
Smallest mint: $10 of kWh value (below that the fees are too large a share). Still cheaper than a
USDT round trip for any vault above about $3.

Node fees to the registry: the nodes' 8% now goes to a **registry fee box** (`regbox`), not the
3-of-5 operator box. Anyone deposits (the mint does); anyone pays it out: outputs 0..63 pay each
registry key an equal share of (box - 1 KAS kept - 0.1 KAS fee) / 64, which must be at least
10 KAS (KIP-9 storage mass). No signature checks; payout fee measured at 0.075 KAS. An equal split
is a simplification: a node that stops signing still gets paid until it leaves the registry.

Wallet: a folder keeps every vault it holds or backs (`mwatt-vaults.txt`, pruned against the
chain), shows one total, and the bots loop over all of them.

Build list: (1) peer-to-peer mint flow (miner co-signs through the offer's miner path; bot and
CLI), (2) stake registry, (3) settlement from 48-of-64 node signatures with the trimmed mean,
(4) challenge-window early close, with early close, challenge and settlement limited to the
holder's or the miner's signature. Round collector (11i) is built.


**Price math: the median (changed from a 12.5% trim).** The covenants take the middle price of the
reports (or the average of the two middle ones). Simulated with 48 reports: honest accuracy about
0.03% (a 12.5% trim: 0.025%), and it stays within about 0.35% with up to 23 of 48 nodes lying, where
a 12.5% trim is already off by 1.2% at 10 liars. The design assumption is therefore "more than half
the committee is honest", not "at most 12.5% liars".

## 11k. Old beacon mint removed (credit: goonboycrypto)

Offers used to have a **back** path: anyone could mint against a miner's offer with no miner
signature, at the price in the shared oracle beacon. goonboycrypto found two holes in it:

1. **Second beacon at genesis.** The beacon's "one in, one out" rule applies only when it is
   spent, not when it is created, and offers checked only the covenant id. The beacon's creator
   could create two copies under one id and keep one with an old price. (Kaspa's covenant id
   hashes the genesis outpoint and the number of authorized outputs, so a single copy can be
   proven off chain, but the offer script could not check that.)
2. **Stale price, ended term.** The offer checked `D <= opened < ends <= D + 24h` against the
   beacon's own DAA, not the chain's current time. Kaspa lock time is only a lower bound, so a
   script cannot say "not after": if the oracles stalled, a mint could use the last price with a
   term already over, picking against the miner with hindsight.

Fix: the back path is deleted. An offer now has one path, the miner's signature, and every
mint is `p2p-mint`, signed by both holder and miner; the miner's bot sets the term from live
chain time and refuses a price more than 1% from its own. Test
`nobody_can_mint_against_an_offer_without_the_miner`.

## 12. kWh price proof (v0, `mwatt-zk`) - research demo, do not deploy

On 6 December 2026 the Ethereum Foundation advised that BN254 should be treated as insecure, and
kaspa-txscript 2.3.0 deprecates `OP_ZKPRECOMPILE` for new scripts. The covenants therefore rely on
oracle signatures (section 11). The circuit below is kept so its logic can move to a sound,
hash-based proof system later.


Groth16 over BN254, verified on Kaspa with `OP_ZKPRECOMPILE` tag `0x20`. Public inputs, in order:
`price`, `prev`, `day`. Private witness: the three hub prices. Constraints: `price` is one of the
hubs and their median; `0.8 x prev <= price <= 1.2 x prev`. The proof cannot be reused for another
day or price. Setup here is for testing only; a deployment needs a multi-party trusted setup.

Next, once a sound verifier exists: a zkTLS proof that the hub prices came from the NYISO, ERCOT
and CAISO sites. Until then: the covenants accept a threshold of independent oracle signers (e.g. 3 of 5).

## 13. Invariants (tested)

1. No KAS is created or destroyed: wallets + offers + vaults + node pool is constant.
2. No unit outlives its term.
3. Holders are paid before the miner.
4. The fee a holder pays is the fee shown at mint.

## 14. Open items

- **Data terms:** PJM's Data Miner terms forbid redistribution without PJM membership, so PJM is not
  used. Confirm the current terms of NYISO, ERCOT and CAISO before any launch.
- Covenants (KIP-17), proof verification (KIP-16) and covenant IDs (KIP-20) are live since the Toccata hard fork (June 2026). The vault covenant is in `mwatt-covenant`; zkTLS grid-price proofs and mining proofs wait for a sound proof verifier: BN254 (Groth16) was declared insecure in December 2026 and `OP_ZKPRECOMPILE` is deprecated for new scripts.
- Holders who never redeem leave their `owed` in the vault indefinitely (no deadline yet).
- Pool receipts are not transferable yet (withdraw and re-add instead).
- The command-line tool will be added once testnet covenant support allows real transactions.
