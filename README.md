# M-watt

M-watt is a design for a **miner-backed, volatility-resistant energy token** on Kaspa.
One M-watt tracks the value of one kilowatt-hour (kWh) of electricity for a single term of
18 to 24 hours. When the term ends, the holder receives that value in KAS and the token is destroyed.

This repository is an **open-source proposal and reference implementation**. It is not a product,
is not deployed anywhere, and nobody operates it. There is no admin key, no upgrade key and no
developer fee. M-watt is not a stablecoin, is not redeemable for dollars, and promises no return.

## What is here

| Crate | What it does |
|---|---|
| `mwatt-core` | The rules engine: prices, the fee formula, miner backing offers, mint, transfer with usage fee, early close, settlement, rollover and pauses. This is the executable specification Kaspa covenant scripts must match. |
| `mwatt-pool` | The constant-product (x * y = k) KAS <-> M-watt trading pool math, with liquidity shares and slippage limits. |
| `mwatt-sim` | Crash tests run on the real rules engine. |
| `mwatt-zk` | **Research demo, do not deploy** (BN254 was declared insecure in December 2026 and Kaspa deprecated `OP_ZKPRECOMPILE` for new scripts). A Groth16 (BN254) proof that the day's kWh price is the median of the three hub prices and inside the +/-20% guard, bound to the term day. Verified inside Kaspa's script engine with `OP_ZKPRECOMPILE` (KIP-16, tag 0x20). M-watt's covenants use threshold oracle signatures (e.g. 3 of 5) instead until a sound hash-based verifier exists. |
| `mwatt-cli` | `mwatt pool ...`: a local command-line simulation of the trading pool (add/remove liquidity, quote, swap with a slippage limit). Sends nothing to any network. |
| `mwatt-covenant` | The vault as real Kaspa script (KIP-17): settlement into KAS at term end, early close at 110%, holders paid first, miner remainder, one vault per transaction, threshold oracle signatures (e.g. 3 of 5) checked with `OP_CHECKSIGFROMSTACK`, and early closes priced from an on-chain **price beacon** the oracles update, so an old dip cannot be replayed. Also the M-watt **token v2** (KIP-20 covenant ids): key-owned or covenant-owned (pool/vault) tokens, merging up to 3 inputs, transfers with change, a usage fee per transfer (the network's kWh per on-chain transaction, charged in tenths by size) paid into the backing miner's **fee box**, units conserved, no hidden outputs, rules carried into every output; burning to redeem. And the **multi-holder vault**: holders redeem their M-watt for KAS in any order or in batches, the vault rebuilds itself with the units left, pro-rata if under 100%, and the miner gets the remainder after the last redemption; early close for all holders when the beacon shows 110% or less; and a miner sweep after the term that takes only what is above the remaining holders' due. And **minting**: vault and tokens created in one transaction, with a wallet check (`verify_mint`) proving the vault's unit count equals every unit ever minted. And the **pool covenant**: KAS <-> M-watt swaps enforced on chain with constant product and a 0.3% fee kept by the pool, plus **adding and removing liquidity**: providers get receipts for pool shares and withdraw their share of both reserves, fees included. Tested against rusty-kaspa's script engine (`kaspa-txscript` 2.3.0). |

The full rules are in [SPEC.md](SPEC.md). The design paper explains the reasoning and simulation results.

## Run it

Needs Rust 1.95 or newer (`rustup update stable`), because Kaspa's crates require it.

```
cargo test            # rules and invariants
cargo run --release -p mwatt-sim   # crash tests
cargo run -p mwatt-cli -- pool show   # trading pool CLI (local simulation)
```

The tests check, among other things, that:

- every unit settles into KAS at the end of its term and none outlives it,
- holders receive exactly one kWh of value in KAS per unit at the oracle price,
- the early close fires at 110% backing and pays holders first,
- below 100% backing, holders split the whole vault pro rata and the miner receives nothing,
- usage fees route to the backing miner on every send,
- rollover keeps the unit count, and a failed rollover turns the units into KAS,
- pauses block new mints and lift after three clear days,
- no KAS is ever created or lost.

## Status

`mwatt-core` is the rules model. Kaspa's Toccata hard fork (June 2026) activated full covenants
(KIP-17), on-chain proof verification (KIP-16; deprecated for new scripts since the December 2026 BN254
advisory) and covenant IDs (KIP-20), so the
on-chain covenants are being built in `mwatt-covenant`, tested against rusty-kaspa's script engine.
The ZK pieces (grid-price proofs, proofs of mining) come later. Use testnet only.

## Legal notice

This is a design proposal published for review. Payouts tied to commodity prices may be regulated
(for example as swaps under U.S. commodity law), and rules differ by country. Anyone who builds,
deploys or operates anything based on this code is responsible for obtaining legal advice first.
The author does not operate, host or take any fee from M-watt.

## License

MIT

## Testnet (`mwatt-net`)

`mwatt-net` talks to **your own** Kaspa testnet node, signs transactions on your computer and
submits them. Testnet only: its key file holds testnet coins and is never printed or committed.

0. **No node of your own?** Add `--public` to every command: the Kaspa resolver connects you to a
   community testnet node (e.g. `cargo run -p mwatt-net -- status --public`).
1. Or run a node (rusty-kaspa release), Testnet-10 with Toccata:
   `kaspad --testnet --netsuffix=10 --utxoindex --rpclisten-borsh=127.0.0.1:17210`
2. `cargo run -p mwatt-net -- status` (node version, network, synced?)
3. `cargo run -p mwatt-net -- keygen` then `... -- address`, and get testnet KAS from a faucet.
4. `cargo run -p mwatt-net -- balance`, `... -- send <kaspatest:address> <kas>`
5. `cargo run -p mwatt-net -- budgets` shows the compute budget declared per covenant input.
6. Price beacon: `... -- oracles-keygen` (5 local testnet oracle keys; you act as all five),
   `... -- beacon-create 0.045` (KAS price in USD), `... -- beacon-update 0.044` (3 of 5 sign,
   the DAA must move forward), `... -- beacon-show`.
7. Fee boxes and M-watt: `... -- nodebox-create` (the oracle nodes' box; 3 of 5 withdraw),
   `... -- feebox-create`, `... -- mint 100 0.045 0.025` (100 M-watt at
   $0.045/kWh, KAS $0.025; the vault and token are minted in one transaction and `verify_mint` is
   checked before sending), `... -- transfer <kaspatest:address> 30` (usage fee into your fee box).
   Miner offers: `... -- offer-create 0.2 300` puts 300 KAS of backing on offer at 0.2% a term
   (`offer-create default 300` uses the default quote, a steady 6.4% a month; each
   quote prints how it compares with a USDT round trip). `beacon-update <kas_usd> --floor 0.075`
   sets the oracles' minimum fee, enforced on chain;
   `offer-quote 0.1` lowers (or raises) it, `offer-withdraw` takes it back. `beacon-update <kas_usd>`
   then `mint-offer 20 0.045 --term 10` mints against the offer at the beacon price, with no
   miner signature: the offer's script checks the fee, the backing and the vault.
   On testnet add `--term 10` to `mint` for a 10-minute term instead of 24 hours. The mint
   charges the term fee (`--term-fee`, default 0.3%): 92% stays in the vault for the miner, 8% goes
   to the oracle nodes' box, and `verify_mint` checks the nodes were paid.
8. After the term: `... -- redeem 0.024` (3 of 5 oracles sign the KAS price for the term end; you
   get your kWh value in KAS, and the vault stays open for other holders or pays the miner the rest).
9. Pool: `... -- pool-create 50 90` (50 M-watt + 90 KAS; your receipt holds all shares),
   `... -- buy 9` (KAS in, M-watt out), `... -- sell` (sells the M-watt UTXO you hold).

Every covenant transaction `mwatt-net` builds is first run through rusty-kaspa's script engine
under the real compute-budget limits in its tests, so the node should see only valid spends.

**Compute budgets.** After Toccata every version-1 input declares a compute budget; the engine
may use `budget x 10,000` script units plus 9,999 free. A signature check costs about 100,000
units and everything else in these covenants under 10,000, so inputs declare
`2 + 10 x signatures` (`mwatt_covenant::exec::budget`). The whole test suite runs every covenant
under exactly that limit (`MWATT_UNLIMITED=1 MWATT_UNITS=1 cargo test` prints what each used).

**Small outputs are expensive (KIP-9).** Storage mass grows as 1/(output value): a 1,000-sompi
output weighs about 4 billion mass (the limit per transaction is 100,000). So every M-watt token
UTXO carries 2 KAS of dust (`mint::TOKEN_DUST`), refunded when it is spent or burned, and the pool
refuses to let its own M-watt UTXO's dust shrink. `mwatt-net` pays fees from the computed mass
(1 sompi per gram + 10%) and refuses any transaction over the limit before sending it.


## Peer-to-peer flow on Testnet-10 (no shared price UTXO)

```
mwatt-net committee-keygen                 # 64 testnet node keys; you act as the whole committee
mwatt-net nodebox-create                   # once, if not done yet
mwatt-net feebox-create                    # once, if not done yet (usage fees collect here)
mwatt-net offer-create default 300         # your backing on offer
mwatt-net p2p-mint 20 0.045 0.025 --term 10 --miner-price 0.0251
mwatt-net p2p-show
mwatt-net p2p-send <kaspatest:address> 5   # optional: send 5 M-watt; usage fee to your fee box
mwatt-net p2p-close 0.008                  # optional: KAS crashed -> start an early close
mwatt-net p2p-challenge 0.025              # optional: a newer round above 110% cancels it
mwatt-net p2p-settle 0.025                 # after the term: 48 nodes sign, paid at the median
```

## Bots (always running)

```
mwatt-net prices                          # what each exchange says KAS/USDT is
mwatt-net node-sign <0-63> [port]         # a committee node: 5-min exchange average, serves signed reports at /r/<round>
mwatt-net miner-bot --nodes mwatt-nodes.txt   # settle at term end, close at 110%, challenge unfair closes, finalize
mwatt-net watch --nodes mwatt-nodes.txt       # holder's wallet watcher (same, no challenges; warns under 125%)
```

`mwatt-nodes.txt` lines: `<index> <url> <xonly key hex>`. On testnet, `--local` signs all 64
reports in the bot itself from the exchange price, and `--price <kas_usd>` skips the exchanges
for offline tests. Bots settle the moment the term ends so the 56-of-64 path is always used; if
fewer than 56 nodes answer they retry each 10 s, and after 24 h settle with 33.

## Peer-to-peer trades (replaces the pool for P2P vaults)

```
seller:  mwatt-net p2p-sell 40 3          # offer 40 M-watt for 3 KAS -> mwatt-trade-offer.txt
buyer:   mwatt-net p2p-buy mwatt-trade-offer.txt      # signs the buyer's KAS -> mwatt-trade-proposal.txt
seller:  mwatt-net p2p-accept mwatt-trade-proposal.txt  # checks price and split, signs, submits
```

One transaction: the buyer's KAS reaches the seller and the M-watt reaches the buyer together, or
neither happens. The buyer pays the usage fee (to the miner's fee box, found on chain) and the
network fee.

## On-chain order book (replaces the trading pool)

```
holder:  mwatt-net p2p-list 0.3            # list your vault at 0.3 KAS per M-watt (p2p-unlist takes it down)
anyone:  mwatt-net p2p-take mwatt-listing.txt 3   # buy 3 M-watt; the seller is paid by the covenant, no signature needed
seller:  mwatt-net p2p-receive mwatt-take-receipt.txt   # follow what is left of the listing
send:    mwatt-net p2p-send <address> <mwatt>  then the recipient runs  mwatt-net p2p-receive mwatt-received.txt
```

Buy side = miner offers (mint at the cheapest quote); sell side = listed vaults. Partial fills keep
the rest listed at the same price. No pool, no exchange, and the price can't be changed by a buyer.

### Order-book indexer

```
mwatt-net book-serve 8170                      # anyone can run one; in memory, re-checks every listing on chain every 30 s
mwatt-net book-post http://host:8170           # post your listing (after p2p-list)
mwatt-net book http://host:8170                # live listings, cheapest first (re-checked on chain by your own wallet)
mwatt-net book-take http://host:8170 2         # pick the cheapest listing with 2+ M-watt, then p2p-take it
```

The indexer only helps wallets find listings. It holds no KAS, saves nothing, and can't fake a
listing: a listing counts only if its vault is on chain with exactly those terms.

## Many vaults per wallet, and node fees

```
mwatt-net p2p-vaults          # every vault this folder holds or backs (live on chain), with one total
mwatt-net p2p-use 2           # make vault 2 the active one for send / list / settle
mwatt-net miner-bot --local   # looks after every vault the folder backs; watch = every vault it holds
mwatt-net regbox-create       # the nodes' fee box (their 8%)
mwatt-net regbox-pay          # anyone: pays all 64 registered nodes an equal share (10 KAS each minimum)
```
