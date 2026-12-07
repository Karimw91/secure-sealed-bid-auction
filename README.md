# Secure Sealed-Bid Auction with 3-Party MPC

A privacy-preserving sealed-bid auction in Python. Bidders hide their bids behind commitments, prove that each bid is in a valid range, and split it into secret shares held by three servers. The servers then find the highest bid by comparing shares, and only the winner and the winning amount are revealed.

Built as a team project for the Cryptography course at the German International University (2025).

## How it works

```
Bidder                                   Servers S1, S2, S3
------                                   ------------------
1. Commit:   C = g^b · h^r  (mod p)
2. Prove:    b is in [min, max]  ──────► verify proof, reject invalid bids
3. Share:    b = s1 + s2 + s3 (mod p) ─► S1 gets s1, S2 gets s2, S3 gets s3
                                         4. Compare bids on shares only
                                         5. Reveal winner ID + winning bid
```

| Step | Technique | File |
|---|---|---|
| Hide and bind each bid | Pedersen-style commitment over a 127-bit prime field | `commitments.py` |
| Reject out-of-range bids | Simplified non-interactive range proof (SHA-256, Fiat–Shamir style) | `zkproofs.py` |
| Split bids between 3 servers | Additive secret sharing mod p | `secretsharing.py` |
| Find the highest bid | MPC add/sub/compare/argmax on shares | `mpc.py` |
| Run the auction | Registration, accept/reject with reasons, report | `auction.py` |

**Comparison without revealing bids:** each server subtracts its two shares locally (`a_i − b_i mod p`). Only the *difference* `a − b` is reconstructed, and its sign (above or below `p/2`) says which bid is larger. Individual losing bids are never reconstructed.

## Run it

Requires Python 3.9+ and no external packages.

```bash
python auction.py      # runs the three example auctions
python -m unittest     # runs the tests
```

Example output:

```
=== Example 3 ===
Accepted bids: [{'bidder_id': 'c2', 'bid': 999}, {'bidder_id': 'c3', 'bid': 999}, {'bidder_id': 'c4', 'bid': 700}]
Rejected bids: [{'bidder_id': 'c1', 'bid': -10, 'reason': 'out_of_range'}, {'bidder_id': 'c5', 'bid': 2000, 'reason': 'out_of_range'}]
Winner: c2 Winning bid: 999
```

## Limitations

This is an educational implementation that follows the simplified protocol in the course specification. It is not production cryptography:

- The commitment uses a multiplicative group mod a prime instead of an elliptic curve, and `g` and `h` are chosen at random.
- The range proof is simplified. The verifier re-checks the bid itself, so it is not truly zero-knowledge. A real system would use Bulletproofs or a similar proof.
- Comparison reveals the difference between two bids, and `mpc_mult` reconstructs its inputs. Real MPC protocols use bit decomposition or Beaver triples to avoid this.
