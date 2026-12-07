import secrets
from typing import Dict, Any, Tuple, List

from commitments import generate_commitment_params, CommitmentParams
from secretsharing import share_bid
from zkproofs import generate_range_proof, verify_range_proof, RangeProof
from mpc import mpc_argmax


class AuctionState:
    """
    Holds all state for a single sealed-bid auction.

    """

    def __init__(self, min_bid: int, max_bid: int, params: CommitmentParams):
        self.min_bid = min_bid
        self.max_bid = max_bid
        self.params = params
        self.p = params.p

        # Only valid, accepted bidders go here
        self._accepted_bidders: Dict[str, Dict[str, Any]] = {}

        # All rejected bidders with reason
        # bidder_id -> {"bid": bid, "reason": "out_of_range" | "invalid_proof"}
        self._rejected_bidders: Dict[str, Dict[str, Any]] = {}

    def register_bidder(self, bidder_id: str, bid: int) -> None:
        """
        Register a single bidder:
          1. Generate random blinding factor r.
          2. Try to generate a range proof:
               - If bid is outside range, mark as rejected (out_of_range).
          3. Verify the range proof:
               - If invalid, mark as rejected (invalid_proof).
          4. If everything is ok, secret-share the bid and mark as accepted.
        """

        # If bidder already attempted, don't allow overwrite
        if bidder_id in self._accepted_bidders or bidder_id in self._rejected_bidders:
            raise ValueError(f"Bidder '{bidder_id}' already registered (accepted or rejected).")

        # Step 1: choose randomness r in [0, p-1]
        r = secrets.randbelow(self.p)

        # Step 2 & 3: commitment and range proof
        try:
            proof: RangeProof = generate_range_proof(
                bid,
                r,
                self.min_bid,
                self.max_bid,
                self.params,
            )
        except ValueError:
            # Bid is out of allowed range
            self._rejected_bidders[bidder_id] = {
                "bid": bid,
                "reason": "out_of_range",
            }
            return

        # Commitment comes from the proof
        commitment = proof.commitment

        # Step 4: verify range proof (for demonstration)
        if not verify_range_proof(proof, bid, r, self.params):
            # Invalid proof: reject the bid
            self._rejected_bidders[bidder_id] = {
                "bid": bid,
                "reason": "invalid_proof",
            }
            return

        # Step 5: secret sharing of the bid among 3 servers
        shares = share_bid(bid, self.p, n_shares=3)

        self._accepted_bidders[bidder_id] = {
            "bid": bid,
            "randomness": r,
            "commitment": commitment,
            "proof": proof,
            "shares": shares,
        }

    def run_auction(self) -> Dict[str, Any]:
        """
        Run the sealed-bid auction using MPC-style argmax on the secret shares.

        Returns a REPORT dict:
        {
          "accepted_bids": [
              {"bidder_id": "b1", "bid": 150},
              ...
          ],
          "rejected_bids": [
              {"bidder_id": "c1", "bid": 10, "reason": "out_of_range"},
              ...
          ],
          "winner_id": "b2",
          "winning_bid": 920
        }
        """
        if not self._accepted_bidders:
            raise ValueError("No valid (accepted) bidders to run auction on.")

        # Prepare shares only for accepted bidders
        bidder_shares = {
            bidder_id: info["shares"]
            for bidder_id, info in self._accepted_bidders.items()
        }

        winner_id, winning_bid = mpc_argmax(bidder_shares, self.p)

        # Build accepted list
        accepted_list: List[Dict[str, Any]] = [
            {"bidder_id": bidder_id, "bid": info["bid"]}
            for bidder_id, info in self._accepted_bidders.items()
        ]

        # Build rejected list
        rejected_list: List[Dict[str, Any]] = [
            {"bidder_id": bidder_id, "bid": info["bid"], "reason": info["reason"]}
            for bidder_id, info in self._rejected_bidders.items()
        ]

        return {
            "accepted_bids": accepted_list,
            "rejected_bids": rejected_list,
            "winner_id": winner_id,
            "winning_bid": winning_bid,
        }


# ---------------------------------------------------------------------------
# Global convenience functions (function-style API)
# ---------------------------------------------------------------------------

_global_auction: AuctionState = None


def init_auction(min_bid: int, max_bid: int) -> None:
    """
    Initialize a global auction with the given acceptable bid range.
    """
    global _global_auction
    params = generate_commitment_params()
    _global_auction = AuctionState(min_bid=min_bid, max_bid=max_bid, params=params)


def register_bidder(bidder_id: str, bid: int) -> None:
    """
    Register a bidder in the global auction.
    """
    if _global_auction is None:
        raise RuntimeError("Auction not initialized. Call init_auction() first.")
    _global_auction.register_bidder(bidder_id, bid)


def run_auction() -> Dict[str, Any]:
    """
    Run the global auction and return a detailed report:
    {
      "accepted_bids": [...],
      "rejected_bids": [...],
      "winner_id": ...,
      "winning_bid": ...
    }
    """
    if _global_auction is None:
        raise RuntimeError("Auction not initialized. Call init_auction() first.")
    return _global_auction.run_auction()


if __name__ == "__main__":
    # Example 1: Bidders = 150, 920, 600  (all valid)
    print("=== Example 1 ===")
    init_auction(min_bid=100, max_bid=1000)
    register_bidder("bidder1", 150)
    register_bidder("bidder2", 920)
    register_bidder("bidder3", 600)
    report = run_auction()
    print("Accepted bids:", report["accepted_bids"])
    print("Rejected bids:", report["rejected_bids"])
    print("Winner:", report["winner_id"], "Winning bid:", report["winning_bid"])
    print()

    # Example 2: 350, 350, 100, 300  (all valid)
    print("=== Example 2 ===")
    init_auction(min_bid=100, max_bid=1000)
    register_bidder("b1", 350)
    register_bidder("b2", 350)
    register_bidder("b3", 100)
    register_bidder("b4", 300)
    report = run_auction()
    print("Accepted bids:", report["accepted_bids"])
    print("Rejected bids:", report["rejected_bids"])
    print("Winner:", report["winner_id"], "Winning bid:", report["winning_bid"])
    print()

    # Example 3: 10, 999, 300, 700, 2000  (10 & 2000 rejected)
    print("=== Example 3 ===")
    init_auction(min_bid=100, max_bid=1000)
    register_bidder("c1", -10)    # rejected (out_of_range)
    register_bidder("c2", 999)
    register_bidder("c3", 999)
    register_bidder("c4", 700)
    register_bidder("c5", 2000)  # rejected (out_of_range)
    report = run_auction()
    print("Accepted bids:", report["accepted_bids"])
    print("Rejected bids:", report["rejected_bids"])
    print("Winner:", report["winner_id"], "Winning bid:", report["winning_bid"])
