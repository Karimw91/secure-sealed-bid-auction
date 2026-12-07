import hashlib
from dataclasses import dataclass

from commitments import CommitmentParams, commit_bid


@dataclass
class RangeProof:
    """
    Very simplified non-interactive 'range proof'.

    Fields:
        commitment: Pedersen commitment to the bid.
        challenge:  Hash value binding the commitment and the range.
        min_bid:    Lower bound of valid bids (inclusive).
        max_bid:    Upper bound of valid bids (inclusive).
    """
    commitment: int
    challenge: str
    min_bid: int
    max_bid: int


def _hash_commit_range(commitment: int, min_bid: int, max_bid: int) -> str:
    """
    Helper function: compute a SHA-256 hash binding the commitment
    to a particular (min_bid, max_bid) range.
    """
    h = hashlib.sha256()
    h.update(str(commitment).encode("utf-8"))
    h.update(str(min_bid).encode("utf-8"))
    h.update(str(max_bid).encode("utf-8"))
    return h.hexdigest()


def generate_range_proof(bid: int, randomness: int,
                         min_bid: int, max_bid: int,
                         params: CommitmentParams) -> RangeProof:
    """
    Generate a (toy) range proof that `bid` lies in [min_bid, max_bid].

    Steps:
      1. Check the range locally.
      2. Compute the commitment C to (bid, randomness).
      3. Compute a hash H(C, min_bid, max_bid) as a 'challenge'.
      4. Return the RangeProof object.

    If the bid is out of range, this function raises ValueError.
    """
    if not (min_bid <= bid <= max_bid):
        raise ValueError(f"Bid {bid} is outside valid range [{min_bid}, {max_bid}]")

    commitment = commit_bid(bid, randomness, params)
    challenge = _hash_commit_range(commitment, min_bid, max_bid)
    return RangeProof(
        commitment=commitment,
        challenge=challenge,
        min_bid=min_bid,
        max_bid=max_bid,
    )


def verify_range_proof(proof: RangeProof,
                       bid: int, randomness: int,
                       params: CommitmentParams) -> bool:
    """
    Verify the (toy) range proof.

    Here we *do* use the bid and randomness to keep it simple:

      1. Check that bid is within [proof.min_bid, proof.max_bid].
      2. Recompute C' = commit_bid(bid, randomness).
      3. Check C' == proof.commitment.
      4. Recompute H(C', min_bid, max_bid) and compare to proof.challenge.
    """
    # 1. Range check
    if not (proof.min_bid <= bid <= proof.max_bid):
        return False

    # 2. Recompute commitment
    recomputed_commitment = commit_bid(bid, randomness, params)
    if recomputed_commitment != proof.commitment:
        return False

    # 3. Recompute challenge
    expected_challenge = _hash_commit_range(
        recomputed_commitment,
        proof.min_bid,
        proof.max_bid
    )
    return expected_challenge == proof.challenge
