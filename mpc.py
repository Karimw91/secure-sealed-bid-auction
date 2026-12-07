from typing import Dict, List, Tuple

from secretsharing import reconstruct, share_value


def mpc_add(a_shares: List[int], b_shares: List[int], p: int) -> List[int]:
    """
    Secure addition of two secret-shared values:

        [c] = [a] + [b]

    where shares are added component-wise modulo p.
    """
    if len(a_shares) != len(b_shares):
        raise ValueError("Share lists must have the same length.")
    return [(x + y) % p for x, y in zip(a_shares, b_shares)]


def mpc_sub(a_shares: List[int], b_shares: List[int], p: int) -> List[int]:
    """
    Secure subtraction of two secret-shared values:

        [c] = [a] - [b]
    """
    if len(a_shares) != len(b_shares):
        raise ValueError("Share lists must have the same length.")
    return [(x - y) % p for x, y in zip(a_shares, b_shares)]


def mpc_mult(a_shares: List[int], b_shares: List[int], p: int) -> List[int]:
    """
    Simplified secure multiplication of two secret-shared values.

    In a real MPC protocol this would not reconstruct 'a' and 'b'.
    Here, for simplicity:
      1. Reconstruct a and b.
      2. Multiply in the clear: c = a * b (mod p).
      3. Re-share c into fresh additive shares.
    """
    if len(a_shares) != len(b_shares):
        raise ValueError("Share lists must have the same length.")

    a = reconstruct(a_shares, p)
    b = reconstruct(b_shares, p)
    c = (a * b) % p
    return share_value(c, p, n_shares=len(a_shares))


def mpc_compare(a_shares: List[int], b_shares: List[int], p: int) -> int:
    """
    MPC-style comparison between two secret-shared integers.

    Follows the simplified approach:

      1. Compute delta_i = a_i - b_i (mod p).
      2. Reconstruct delta = Σ delta_i (mod p).
      3. Interpret delta as signed integer using midpoint p//2.

    Returns:
        1  if a > b
       -1  if a < b
        0  if a == b
    """
    if len(a_shares) != len(b_shares):
        raise ValueError("Share lists must have the same length.")

    diff_shares = mpc_sub(a_shares, b_shares, p)
    diff = reconstruct(diff_shares, p)

    if diff == 0:
        return 0

    # p is much larger than any bid, so this is safe for sign detection
    if diff > p // 2:
        # Negative in modulo representation: a < b
        return -1
    else:
        # Positive: a > b
        return 1


def mpc_argmax(bidder_shares: Dict[str, List[int]], p: int) -> Tuple[str, int]:
    """
    Find the bidder with the maximum bid using MPC-style comparisons.

    Args:
        bidder_shares: Mapping from bidder_id -> list of additive shares.
        p: Modulus.

    Returns:
        (winner_id, winning_bid)
    """
    if not bidder_shares:
        raise ValueError("No bidders registered.")

    iterator = iter(bidder_shares.items())
    winner_id, winner_shares = next(iterator)

    for bidder_id, shares in iterator:
        cmp_result = mpc_compare(shares, winner_shares, p)
        if cmp_result == 1:
            winner_id, winner_shares = bidder_id, shares

    winning_bid = reconstruct(winner_shares, p)
    return winner_id, winning_bid
