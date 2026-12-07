import secrets
from typing import List


def share_value(x: int, p: int, n_shares: int = 3) -> List[int]:
    """
    Create n_shares additive secret shares of x modulo p.

        x = s1 + s2 + ... + s_n   (mod p)
    """
    if n_shares < 2:
        raise ValueError("Need at least 2 shares.")

    shares = []
    total = 0
    for _ in range(n_shares - 1):
        s = secrets.randbelow(p)
        shares.append(s)
        total = (total + s) % p

    # Last share is chosen so that the sum equals x (mod p)
    last_share = (x - total) % p
    shares.append(last_share)
    return shares


def reconstruct(shares: List[int], p: int) -> int:
    """
    Reconstruct the secret from its additive shares:

        x = s1 + s2 + s3 + ...  (mod p)
    """
    return sum(shares) % p


# Convenience alias with the name used in the project description
def share_bid(bid: int, p: int, n_shares: int = 3) -> List[int]:
    
    return share_value(bid, p, n_shares=n_shares)
