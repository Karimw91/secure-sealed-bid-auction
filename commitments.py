from dataclasses import dataclass
import secrets
from typing import Optional


@dataclass
class CommitmentParams:
    """
    Parameters for a (simplified) Pedersen-style commitment scheme
    in a multiplicative group modulo a large prime p.

    This is NOT production-grade cryptography. It is only meant
    to illustrate the math used in the project.
    """
    p: int  # large prime modulus
    g: int  # generator 1
    h: int  # generator 2 (independent of g)


def generate_commitment_params(p: Optional[int] = None) -> CommitmentParams:
    """
    Generate public parameters (p, g, h) for Pedersen-style commitments.

    For simplicity:
      - Use a fixed large prime p if none is given.
      - Choose g, h uniformly at random from [2, p-2] with g != h.
    """
    # 2^127 - 1 is a known Mersenne prime.
    if p is None:
        p = (1 << 127) - 1

    def random_gen(mod: int) -> int:
        while True:
            x = secrets.randbelow(mod - 2) + 2  # in [2, p-1]
            if 1 < x < mod:
                return x

    g = random_gen(p)
    h = random_gen(p)
    while h == g:
        h = random_gen(p)

    return CommitmentParams(p=p, g=g, h=h)


def commit_bid(bid: int, randomness: int, params: CommitmentParams) -> int:
    """
    Compute a Pedersen-style commitment:

        C = g^bid * h^randomness  (mod p)
    """
    p = params.p
    c1 = pow(params.g, bid, p)
    c2 = pow(params.h, randomness, p)
    commitment = (c1 * c2) % p
    return commitment


def verify_commitment(commitment: int, bid: int, randomness: int,
                      params: CommitmentParams) -> bool:
    """
    Recompute the commitment from (bid, randomness) and compare.
    """
    expected = commit_bid(bid, randomness, params)
    return expected == commitment
