import secrets
import unittest

from auction import init_auction, register_bidder, run_auction
from commitments import generate_commitment_params, commit_bid, verify_commitment
from mpc import mpc_compare
from secretsharing import share_value, reconstruct
from zkproofs import generate_range_proof, verify_range_proof

P = (1 << 127) - 1


class TestSecretSharing(unittest.TestCase):
    def test_reconstruct(self):
        for x in (0, 1, 500, 999_999):
            self.assertEqual(reconstruct(share_value(x, P), P), x)


class TestCommitments(unittest.TestCase):
    def test_commit_and_verify(self):
        params = generate_commitment_params()
        r = secrets.randbelow(params.p)
        c = commit_bid(700, r, params)
        self.assertTrue(verify_commitment(c, 700, r, params))
        self.assertFalse(verify_commitment(c, 701, r, params))


class TestRangeProof(unittest.TestCase):
    def test_valid_and_invalid(self):
        params = generate_commitment_params()
        r = secrets.randbelow(params.p)
        proof = generate_range_proof(500, r, 100, 1000, params)
        self.assertTrue(verify_range_proof(proof, 500, r, params))
        with self.assertRaises(ValueError):
            generate_range_proof(2000, r, 100, 1000, params)


class TestMPC(unittest.TestCase):
    def test_compare(self):
        a, b = share_value(920, P), share_value(600, P)
        self.assertEqual(mpc_compare(a, b, P), 1)
        self.assertEqual(mpc_compare(b, a, P), -1)
        self.assertEqual(mpc_compare(a, share_value(920, P), P), 0)


class TestAuction(unittest.TestCase):
    def test_spec_examples(self):
        cases = [
            ([150, 920, 600], ("b2", 920)),
            ([350, 350, 100, 300], ("b1", 350)),
            ([10, 999, 300, 700, 2000], ("b2", 999)),
        ]
        for bids, expected in cases:
            init_auction(100, 1000)
            for i, bid in enumerate(bids, 1):
                register_bidder(f"b{i}", bid)
            report = run_auction()
            self.assertEqual((report["winner_id"], report["winning_bid"]), expected)


if __name__ == "__main__":
    unittest.main()
