#!/usr/bin/env python3
"""Schnorr zero-knowledge proof — prove knowledge of discrete log without revealing it."""
import sys, hashlib, random

# Simple finite field arithmetic
def mod_pow(base, exp, mod):
    result = 1; base %= mod
    while exp > 0:
        if exp & 1: result = (result * base) % mod
        exp >>= 1; base = (base * base) % mod
    return result

def mod_inv(a, mod): return mod_pow(a, mod - 2, mod)

class SchnorrProof:
    def __init__(self, p=None, g=None):
        # Use a safe prime for demo
        self.p = p or 2357; self.g = g or 2  # Small for demo
    def keygen(self):
        x = random.randint(2, self.p - 2)  # private key
        y = mod_pow(self.g, x, self.p)       # public key
        return x, y
    def prove(self, x, y):
        """Prover creates proof of knowledge of x where y = g^x mod p."""
        r = random.randint(2, self.p - 2)
        t = mod_pow(self.g, r, self.p)  # commitment
        # Fiat-Shamir: hash commitment to get challenge
        c = int(hashlib.sha256(f"{self.g}{y}{t}".encode()).hexdigest(), 16) % (self.p - 1)
        s = (r - c * x) % (self.p - 1)  # response
        return {"t": t, "c": c, "s": s}
    def verify(self, y, proof):
        """Verifier checks proof without learning x."""
        t, c, s = proof["t"], proof["c"], proof["s"]
        # Check: g^s * y^c == t (mod p)
        lhs = (mod_pow(self.g, s, self.p) * mod_pow(y, c, self.p)) % self.p
        # Recompute challenge
        c_check = int(hashlib.sha256(f"{self.g}{y}{t}".encode()).hexdigest(), 16) % (self.p - 1)
        return lhs == t and c == c_check

def main():
    random.seed(42); zk = SchnorrProof()
    x, y = zk.keygen()
    print(f"  Private key: {x} (secret!)")
    print(f"  Public key: {y}")
    proof = zk.prove(x, y)
    print(f"  Proof: t={proof['t']}, s={proof['s']}")
    valid = zk.verify(y, proof)
    print(f"  Verification: {'VALID' if valid else 'INVALID'}")
    # Try forged proof
    fake_proof = {"t": 42, "c": proof["c"], "s": 99}
    fake_valid = zk.verify(y, fake_proof)
    print(f"  Forged proof: {'VALID' if fake_valid else 'INVALID'}")

if __name__ == "__main__": main()
