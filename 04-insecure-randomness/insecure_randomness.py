#!/usr/bin/env python3
"""
Insecure Randomness - Exploiting Weak PRNG in Cryptography

Many cryptographic operations depend on random values:
- Encryption keys
- Initialization vectors (IVs)
- Session tokens
- Nonces

When applications use weak or predictable RNGs, these can be guessed,
allowing attackers to forge keys, predict nonces, and break encryption.

Usage:
    python3 insecure_randomness.py
"""

import random
import time
import hashlib
from datetime import datetime


class VulnerableRNG:
    """
    Simulates vulnerable random number generation.
    Common mistakes in real applications.
    """
    
    def __init__(self, seed=None):
        """
        Initialize with optional seed (common vulnerability).
        
        Args:
            seed: Seed value (if None, uses time-based seed)
        """
        if seed is None:
            # VULNERABLE: Using system time as seed
            seed = int(time.time())
        
        random.seed(seed)
        self.seed = seed
    
    def generate_key(self, length=16):
        """
        Generate a cryptographic key (VULNERABLE IMPLEMENTATION).
        
        Args:
            length: Key length in bytes
        
        Returns:
            bytes: Generated key
        """
        # VULNERABLE: Using weak PRNG for key generation
        key = bytes(random.randint(0, 255) for _ in range(length))
        return key
    
    def generate_iv(self, length=16):
        """
        Generate an IV (VULNERABLE).
        
        Args:
            length: IV length in bytes
        
        Returns:
            bytes: Generated IV
        """
        # VULNERABLE: Predictable IV
        return bytes(random.randint(0, 255) for _ in range(length))
    
    def generate_token(self, length=32):
        """
        Generate authentication token (VULNERABLE).
        
        Args:
            length: Token length in bytes
        
        Returns:
            str: Hex token
        """
        # VULNERABLE: Weak randomness for tokens
        token = bytes(random.randint(0, 255) for _ in range(length))
        return token.hex()


class SecureRNG:
    """
    Secure random number generation using os.urandom.
    """
    
    @staticmethod
    def generate_key(length=16):
        """
        Generate a cryptographic key (SECURE).
        
        Args:
            length: Key length in bytes
        
        Returns:
            bytes: Generated key
        """
        import os
        return os.urandom(length)
    
    @staticmethod
    def generate_iv(length=16):
        """
        Generate an IV (SECURE).
        
        Args:
            length: IV length in bytes
        
        Returns:
            bytes: Generated IV
        """
        import os
        return os.urandom(length)
    
    @staticmethod
    def generate_token(length=32):
        """
        Generate authentication token (SECURE).
        
        Args:
            length: Token length in bytes
        
        Returns:
            str: Hex token
        """
        import os
        return os.urandom(length).hex()


def brute_force_weak_seed(generated_value, max_seed_diff=60):
    """
    Brute-force weak seeds (time-based).
    
    Args:
        generated_value: The value we need to reproduce
        max_seed_diff: Max seconds difference to try
    
    Returns:
        tuple: (seed, key) if found, else None
    """
    print("[*] Attempting to brute-force seed...\n")
    
    current_time = int(time.time())
    
    # Try seeds within last N seconds
    for seed_offset in range(-max_seed_diff, max_seed_diff + 1):
        seed = current_time + seed_offset
        
        # Try to regenerate with this seed
        random.seed(seed)
        test_value = bytes(random.randint(0, 255) for _ in range(16))
        
        if test_value == generated_value:
            print(f"[+] Found seed: {seed}")
            print(f"[+] Time offset: {seed_offset} seconds")
            return seed, test_value
        
        if seed_offset % 10 == 0:
            print(f"[*] Tried {max_seed_diff + seed_offset} seeds...")
    
    return None


def predict_next_random(seed, count=5):
    """
    Predict future random values if seed is known.
    
    Args:
        seed: The PRNG seed
        count: Number of values to predict
    
    Returns:
        list: Predicted random values
    """
    print("[*] Predicting future random values...")
    
    random.seed(seed)
    predictions = []
    
    for i in range(count):
        value = random.randint(0, 0xFFFFFFFF)
        predictions.append(value)
        print(f"[+] Predicted value {i+1}: {value}")
    
    return predictions


def demonstrate_weak_randomness():
    """
    Demonstrate weak randomness vulnerabilities.
    """
    print("="*70)
    print("Insecure Randomness - Vulnerability Demonstration")
    print("="*70)
    
    # Vulnerable application
    print("\n[*] Vulnerable Application:")
    print("-" * 70)
    
    print("\n[1] Generating key using time-based seed...")
    vulnerable_rng = VulnerableRNG()
    weak_key = vulnerable_rng.generate_key(16)
    print(f"[+] Generated key: {weak_key.hex()}")
    
    # Simulate attacker knowing approximate time
    print("\n[2] Attacker tries to reproduce the key...")
    print("    (Assuming key was generated in last 60 seconds)\n")
    
    result = brute_force_weak_seed(weak_key)
    
    if result:
        seed, recovered = result
        print(f"\n[+] Successfully recovered key: {recovered.hex()}")
        print(f"[+] Key match: {recovered == weak_key}")
    else:
        print("[!] Could not recover seed")
    
    # Show secure alternative
    print("\n" + "="*70)
    print("Secure Alternative:")
    print("-" * 70)
    print("\n[1] Generating key using os.urandom()...")
    secure_rng = SecureRNG()
    secure_key = secure_rng.generate_key(16)
    print(f"[+] Generated key: {secure_key.hex()}")
    print("\n[+] This key cannot be predicted (truly random)")
    print("[+] Brute-force becomes computationally infeasible")


def demonstrate_iv_prediction():
    """
    Demonstrate IV prediction from weak RNG.
    """
    print("\n" + "="*70)
    print("IV Prediction Attack")
    print("="*70)
    
    print("\n[*] Scenario: Application uses weak PRNG for IVs\n")
    
    # Generate several IVs
    vulnerable_rng = VulnerableRNG(int(time.time()))
    
    print("[*] Generated IVs (attacker intercepts these):")
    captured_ivs = []
    for i in range(3):
        iv = vulnerable_rng.generate_iv(16)
        captured_ivs.append(iv)
        print(f"    IV {i+1}: {iv.hex()}")
    
    print("\n[*] With knowledge of the seed, attacker can:")
    print("    1. Generate all future IVs")
    print("    2. Predict encryption keys")
    print("    3. Forge valid ciphertexts")
    print("    4. Decrypt all past and future messages")


def demonstrate_token_prediction():
    """
    Demonstrate session token prediction.
    """
    print("\n" + "="*70)
    print("Session Token Prediction")
    print("="*70)
    
    print("\n[*] Scenario: Web application generates session tokens\n")
    
    # Simulate token generation
    vulnerable_rng = VulnerableRNG(int(time.time()))
    
    print("[*] User logs in, gets session token:")
    token1 = vulnerable_rng.generate_token(32)
    print(f"    Token: {token1}")
    
    # Show we can predict next token
    print("\n[*] If attacker knows implementation uses weak PRNG:")
    print("    Can predict next tokens or past tokens")
    
    print("\n[*] Attack impact:")
    print("    - Account takeover")
    print("    - Session fixation")
    print("    - Unauthorized access")


def main():
    """
    Main function.
    """
    # Demonstrate vulnerabilities
    demonstrate_weak_randomness()
    demonstrate_iv_prediction()
    demonstrate_token_prediction()
    
    # Print summary
    print("\n" + "="*70)
    print("Insecure Randomness - Key Takeaways")
    print("="*70)
    print("""
[!] VULNERABILITY CHARACTERISTICS:
    - Predictable seed (time, PID, etc.)
    - Limited entropy (~32 bits from time)
    - Weak PRNG algorithms (Mersenne Twister)
    - PRNG state recovery possible
    - Reproducible randomness

[!] ATTACK VECTORS:
    1. Seed brute-force (try all recent seeds)
    2. PRNG state recovery (MT19937 needs 624 outputs)
    3. Output analysis (entropy tests)
    4. Time-based seed guessing

[!] ATTACK COMPLEXITY:
    - Seed brute-force: O(seconds to try)
    - MT19937 recovery: O(624) outputs needed
    - Total queries: Feasible in real-time

[+] PREVENTION:
    1. Use os.urandom() (system entropy)
    2. Use secrets module (Python 3.6+)
    3. Never seed with time/PID
    4. Use cryptographic libraries (libsodium)
    5. Test randomness quality (NIST tests)
    6. Generate keys on secure hardware
    7. Implement proper entropy collection
    """)


if __name__ == "__main__":
    main()
