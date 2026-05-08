#!/usr/bin/env python3
"""
RSA Weak Primes - Basic Factorization and Decryption

This script demonstrates RSA decryption by factoring a weak modulus (n).
The modulus is the product of two large primes (p and q).

When these primes are weakly generated or the modulus is small enough,
factorization becomes feasible, allowing recovery of the private key.

Usage:
    python3 weak_primes_rsa.py
"""

import sys
from sympy import factorint, mod_inverse
from Crypto.Util.number import long_to_bytes


def factor_modulus(n):
    """
    Factor the RSA modulus n into its prime components p and q.
    
    Args:
        n: The RSA modulus (product of two primes)
    
    Returns:
        tuple: (p, q) where p * q = n
    """
    print("[*] Factoring modulus...")
    print(f"[*] Modulus: {n}")
    print(f"[*] Modulus bit length: {n.bit_length()}")
    
    # Use sympy's factorization function
    factors = factorint(n)
    
    # Extract the prime factors
    primes = list(factors.keys())
    
    if len(primes) != 2:
        print("[!] Error: Modulus is not the product of exactly two primes")
        return None
    
    p, q = primes
    print(f"[+] Found prime factors:")
    print(f"    p = {p}")
    print(f"    q = {q}")
    print(f"[+] Verification: p * q = {p * q}")
    print(f"[+] Match: {p * q == n}")
    
    return p, q


def calculate_private_key(p, q, e):
    """
    Calculate the private key exponent (d) given p, q, and e.
    
    Steps:
    1. Calculate phi(n) = (p-1) * (q-1)
    2. Calculate d = e^(-1) mod phi(n)
    
    Args:
        p: First prime factor
        q: Second prime factor
        e: Public exponent
    
    Returns:
        tuple: (n, d) where n is modulus and d is private exponent
    """
    print("\n[*] Calculating private key...")
    
    # Calculate modulus
    n = p * q
    print(f"[+] Modulus (n): {n}")
    
    # Calculate Euler's totient function
    phi_n = (p - 1) * (q - 1)
    print(f"[+] Phi(n) = (p-1)(q-1): {phi_n}")
    
    # Calculate private exponent d
    # d is the modular multiplicative inverse of e modulo phi(n)
    d = mod_inverse(e, phi_n)
    print(f"[+] Private exponent (d): {d}")
    
    # Verify: (e * d) mod phi(n) should equal 1
    verification = (e * d) % phi_n
    print(f"[+] Verification: (e * d) mod phi(n) = {verification}")
    
    return n, d


def decrypt_message(ciphertext, d, n):
    """
    Decrypt RSA ciphertext using the private key.
    
    Formula: plaintext = ciphertext^d mod n
    
    Args:
        ciphertext: Encrypted message (integer)
        d: Private exponent
        n: RSA modulus
    
    Returns:
        bytes: Decrypted plaintext
    """
    print("\n[*] Decrypting message...")
    print(f"[+] Ciphertext: {ciphertext}")
    
    # Perform decryption: m = c^d mod n
    plaintext_int = pow(ciphertext, d, n)
    print(f"[+] Plaintext (integer): {plaintext_int}")
    
    # Convert integer to bytes
    plaintext_bytes = long_to_bytes(plaintext_int)
    print(f"[+] Plaintext (bytes): {plaintext_bytes}")
    
    try:
        plaintext_str = plaintext_bytes.decode('utf-8')
        print(f"[+] Plaintext (text): {plaintext_str}")
        return plaintext_str
    except UnicodeDecodeError:
        print(f"[!] Could not decode as UTF-8, returning raw bytes")
        return plaintext_bytes


def main():
    """
    Main function demonstrating RSA weak primes attack.
    
    This example uses the values from the TryHackMe challenge:
    https://tryhackme.com/room/breakingcryptotheasy
    """
    print("="*70)
    print("RSA Weak Primes - Factorization and Decryption")
    print("="*70)
    
    # RSA parameters from challenge
    n = 43941819371451617899582143885098799360907134939870946637129466519309346255747
    e = 65537
    c = 9002431156311360251224219512084136121048022631163334079215596223698721862766
    
    print("\n[*] RSA Challenge Parameters:")
    print(f"[*] Public Key (n): {n}")
    print(f"[*] Public Exponent (e): {e}")
    print(f"[*] Ciphertext (c): {c}")
    print()
    
    # Step 1: Factor the modulus
    print("\n" + "="*70)
    print("STEP 1: Factor the Modulus")
    print("="*70)
    factors = factor_modulus(n)
    
    if factors is None:
        print("[!] Factorization failed")
        sys.exit(1)
    
    p, q = factors
    
    # Step 2: Calculate private key
    print("\n" + "="*70)
    print("STEP 2: Calculate Private Key")
    print("="*70)
    n_calc, d = calculate_private_key(p, q, e)
    
    # Verify modulus matches
    if n_calc != n:
        print("[!] Error: Calculated modulus doesn't match")
        sys.exit(1)
    
    # Step 3: Decrypt the message
    print("\n" + "="*70)
    print("STEP 3: Decrypt the Message")
    print("="*70)
    plaintext = decrypt_message(c, d, n)
    
    # Final result
    print("\n" + "="*70)
    print("ATTACK SUCCESSFUL!")
    print("="*70)
    print(f"\n[+] Flag: {plaintext}")
    print()


if __name__ == "__main__":
    main()
