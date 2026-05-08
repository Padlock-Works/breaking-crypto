#!/usr/bin/env python3
"""
RSA Weak Primes - Utilities for RSA Exploitation

Helper functions for RSA attacks including:
- Prime factorization
- Private key calculation
- Message encryption/decryption
- Key analysis
"""

import math
from sympy import factorint, mod_inverse, isprime, randprime
from Crypto.Util.number import long_to_bytes, bytes_to_long


def analyze_modulus(n):
    """
    Analyze an RSA modulus for potential weaknesses.
    
    Args:
        n: RSA modulus
    
    Returns:
        dict: Analysis results
    """
    print("[*] Analyzing RSA Modulus...")
    print(f"[*] n = {n}")
    
    bit_length = n.bit_length()
    print(f"[+] Bit length: {bit_length} bits")
    print(f"[+] Key size: {bit_length // 8} bytes\n")
    
    # Check if it's a perfect square (weak case)
    sqrt_n = math.isqrt(n)
    if sqrt_n * sqrt_n == n:
        print(f"[!] WARNING: Modulus is a perfect square!")
        print(f"[!] Both primes are the same: {sqrt_n}")
        return {'vulnerable': True, 'type': 'perfect_square', 'prime': sqrt_n}
    
    # Check if it's a power
    for e in range(2, bit_length // 2):
        root = round(n ** (1/e))
        if root ** e == n:
            print(f"[!] WARNING: Modulus is a perfect {e}th power!")
            return {'vulnerable': True, 'type': f'perfect_power_{e}', 'base': root}
    
    # Check for small factors
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
    for p in small_primes:
        if n % p == 0:
            print(f"[!] WARNING: Modulus divisible by small prime {p}!")
            q = n // p
            return {'vulnerable': True, 'type': 'small_factor', 'p': p, 'q': q}
    
    print("[+] No obvious weaknesses found in basic analysis")
    print("[+] Attempting full factorization...\n")
    
    return {'vulnerable': False}


def factor_with_analysis(n, verbose=True):
    """
    Factor n with detailed analysis.
    
    Args:
        n: Number to factor
        verbose: Print detailed output
    
    Returns:
        tuple: (p, q) or None
    """
    if verbose:
        print("[*] Factoring with detailed analysis...\n")
    
    # First do quick analysis
    analysis = analyze_modulus(n)
    
    if analysis['vulnerable']:
        if analysis['type'] == 'perfect_square':
            p = q = analysis['prime']
        elif analysis['type'].startswith('perfect_power'):
            p = q = analysis['base']
        else:
            p = analysis['p']
            q = analysis['q']
        
        if verbose:
            print(f"[+] Factorization: {p} * {q} = {n}\n")
        return (p, q) if p <= q else (q, p)
    
    # Attempt full factorization
    try:
        factors = factorint(n)
        primes = sorted(factors.keys())
        
        if len(primes) == 2:
            p, q = primes
            if verbose:
                print(f"[+] Factorization: {p} * {q} = {n}")
                print(f"[+] Bit lengths: p={p.bit_length()} bits, q={q.bit_length()} bits\n")
            return (p, q)
        else:
            if verbose:
                print(f"[!] Modulus has {len(primes)} distinct prime factors")
                print(f"[!] Factors: {primes}\n")
            return None
    
    except Exception as e:
        if verbose:
            print(f"[!] Factorization failed: {e}\n")
        return None


def calculate_phi(p, q):
    """
    Calculate Euler's totient function phi(n) = (p-1)(q-1).
    
    Args:
        p: First prime factor
        q: Second prime factor
    
    Returns:
        int: phi(n)
    """
    return (p - 1) * (q - 1)


def calculate_private_exponent(e, phi_n):
    """
    Calculate private exponent d = e^(-1) mod phi(n).
    
    Args:
        e: Public exponent
        phi_n: Euler's totient function value
    
    Returns:
        int: Private exponent d
    """
    d = mod_inverse(e, phi_n)
    return d


def decrypt_rsa(ciphertext, d, n):
    """
    Decrypt RSA ciphertext: m = c^d mod n.
    
    Args:
        ciphertext: Encrypted message (int)
        d: Private exponent
        n: RSA modulus
    
    Returns:
        bytes: Decrypted plaintext
    """
    plaintext_int = pow(ciphertext, d, n)
    plaintext_bytes = long_to_bytes(plaintext_int)
    return plaintext_bytes


def encrypt_rsa(plaintext, e, n):
    """
    Encrypt plaintext using RSA: c = m^e mod n.
    
    Args:
        plaintext: Message to encrypt (bytes or str)
        e: Public exponent
        n: RSA modulus
    
    Returns:
        int: Ciphertext
    """
    if isinstance(plaintext, str):
        plaintext = plaintext.encode()
    
    plaintext_int = bytes_to_long(plaintext)
    ciphertext = pow(plaintext_int, e, n)
    return ciphertext


def verify_rsa_key(p, q, e, d, n):
    """
    Verify that RSA key components are valid.
    
    Args:
        p: First prime
        q: Second prime
        e: Public exponent
        d: Private exponent
        n: Modulus
    
    Returns:
        bool: True if key is valid
    """
    errors = []
    
    # Check p and q are prime
    if not isprime(p):
        errors.append("p is not prime")
    if not isprime(q):
        errors.append("q is not prime")
    
    # Check modulus
    if p * q != n:
        errors.append(f"p*q != n: {p*q} != {n}")
    
    # Check phi relationship
    phi_n = (p - 1) * (q - 1)
    if (e * d) % phi_n != 1:
        errors.append(f"(e*d) mod phi(n) != 1: {(e*d) % phi_n} != 1")
    
    # Check e and phi are coprime (gcd(e, phi) = 1)
    if math.gcd(e, phi_n) != 1:
        errors.append("gcd(e, phi(n)) != 1")
    
    if errors:
        print("[!] RSA key verification failed:")
        for error in errors:
            print(f"    - {error}")
        return False
    
    print("[+] RSA key is valid")
    return True


def test_encryption_decryption(p, q, e, plaintext="Hello RSA!"):
    """
    Test encryption and decryption.
    
    Args:
        p: First prime
        q: Second prime
        e: Public exponent
        plaintext: Message to test
    
    Returns:
        bool: True if encryption/decryption works
    """
    n = p * q
    phi_n = calculate_phi(p, q)
    d = calculate_private_exponent(e, phi_n)
    
    print(f"[*] Testing encryption/decryption...")
    print(f"[*] Original: {plaintext}")
    
    # Encrypt
    ciphertext = encrypt_rsa(plaintext, e, n)
    print(f"[*] Encrypted: {ciphertext}")
    
    # Decrypt
    decrypted = decrypt_rsa(ciphertext, d, n)
    decrypted_str = decrypted.decode('utf-8', errors='ignore')
    print(f"[*] Decrypted: {decrypted_str}")
    
    success = decrypted_str == plaintext
    if success:
        print(f"[+] Test passed!")
    else:
        print(f"[!] Test failed!")
    
    return success


if __name__ == "__main__":
    print("RSA Utilities - For use in RSA exploitation scripts")
    print("Import this module to use the functions\n")
