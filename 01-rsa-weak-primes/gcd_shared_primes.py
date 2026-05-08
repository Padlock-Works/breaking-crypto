#!/usr/bin/env python3
"""
RSA Weak Primes - GCD Attack on Shared Primes

When multiple RSA keys share a common prime factor (p), the GCD method
can be used to recover that shared prime and factor both moduli.

Formula:
    GCD(n1, n2) = p (shared prime)
    q1 = n1 / p
    q2 = n2 / p

This allows complete recovery of both RSA private keys.

Usage:
    python3 gcd_shared_primes.py
"""

import math
from sympy import mod_inverse
from Crypto.Util.number import long_to_bytes


def gcd_attack(n1, n2):
    """
    Perform GCD attack on two RSA moduli that share a common prime.
    
    Args:
        n1: First RSA modulus
        n2: Second RSA modulus
    
    Returns:
        dict: Dictionary with recovered primes and moduli
    """
    print("[*] Performing GCD attack on shared primes...")
    print(f"[*] n1 = {n1}")
    print(f"[*] n2 = {n2}")
    
    # Calculate GCD
    shared_prime = math.gcd(n1, n2)
    
    if shared_prime == 1:
        print("[!] No shared prime found (GCD = 1)")
        return None
    
    print(f"[+] Found shared prime: {shared_prime}")
    
    # Calculate other primes
    p1 = shared_prime
    q1 = n1 // p1
    
    p2 = shared_prime
    q2 = n2 // p2
    
    print(f"[+] First key factors:")
    print(f"    p = {p1}")
    print(f"    q = {q1}")
    print(f"    Verification: p*q = {p1 * q1}")
    
    print(f"[+] Second key factors:")
    print(f"    p = {p2}")
    print(f"    q = {q2}")
    print(f"    Verification: p*q = {p2 * q2}")
    
    return {
        'n1': n1, 'p1': p1, 'q1': q1,
        'n2': n2, 'p2': p2, 'q2': q2,
        'shared_prime': shared_prime
    }


def recover_private_keys(factors, e):
    """
    Recover private keys from factored moduli.
    
    Args:
        factors: Dictionary with recovered primes
        e: Public exponent
    
    Returns:
        dict: Dictionary with private exponents
    """
    print("\n[*] Recovering private keys...")
    
    keys = {}
    
    # First key
    phi_n1 = (factors['p1'] - 1) * (factors['q1'] - 1)
    d1 = mod_inverse(e, phi_n1)
    keys['d1'] = d1
    print(f"[+] Private exponent d1: {d1}")
    
    # Second key
    phi_n2 = (factors['p2'] - 1) * (factors['q2'] - 1)
    d2 = mod_inverse(e, phi_n2)
    keys['d2'] = d2
    print(f"[+] Private exponent d2: {d2}")
    
    return keys


def demonstrate_vulnerability():
    """
    Demonstrate the GCD attack on shared primes.
    """
    print("="*70)
    print("RSA Weak Primes - GCD Attack on Shared Primes")
    print("="*70)
    
    # Example: Two keys sharing a common prime
    # In real scenario, these would be discovered from intercepted communications
    
    print("\n[*] Example: Two RSA keys sharing a common prime\n")
    
    # For demonstration, we'll create synthetic keys
    # In practice, you would have intercepted these from real systems
    
    p = 1000000007  # Shared prime
    q1 = 1000000009
    q2 = 1000000021
    
    n1 = p * q1
    n2 = p * q2
    e = 65537
    
    print("[*] Setup:")
    print(f"    Shared prime p = {p}")
    print(f"    First key:  n1 = p * q1 = {n1}")
    print(f"    Second key: n2 = p * q2 = {n2}")
    print()
    
    # Perform attack
    factors = gcd_attack(n1, n2)
    
    if factors:
        print("\n[+] Successfully recovered both sets of prime factors!")
        print("[+] Both RSA private keys can now be calculated")
        
        # Show private key recovery
        private_keys = recover_private_keys(factors, e)
        
        print("\n[+] Attack successful - both private keys compromised!")
    else:
        print("[!] Attack failed - no shared prime found")
    
    print()


def gcd_attack_on_file(keyfile1, keyfile2):
    """
    Perform GCD attack on RSA keys from files.
    
    Expected file format:
        n=<modulus>
        e=<exponent>
        (optionally c=<ciphertext>)
    
    Args:
        keyfile1: Path to first public key file
        keyfile2: Path to second public key file
    """
    print("[*] Reading keys from files...")
    
    try:
        with open(keyfile1, 'r') as f:
            key1 = {}
            for line in f:
                if '=' in line:
                    k, v = line.strip().split('=')
                    key1[k.strip()] = int(v.strip())
        
        with open(keyfile2, 'r') as f:
            key2 = {}
            for line in f:
                if '=' in line:
                    k, v = line.strip().split('=')
                    key2[k.strip()] = int(v.strip())
        
        n1 = key1['n']
        n2 = key2['n']
        e = key1.get('e', key2.get('e', 65537))
        
        print(f"[+] Loaded two public keys")
        
        # Perform attack
        factors = gcd_attack(n1, n2)
        
        if factors:
            private_keys = recover_private_keys(factors, e)
            print("\n[+] GCD attack successful!")
            print(f"[+] Shared prime: {factors['shared_prime']}")
            print(f"[+] Key 1 private exponent: {private_keys['d1']}")
            print(f"[+] Key 2 private exponent: {private_keys['d2']}")
            
            return factors, private_keys
        else:
            print("[!] No shared primes found")
            return None, None
    
    except FileNotFoundError as e:
        print(f"[!] File not found: {e}")
        return None, None
    except ValueError as e:
        print(f"[!] Error parsing key file: {e}")
        return None, None


def main():
    """
    Main function.
    """
    # Demonstrate the vulnerability
    demonstrate_vulnerability()
    
    print("\n" + "="*70)
    print("GCD Attack - Key Takeaways")
    print("="*70)
    print("""
[!] VULNERABILITY CHARACTERISTICS:
    - Affects systems using the same prime across multiple keys
    - Often result of poor random prime generation
    - Can completely compromise multiple users' private keys
    - Very efficient to execute (linear time GCD calculation)

[!] REAL-WORLD EXAMPLE:
    - Some old certificate implementations reused primes
    - Weak PRNG in embedded systems
    - Compromised key generation servers

[+] PREVENTION:
    - Use cryptographically secure random number generators
    - Generate new, unique primes for each key
    - Use established key generation algorithms
    - Implement periodic key audits
    - Never reuse primes across different keys or systems
    """)


if __name__ == "__main__":
    main()
