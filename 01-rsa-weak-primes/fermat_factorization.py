#!/usr/bin/env python3
"""
RSA Weak Primes - Fermat Factorization Attack

When two primes p and q are very close in value, Fermat's factorization
method can quickly factor their product.

Formula:
    n = p * q (where p and q are close)
    Find x and y such that n = x^2 - y^2 = (x-y)(x+y)
    Then p = x - y, q = x + y

This is particularly effective when:
    - p and q differ by small amounts
    - The primes are poorly generated
    - Random generation uses limited entropy

Usage:
    python3 fermat_factorization.py
"""

import math
from sympy import mod_inverse
from Crypto.Util.number import long_to_bytes


def fermat_factor(n):
    """
    Factor n using Fermat's factorization method.
    
    This method works by finding x and y such that:
    n = x^2 - y^2 = (x - y)(x + y)
    
    Args:
        n: The number to factor (product of two primes)
    
    Returns:
        tuple: (p, q) where p * q = n, or None if factorization fails
    """
    print("[*] Attempting Fermat factorization...")
    print(f"[*] Factoring n = {n}")
    
    # Start with x = ceil(sqrt(n))
    x = math.ceil(math.sqrt(n))
    print(f"[*] Starting x = {x}")
    
    y_squared = x * x - n
    iterations = 0
    max_iterations = 1000000  # Reasonable limit for testing
    
    while iterations < max_iterations:
        y = math.isqrt(y_squared)
        
        # Check if y is a perfect square
        if y * y == y_squared:
            print(f"[+] Found factorization after {iterations} iterations")
            print(f"[+] x = {x}, y = {y}")
            
            p = x - y
            q = x + y
            
            # Verify
            if p * q == n:
                print(f"[+] Successfully factored: {p} * {q} = {n}")
                return p, q
        
        # Move to next x
        x += 1
        y_squared = x * x - n
        iterations += 1
        
        # Print progress
        if iterations % 100000 == 0:
            print(f"[*] Progress: {iterations} iterations...")
    
    print(f"[!] Factorization failed after {max_iterations} iterations")
    return None


def demonstrate_fermat_attack():
    """
    Demonstrate Fermat factorization on close primes.
    """
    print("="*70)
    print("RSA Weak Primes - Fermat Factorization Attack")
    print("="*70)
    
    # Example 1: Moderately close primes
    print("\n[*] Example 1: Moderately close primes")
    print("-" * 70)
    
    p1 = 1000000007
    p2 = 1000000009
    n1 = p1 * p2
    
    print(f"p = {p1}")
    print(f"q = {p2}")
    print(f"n = {n1}")
    print(f"Difference (q - p) = {p2 - p1}")
    print()
    
    result = fermat_factor(n1)
    if result:
        print(f"[+] Attack successful!\n")
    
    # Example 2: Very close primes (most vulnerable)
    print("\n[*] Example 2: Very close primes (most vulnerable)")
    print("-" * 70)
    
    # Generate two primes that are very close
    base = 999999937  # A large prime
    p3 = base
    p4 = base + 2  # Twin prime concept
    n2 = p3 * p4
    
    print(f"p = {p3}")
    print(f"q = {p4}")
    print(f"n = {n2}")
    print(f"Difference (q - p) = {p4 - p3}")
    print()
    
    result2 = fermat_factor(n2)
    if result2:
        print(f"[+] Attack successful!\n")


def fermat_vs_trial_division(n):
    """
    Compare Fermat factorization with trial division.
    
    Args:
        n: Number to factor
    """
    print("\n[*] Performance Comparison")
    print("="*70)
    
    import time
    
    # Estimate trial division iterations needed
    sqrt_n = math.isqrt(n)
    print(f"[*] Trial division would need up to {sqrt_n:,} iterations")
    
    # Fermat method iterations
    x_start = math.ceil(math.sqrt(n))
    print(f"[*] Fermat method starting point: x = {x_start}")
    
    # The key insight: if p and q are close, Fermat is much faster
    p = x_start - 100  # Pretend p and q differ by ~100
    q = x_start + 100
    estimated_n = p * q
    
    print(f"[*] If primes differ by 200, Fermat needs ~100 iterations")
    print(f"[*] Trial division would still need ~{sqrt_n:,} iterations")
    print(f"[*] Speedup: {sqrt_n // 100}x faster!")


def explain_vulnerability():
    """
    Explain when and why Fermat's method is effective.
    """
    print("\n" + "="*70)
    print("Why Fermat Factorization Works")
    print("="*70)
    
    print("""
[*] MATHEMATICAL BASIS:
    If n = p * q where p and q are close:
    
    Let x = (p + q) / 2  (average of the primes)
    Let y = (q - p) / 2  (half their difference)
    
    Then: n = x^2 - y^2
    
    Since (q - p) is small, y is small, and x is close to sqrt(n)

[*] EFFECTIVENESS DEPENDS ON PRIME SEPARATION:
    - Close primes (differ by ~100):     Very fast (10-1000 iterations)
    - Normal primes (differ by large #): Medium speed (100k-1M iterations)
    - Well-separated primes:             Slower than trial division

[*] REAL-WORLD VULNERABILITY:
    Many weak RNG implementations produce consecutive or near-consecutive
    primes, making them highly vulnerable to this attack.

[*] EXAMPLES OF VULNERABILITY:
    - Prime generation seeded by system time
    - Limited entropy in embedded systems
    - Deterministic prime search algorithms
    - Faulty random number generators

[+] PREVENTION:
    1. Use cryptographically secure random number generators
    2. Generate primes independently
    3. Verify primes are sufficiently separated
    4. Use established prime generation algorithms
    5. Implement periodic factorization resistance testing
    """)


def main():
    """
    Main function.
    """
    # Demonstrate the attack
    demonstrate_fermat_attack()
    
    # Explain the mathematics
    explain_vulnerability()
    
    # Show performance comparison
    n_example = 999999937 * 1000000007
    fermat_vs_trial_division(n_example)
    
    print("\n" + "="*70)
    print("Fermat Factorization - Key Takeaways")
    print("="*70)
    print("""
[!] VULNERABILITY CHARACTERISTICS:
    - Affects close primes specifically
    - Much faster than general factorization
    - Highly dependent on prime separation
    - Easy to detect during security audit

[!] ATTACK COMPLEXITY:
    - O(sqrt(q - p)) iterations for close primes
    - Significantly faster than trial division for nearby primes
    - Negligible for well-separated primes

[+] PREVENTION:
    - Ensure primes are well-separated
    - Use strong random prime generation
    - Validate prime quality before use
    - Implement security testing
    """)


if __name__ == "__main__":
    main()
