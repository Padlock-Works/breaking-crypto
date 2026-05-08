# RSA Weak Primes - Factorization and Exploitation

## Overview

RSA security relies on the computational difficulty of factoring large numbers into their prime components. When primes are poorly generated, reused, or predictable, attackers can exploit these weaknesses to recover the private key.

## Vulnerabilities Covered

### 1. Shared Primes Across Multiple Keys
When multiple RSA keys share a common prime (p), the attacker can use the GCD method to factor both moduli.

**Attack**: GCD(n1, n2) = p (shared prime)

### 2. Predictable Prime Generation
If primes are generated using weak random number generators (seeded with system time, etc.), attackers can recreate the generation process.

### 3. Primes Too Close Together
When p and q are very close in value, Fermat's factorization method can quickly factor n.

### 4. Small Prime Factors
When primes contain small factors or are not actually prime, factorization becomes trivial.

## Mathematical Concepts

### RSA Key Components
- **n = p × q** (modulus)
- **e** (public exponent, typically 65537)
- **φ(n) = (p-1) × (q-1)** (Euler's totient function)
- **d ≡ e^(-1) mod φ(n)** (private exponent)

### Decryption
m = c^d mod n

Where:
- c = ciphertext
- d = private key
- m = plaintext message

## Tools Used

- **sympy** - For factorization (sympy.ntheory.factorint)
- **FactorDB** - Online factorization database for large numbers
- **Python** - Script automation

## Exploit Scripts

### 1. Basic RSA Decryption (weak_primes_rsa.py)
Factors n and decrypts the ciphertext.

```bash
python3 weak_primes_rsa.py
```

### 2. GCD Attack on Shared Primes (gcd_shared_primes.py)
Extracts shared primes from multiple RSA keys.

```bash
python3 gcd_shared_primes.py
```

### 3. Fermat Factorization (fermat_factorization.py)
Factors n when p and q are very close together.

```bash
python3 fermat_factorization.py
```

## Learning Path

1. **Understand RSA Math**: Study how primes combine to create the modulus
2. **Learn Factorization Methods**: Explore trial division, Fermat's method, Pollard's rho
3. **Practice Exploitation**: Run the exploit scripts with sample keys
4. **Advanced**: Combine with other weaknesses (small e, common moduli)

## Challenge Example

**Given:**
```
Public Key: n = 43941819371451617899582143885098799360907134939870946637129466519309346255747
Exponent: e = 65537
Ciphertext: c = 9002431156311360251224219512084136121048022631163334079215596223698721862766
```

**Task**: Recover the plaintext message

## Key Takeaways

✅ Always use cryptographically secure random number generators (os.urandom, secrets module)  
✅ Ensure primes are actually prime and large (2048+ bits for RSA-2048)  
✅ Never reuse primes across different keys  
✅ Use established libraries (OpenSSL, libsodium) instead of implementing RSA yourself  
✅ Consider using RSA with OAEP padding to prevent mathematical attacks  

## References

- "P's and Q's: Factoring RSA Moduli" - Ross Anderson & Serge Vaudenay
- Fermat's Factorization Method
- GCD-based factorization attacks

---

**Status**: Ready for exploitation  
**Difficulty**: Medium  
**Time to Complete**: 30-45 minutes
