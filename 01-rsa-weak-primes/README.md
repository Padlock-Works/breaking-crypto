# RSA Weak Primes - Factorization and Exploitation

## Overview

RSA security relies on the computational difficulty of factoring large numbers into their prime components. When primes are poorly generated, reused, or predictable, attackers can exploit these weaknesses to recover the private key and decrypt messages.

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

### 5. Online Factorization Databases
For semi-weak primes or previously factored numbers, online databases like **FactorDB** can be used to look up existing factorizations.

**Clue**: Check [FactorDB](https://factordb.com/) to see if your modulus has already been factored!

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
- **FactorDB** - Online factorization database for large numbers (https://factordb.com/)
- **Python** - Script automation

## Exploit Scripts

### 1. Basic RSA Decryption (weak_primes_rsa.py)
Factors n and decrypts the ciphertext.

```bash
python3 weak_primes_rsa.py
```

**Example Parameters**:
- p = 205237461320000835821812139013267110933
- q = 214102333408513040694153189550512987959
- n = 43941819371451617899582143885098799360907134939870946637129466519309346255747

This n can be factored using online tools like FactorDB for quick reference.

### 2. Fermat Factorization
Exploits primes that are close together.

```bash
python3 fermat_factorization.py
```

### 3. GCD Shared Prime Attack
Finds shared primes between multiple RSA moduli.

```bash
python3 gcd_shared_prime.py
```

## How to Run

1. **Install dependencies**:
   ```bash
   pip install sympy
   ```

2. **Run the exploit**:
   ```bash
   python3 weak_primes_rsa.py
   ```

3. **Expected output**: Decrypted plaintext message

## Prevention

- Use cryptographically secure random number generators
- Ensure p and q are sufficiently large and random
- Regularly rotate keys
- Use established cryptographic libraries (OpenSSL, Bouncy Castle, libsodium)
- Never reuse prime components across multiple keys

## References

- RSA Algorithm: https://en.wikipedia.org/wiki/RSA_(cryptosystem)
- FactorDB: https://factordb.com/
- Fermat's Factorization Method: https://en.wikipedia.org/wiki/Fermat%27s_factorization_method
