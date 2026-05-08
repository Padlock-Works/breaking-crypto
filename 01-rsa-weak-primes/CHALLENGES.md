# RSA Weak Primes - Challenge Files

## Challenge 1: Basic Factorization

**Given:**
```
n = 43941819371451617899582143885098799360907134939870946637129466519309346255747
e = 65537
c = 9002431156311360251224219512084136121048022631163334079215596223698721862766
```

**Objective:** Recover the plaintext message by factoring n and deriving the private key.

**Solution:** See `weak_primes_rsa.py`

```bash
python3 weak_primes_rsa.py
```

---

## Challenge 2: GCD Attack (Shared Primes)

**Scenario:** You have intercepted two RSA public keys that share a common prime factor.

**Given:**
```
Key 1: n1 = p × q1
Key 2: n2 = p × q2
(p is the shared prime)
```

**Objective:** Find the shared prime and factor both moduli using the GCD method.

**Solution:** See `gcd_shared_primes.py`

```bash
python3 gcd_shared_primes.py
```

---

## Challenge 3: Fermat Factorization

**Scenario:** An RSA implementation generated two primes that are very close in value.

**Objective:** Use Fermat's factorization method to factor the modulus efficiently.

**Solution:** See `fermat_factorization.py`

```bash
python3 fermat_factorization.py
```

---

## Installation

```bash
pip install sympy pycryptodome
```

## Running the Examples

### Example 1: Basic RSA Decryption
```bash
python3 weak_primes_rsa.py
```

Output:
```
[+] Found prime factors:
    p = 205237461XXXXXXXXXXXXX
    q = 21410233XXXXXXXXXXXXXX
[+] Private key (d): XXXXXXXXXXXXX
[+] Flag: THM{XXXXXXXXXXXXX}
```

### Example 2: GCD Attack
```bash
python3 gcd_shared_primes.py
```

Output:
```
[+] Found shared prime: XXXXXXXXXXXXX
[+] Successfully recovered both sets of prime factors
[+] Both RSA private keys can now be calculated
```

### Example 3: Fermat Factorization
```bash
python3 fermat_factorization.py
```

Output:
```
[+] Found factorization after 48 iterations
[+] Successfully factored: XXXXX * YYYYY = n
```

---

## Key Concepts

### 1. RSA Encryption/Decryption
- **Public key:** (n, e)
- **Private key:** (n, d)
- **Encryption:** c = m^e mod n
- **Decryption:** m = c^d mod n

### 2. Prime Factorization
- **Trial Division:** Try dividing by small primes
- **Fermat's Method:** Exploit close primes (n = x² - y²)
- **Pollard's Rho:** Random walk approach
- **Quadratic Sieve:** General purpose factorization

### 3. Weak Prime Generation
- Seeded with system time
- Limited entropy from weak RNG
- Consecutive or near-consecutive primes
- Reused primes across keys

---

## Attack Complexity

| Method | Best Case | Average Case | Worst Case |
|--------|-----------|--------------|------------|
| Trial Division | O(log n) | O(√n) | O(√n) |
| Fermat's Method | O(√(q-p)) | Medium | O(��n) |
| Pollard's Rho | O(n^(1/4)) | O(n^(1/4)) | O(√n) |
| Quadratic Sieve | O(exp((ln n)^(1/2))) | Subexponential | Subexponential |

---

## Prevention

✅ Use cryptographically secure random number generators  
✅ Generate new, unique primes for each key  
✅ Ensure primes are sufficiently large and separated  
✅ Use established RSA libraries (OpenSSL, libsodium)  
✅ Implement key generation validation  
✅ Regularly audit for weak key generation  

---

**Last Updated:** 2026-05-08
