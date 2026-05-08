# Insecure Randomness - Exploiting Weak Random Number Generation

## Overview

Many cryptographic operations depend on randomness: generating keys, IVs, nonces, and tokens. When applications use weak or predictable random number generators, attackers can predict values and break encryption schemes.

## Types of Weak Randomness

### 1. Predictable Seeds
- **System Time**: rand(time())
- **Process ID**: rand(getpid())
- **Predictable sequences**: Fibonacci generators

### 2. Insufficient Entropy
- Using only 16 bits of random data
- Single random value repeated across multiple keys
- Weak PRNG states

### 3. Improper Seeding
- Single seed for entire session
- Seed derived from observable values
- Not reseeding after predictable events

### 4. PRNG State Leakage
- State exposed through error messages
- State recoverable from previous outputs
- Mersenne Twister state predictable from 624 outputs

## Cryptographic RNG Requirements

✅ **Unpredictable**: No way to guess next value from previous values  
✅ **Non-repeating**: Different sequences on each run  
✅ **Fast**: Sufficient for performance needs  
✅ **Thread-safe**: Safe for concurrent use  
✅ **Properly seeded**: Initialized with sufficient entropy  

## Attack Vectors

### 1. Key Prediction
Attacker predicts encryption keys by guessing the PRNG seed.

### 2. IV Prediction
Weak IVs in CBC mode lead to plaintext recovery.

### 3. Session Token Prediction
Predictable tokens allow account hijacking.

### 4. Nonce Reuse
Weak nonce generation leads to stream cipher attacks.

## Weak PRNG Examples

### ❌ Bad: Using time() as seed
```python
import random
import time

random.seed(int(time.time()))
key = random.randint(0, 2**128)
```

Attacker can brute-force 1 second of possibilities (~1 million attempts)

### ✅ Good: Using os.urandom()
```python
import os
from Crypto.Random import get_random_bytes

key = get_random_bytes(16)  # Cryptographically secure
```

## Common Vulnerable Patterns

### Pattern 1: Linear Congruential Generator (LCG)
```
X_(n+1) = (a*X_n + c) mod m
```
Vulnerable to state recovery attacks.

### Pattern 2: Mersenne Twister
Used in Python's random module.
State recoverable from 624 consecutive outputs.

### Pattern 3: Java's Random
LCG-based, predictable with enough samples.

## Exploitation Scripts

### 1. PRNG State Recovery (recover_mt19937.py)
Recoveries Mersenne Twister state from outputs.

### 2. Seed Brute Force (brute_force_seed.py)
Brute-forces weak PRNG seeds.

### 3. IV Prediction (predict_iv.py)
Predicts next IV in weak RNG.

## Real-World Examples

### Android SecureRandom Vulnerability (2013)
Some Android devices used weak entropy, allowing key recovery.

### PHP mt_rand() Exploitation
Many PHP applications used predictable mt_rand() for cryptography.

### Debian OpenSSL PRNG Bug (CVE-2008-0166)
Weak key generation due to limited entropy.

## Detection Methods

### 1. Statistical Analysis
- Chi-square test for randomness
- Autocorrelation analysis
- Entropy measurement

### 2. Sequence Analysis
- Capture multiple values
- Look for patterns or cycles
- Attempt state recovery

### 3. Source Code Review
- Check for weak PRNG functions
- Verify proper seeding
- Examine entropy sources

## Secure Random Generation

### ✅ Correct Implementation
```python
import secrets

# Generate random bytes
random_bytes = secrets.token_bytes(16)

# Generate random int
random_int = secrets.randbelow(2**128)

# Generate token
token = secrets.token_hex(32)
```

### ✅ Cryptographic Libraries
- `secrets` module (Python 3.6+)
- `os.urandom()`
- `cryptography.hazmat.primitives.ciphers.aead`
- `libsodium` (randombytes)

## Prevention

✅ **Use Cryptographically Secure PRNGs**
- secrets module in Python
- os.urandom()
- /dev/urandom on Unix
- BCryptGenRandom on Windows

✅ **Proper Seeding**
- Use system entropy sources
- Reseed after system events
- Never hardcode seeds

✅ **Sufficient Entropy**
- 128+ bits for keys
- 96+ bits for IVs/nonces
- 256+ bits for tokens

✅ **Testing**
- Entropy analysis tools
- Statistical tests (NIST SP 800-22)
- Code review for RNG usage

## Key Takeaways

✅ Never use time-based seeds  
✅ Use cryptographic RNGs (secrets, urandom)  
✅ Generate sufficient entropy (128+ bits)  
✅ Don't reuse seeds  
✅ Test randomness quality  

## References

- NIST SP 800-90A: Recommendation for Random Number Generation
- CryptoPals Challenge 3: Single-byte XOR Cipher
- Predicting PHP mt_rand()

---

**Status**: Ready for exploitation  
**Difficulty**: Medium-Hard  
**Time to Complete**: 45-60 minutes
