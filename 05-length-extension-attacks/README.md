# Length Extension Attacks - Hash Function Exploitation

## Overview

Length extension attacks exploit the way certain hash functions (MD5, SHA-1, SHA-2) are constructed. These functions use iterative Merkle-Damgård construction, which allows attackers to forge signatures and extend messages without knowing the secret key.

## How Iterative Hash Functions Work

### Merkle-Damgård Construction
```
Hash(message) = f(f(f(f(IV, block1), block2), block3), block4)
```

### Key Points
- Hash is built block-by-block
- Each block's output becomes the input for the next
- The internal state is exposed in the final hash

## The Vulnerability

### HMAC-SHA1 Example
```
HMAC(key, message) = SHA1(key || message)
Hash = 5d41402abc4b2a76b9719d911017c592
```

### Attack Process
1. Attacker knows the message
2. Attacker knows the hash
3. Attacker doesn't know the key length
4. **Attacker can compute**: SHA1(key || message || attacker_data)

Without knowing the key!

## Mathematical Foundation

### SHA-1 State Recovery
The output of SHA-1 IS the internal state needed to continue hashing.

### Padding Exploitation
SHA-1 appends:
- 0x80 byte
- Zeros
- Message length (in bits)

Attacker can predict the padding and continue from the hash output.

## Step-by-Step Attack

### Step 1: Obtain Original Message and Hash
```
Message: "pay alice $1"
Hash: SHA1(key || message)
```

### Step 2: Guess Key Length
Typically 8-64 bytes. Try each possibility.

### Step 3: Calculate Padding
Determine how the message was padded during hashing.

### Step 4: Extend the Message
```
New_Hash = SHA1_continue(hash, secret_data)
```

### Step 5: Forge HMAC
```
New_HMAC = SHA1(key || original_message || padding || attacker_data)
Attacker_knows = SHA1(hash || attacker_data)
```

## Vulnerable Hash Functions

❌ **Vulnerable to Length Extension**
- MD5
- SHA-1
- SHA-2 (SHA-256, SHA-512)
- RIPEMD

✅ **Resistant to Length Extension**
- SHA-3 (uses sponge construction)
- BLAKE2
- ChaCha20

## Affected Systems

### 1. Authentication Systems
If using HMAC-SHA1 incorrectly without constant-time comparison.

### 2. API Authentication
Custom authentication tokens based on SHA-1/SHA-2.

### 3. Message Authentication
Plain SHA1(key || message) instead of proper HMAC.

## Real-World Examples

### Flickr API (2009)
Flickr's authentication token was vulnerable to length extension attacks.

### Rails Secret Tokens
Early versions of Rails used vulnerable HMAC implementations.

## Exploit Process

### Tool: hashpumpy
```bash
echo -n "The quick brown fox jumps over the lazy dog" > msg.txt
hashpumpy -s 356a192b7913b04c54574d18c28d46e6395428ab -a " || admin=true" -k 6 msg.txt
```

### Manual Implementation
```python
# Continue hashing from a known SHA1 state
from hashlib import sha1

# Original hash (as integer tuple)
original_hash = "5d41402abc4b2a76b9719d911017c592"

# Continue from this state
forged_hash = sha1_extension(original_hash, new_data)
```

## Attack Workflow

1. **Identify**: Find HMAC-SHA1 or SHA-1 based authentication
2. **Capture**: Obtain a valid message and its signature
3. **Extend**: Add attacker data to message
4. **Forge**: Generate valid signature for extended message
5. **Exploit**: Send forged request to server

## Code Example

```python
import hashlib

def length_extension_attack(original_hash, original_length, new_data, key_length=6):
    """
    Forge a SHA1 HMAC using length extension attack
    """
    # Reconstruct the internal state from the hash
    h = [int(original_hash[i:i+8], 16) for i in range(0, 40, 8)]
    
    # Add padding for length extension
    length = (original_length + len(new_data)) * 8
    
    # Create a new hash object with modified state
    # Continue hashing from here...
    
    return forged_hash
```

## Prevention

✅ **Use Proper HMAC**
```python
import hmac

message = b"data"
key = b"secret"

# Correct way
tag = hmac.new(key, message, hashlib.sha256).digest()
```

✅ **Use SHA-3 or BLAKE2**
Not vulnerable to length extension attacks.

✅ **Use Authenticated Encryption**
- AES-GCM
- ChaCha20-Poly1305

✅ **Never Roll Your Own Crypto**
Use established libraries.

## Key Takeaways

✅ Don't use HMAC-SHA1 alone for authentication  
✅ Use HMAC correctly (hmac.new, not SHA1(key||msg))  
✅ Consider SHA-3 or BLAKE2 for new systems  
✅ Use authenticated encryption (AEAD) when possible  
✅ Validate inputs on the server side  

## References

- "The Security of Practical Private Information Retrieval"
- Length Extension Attack on MD5, SHA-1, SHA-256, etc.
- CryptoPals Challenge 29-30

---

**Status**: Ready for exploitation  
**Difficulty**: Hard  
**Time to Complete**: 60-90 minutes
