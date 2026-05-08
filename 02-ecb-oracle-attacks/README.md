# ECB Oracle Attacks - Electronic Codebook Mode Exploitation

## Overview

Electronic Codebook (ECB) mode is the simplest block cipher mode of operation. It encrypts each block of plaintext independently using the same key, which creates predictable patterns in the ciphertext. This makes ECB vulnerable to various attacks.

## Why ECB is Insecure

### The Problem
- Same plaintext block → Same ciphertext block (under the same key)
- Patterns in plaintext are preserved in ciphertext
- No randomization or diffusion between blocks

### Visual Example
When encrypting an image with ECB, the original image structure is visible in the ciphertext. This is the famous ECB penguin problem.

## Attack Vectors

### 1. Block Alignment Attacks
Attacker aligns plaintext to block boundaries to deduce encrypted blocks.

### 2. Pattern Recognition
Identifying repeated plaintext by observing repeated ciphertext blocks.

### 3. Byte-by-Byte Decryption
Using the ECB oracle to decrypt plaintext byte by byte through careful plaintext crafting.

### 4. Known Plaintext Attacks
With known plaintext-ciphertext pairs, build a decryption dictionary.

## ECB Oracle Attack Process

### Step 1: Discover Block Size
Send increasing lengths of dummy data until ciphertext changes.

### Step 2: Detect ECB Mode
Send 2 identical blocks of plaintext. If ciphertext blocks are identical, ECB is likely being used.

### Step 3: Leak Information
By controlling plaintext and observing ciphertext, extract secret information byte by byte.

### Step 4: Decrypt
Build the complete plaintext using the oracle.

## Tools and Scripts

### 1. Block Size Detection (detect_block_size.py)
Determines the cipher block size used.

### 2. ECB Detection (detect_ecb.py)
Identifies if ECB mode is being used.

### 3. Byte-by-Byte Decryption (ecb_decrypt_oracle.py)
Extracts plaintext using ECB oracle vulnerability.

## Code Examples

### Detecting ECB Mode
```python
def is_ecb_mode(ciphertext):
    """Check if repeated blocks exist (ECB signature)"""
    for i in range(0, len(ciphertext) - 16, 16):
        block1 = ciphertext[i:i+16]
        for j in range(i+16, len(ciphertext) - 16, 16):
            block2 = ciphertext[j:j+16]
            if block1 == block2:
                return True
    return False
```

## Attack Workflow

1. **Reconnaissance**: Determine block size and confirm ECB mode
2. **Oracle Setup**: Craft inputs to control plaintext blocks
3. **Information Leakage**: Extract secret data byte by byte
4. **Exploitation**: Complete decryption of protected data
5. **Verification**: Confirm recovered plaintext

## Prevention

⚠️ **NEVER use ECB mode for anything other than single-block encryption**

Use secure modes instead:
- CBC (Cipher Block Chaining) with HMAC
- CTR (Counter mode)
- GCM (Galois/Counter Mode) - provides authentication
- ChaCha20-Poly1305

## Key Takeaways

✅ ECB is fundamentally broken for multi-block encryption  
✅ Always use authenticated encryption modes (AEAD)  
✅ Implement proper block cipher mode selection in applications  
✅ Use libraries that default to secure modes (libsodium, etc.)  
✅ Test encryption implementations for ECB usage  

## References

- NIST SP 800-38A: Recommendation for Block Cipher Modes of Operation
- The ECB Penguin (visual demonstration of ECB weakness)
- CryptoPals Challenge Set 1, Challenge 7

---

**Status**: Ready for exploitation  
**Difficulty**: Medium  
**Time to Complete**: 30-45 minutes
