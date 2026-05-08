# Padding Oracle Attacks - Exploiting Encryption Padding Validation

## Overview

Padding Oracle attacks exploit how applications handle invalid padding in encrypted messages. When a server reveals whether decryption failed due to invalid padding, it leaks information that attackers can use to decrypt ciphertext without knowing the encryption key.

## How Padding Works

### PKCS#7 Padding Example
If block size is 16 bytes and plaintext is 10 bytes:
```
Plaintext:  [10 bytes of data] [6 padding bytes]
Padding:    Each padding byte = 0x06 (number of padding bytes)
```

### Valid vs Invalid Padding
- **Valid**: Last N bytes have value N
- **Invalid**: Doesn't follow the padding scheme

## The Padding Oracle Vulnerability

### The Oracle
An encryption oracle that tells you if padding is valid:
- "Decryption successful" → Valid padding
- "Invalid padding" → Invalid padding

This binary response is the "oracle" that leaks information.

## Attack Process

### Phase 1: Reconnaissance
- Capture ciphertext from legitimate requests
- Identify block size (usually 16 bytes for AES)
- Confirm padding oracle exists (error messages reveal padding status)

### Phase 2: Byte-by-Byte Decryption
- Modify ciphertext byte by byte
- Observe oracle responses
- Deduce plaintext through systematic bit flipping

### Phase 3: Plaintext Recovery
- Repeat for each byte in each block
- Work backwards from the end of plaintext
- Build complete plaintext message

## Mathematical Foundation

### CBC Mode Decryption
```
Plaintext_i = Decrypt(Ciphertext_i) XOR Ciphertext_(i-1)
```

### Padding Oracle Logic
By controlling Ciphertext_(i-1) and observing responses, we can deduce Decrypt(Ciphertext_i).

## Attack Example

### Attacking AES-CBC with 16-byte blocks

1. Start with ciphertext that encrypts 16 bytes
2. Modify last byte of previous ciphertext block
3. Send to server
4. If padding is valid: we've found a plaintext byte
5. Repeat for all bytes

## Exploit Scripts

### 1. Padding Oracle Detection (detect_oracle.py)
Identifies if padding validation is exposed.

### 2. Byte Extraction (extract_byte.py)
Extracts one byte of plaintext.

### 3. Full Decryption (full_decryption.py)
Decrypts entire messages using padding oracle.

## Code Snippet

```python
def padding_oracle_attack(ciphertext):
    """
    Exploit padding oracle to decrypt ciphertext
    """
    plaintext = b""
    
    for block_num in range(len(ciphertext) // 16):
        for byte_pos in range(15, -1, -1):
            for test_byte in range(256):
                # Modify the byte and send to oracle
                modified = modify_ciphertext(ciphertext, test_byte)
                
                if oracle_returns_valid_padding(modified):
                    # Calculate plaintext byte
                    plaintext += calculate_byte(test_byte)
                    break
    
    return plaintext
```

## Real-World Examples

### CVE-2010-5806 - ASP.NET Padding Oracle
Microsoft's ASP.NET was vulnerable to padding oracle attacks on encrypted ViewState.

### TLS/SSL Padding Oracle
Earlier versions of SSL/TLS were vulnerable to padding oracle attacks.

## Defense Mechanisms

✅ **Use Authenticated Encryption (AEAD)**
- GCM (Galois/Counter Mode)
- ChaCha20-Poly1305
- AES-GCM

✅ **Proper Error Handling**
- Don't reveal whether error is due to padding
- Return generic error messages
- Use constant-time comparisons

✅ **Input Validation**
- Check HMAC before decrypting
- Implement "Encrypt-then-MAC" pattern

## Key Takeaways

✅ Never use CBC mode without authentication  
✅ Use AEAD modes (GCM, ChaCha20-Poly1305)  
✅ Don't leak padding validation information  
✅ Implement proper error handling  
✅ Use authenticated encryption for everything  

## References

- "Security Flaws in Universal Composability" - Bellare & Rogaway
- "Why CBC-mode Encryption is NOT Semantically Secure"
- Vaudenay's Original Padding Oracle Paper

---

**Status**: Ready for exploitation  
**Difficulty**: Hard  
**Time to Complete**: 45-60 minutes
