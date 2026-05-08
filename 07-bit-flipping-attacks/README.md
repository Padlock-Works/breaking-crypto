# Bit-Flipping Attacks - Exploiting Unauthenticated Encryption

## Overview

Bit-flipping attacks exploit systems that use encryption without authentication (unauthenticated encryption). By modifying ciphertext bits, attackers can manipulate the plaintext in predictable ways after decryption, leading to privilege escalation, authentication bypass, and data tampering.

## The Core Vulnerability

### Unauthenticated Encryption
Encryption that does NOT verify integrity or authenticity.

**Vulnerable**: AES-CBC without MAC  
**Secure**: AES-GCM, ChaCha20-Poly1305 (authenticated encryption)

### Why It's Dangerous
- Application trusts encrypted data without verification
- Attacker can modify ciphertext
- Modifications result in predictable plaintext changes
- No detection of tampering

## CBC Mode Vulnerability

### How AES-CBC Works
```
C_i = AES.encrypt(P_i XOR C_{i-1})
P_i = AES.decrypt(C_i) XOR C_{i-1}
```

### The Attack Vector
If attacker modifies C_{i-1}, the decryption changes:
```
P_i' = AES.decrypt(C_i) XOR C_{i-1}'
```

### XOR Property
```
If C_{i-1}' = C_{i-1} XOR X
Then P_i' = P_i XOR X
```

**This means**: Attacker can flip specific bits in plaintext!

## Attack Workflow

### Step 1: Identify CBC Mode
Confirm application uses AES-CBC without authentication.

### Step 2: Understand Plaintext Format
```json
{"role":"user", "username":"alice"}
```

### Step 3: Craft Bit-Flip XOR
To change '0' to '1':
```
ASCII '0' = 0x30 = 00110000
ASCII '1' = 0x31 = 00110001
XOR diff  = 0x01 = 00000001
```

### Step 4: Apply XOR to Ciphertext
```python
ciphertext[position] ^= 0x01
```

### Step 5: Send Modified Ciphertext
Server decrypts and processes the modified plaintext.

## Real-World Example

### Scenario: Role-Based Access Control

**Original Request**:
```
POST /login
username=alice&password=secret123

Server responds:
auth_token = AES.encrypt("username=alice;role=0")
role_token = AES.encrypt("0")
```

**Attack**:
1. Attacker modifies role_token by flipping bit: 0x00 → 0x01
2. Attacker changes role from 0 to 1 (or admin=true)
3. Server accepts modified token without verification
4. Attacker gains elevated privileges

## Exploitation Steps

### Step 1: Capture Encrypted Cookie
```
Set-Cookie: role=41a27fc94f34c78a8e6e7d...
```

### Step 2: Convert to Bytes
```python
original_token = bytes.fromhex("41a27fc94f34c78a...")
```

### Step 3: Apply XOR Modification
```python
ciphertext_bytes = bytearray(original_token)
ciphertext_bytes[0] ^= 0x01  # Flip first bit
modified_token = ciphertext_bytes.hex()
```

### Step 4: Send Modified Cookie
```python
cookies = {"role": modified_token}
response = requests.get(url, cookies=cookies)
```

### Step 5: Observe Results
Server decrypts and uses modified plaintext.

## Code Example

```python
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# Original encryption
key = os.urandom(16)
iv = os.urandom(16)
plaintext = b"role=0"

cipher = AES.new(key, AES.MODE_CBC, iv)
ciphertext = cipher.encrypt(pad(plaintext, 16))

print(f"Original ciphertext: {ciphertext.hex()}")

# Bit-flipping attack
ciphertext_bytes = bytearray(ciphertext)
ciphertext_bytes[0] ^= 0x01  # Flip one bit

# Decrypt modified ciphertext
cipher = AES.new(key, AES.MODE_CBC, iv)
decrypted = unpad(cipher.decrypt(bytes(ciphertext_bytes)), 16)

print(f"Decrypted after bit-flip: {decrypted}")
# Output will show role changed from "0" to different character
```

## Attack Variations

### 1. Character Manipulation
```python
# Change 'user' to 'admin'
# Calculate XOR differences for each character
xor_diff = ord('admin') - ord('user')
ciphertext[position] ^= xor_diff
```

### 2. Boolean Flipping
```python
# Change 'false' to 'true'
# Flip bits strategically
for i in range(len(target_word)):
    ciphertext[pos+i] ^= ord(new_word[i]) ^ ord(old_word[i])
```

### 3. Null Byte Injection
```python
# Truncate strings by introducing null bytes
ciphertext[position] ^= target_byte
```

## Real-World Vulnerabilities

### 1. Apache Axis WS-Security
Vulnerable to bit-flipping attacks on encrypted SOAP messages.

### 2. TLS (Early Versions)
Older TLS implementations vulnerable to bit-flipping on CBC mode.

### 3. Custom Authentication Systems
Many applications implement encryption incorrectly without HMAC.

## Detection

### Server-Side
✅ Verify HMAC/authentication tag  
✅ Log suspicious decryption errors  
✅ Reject modified ciphertexts  

### Development
✅ Use AEAD modes (GCM, ChaCha20-Poly1305)  
✅ Code review for CBC without MAC  
✅ Security testing for bit-flipping  

## Prevention

### ✅ 1. Use Authenticated Encryption (AEAD)
```python
from Crypto.Cipher import AES

key = os.urandom(32)
cipher = AES.new(key, AES.MODE_GCM)
ciphertext, tag = cipher.encrypt_and_digest(plaintext)

# Decryption with verification
cipher = AES.new(key, AES.MODE_GCM, nonce=cipher.nonce)
try:
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
except ValueError:
    print("Authentication failed!")
```

### ✅ 2. Encrypt-then-MAC Pattern
```python
import hmac

# Encrypt
cipher = AES.new(key, AES.MODE_CBC, iv)
ciphertext = cipher.encrypt(pad(plaintext, 16))

# Add MAC
mac = hmac.new(key, ciphertext, hashlib.sha256).digest()

# Send both, verify MAC on receipt
```

### ✅ 3. Use Modern Libraries
- libsodium (secretbox, box)
- NaCl
- cryptography.io

### ✅ 4. Input Validation
```python
# Strict validation after decryption
if not isinstance(role, int) or role not in [0, 1, 2]:
    raise ValueError("Invalid role")
```

## Key Takeaways

✅ **Never use CBC mode without authentication**  
✅ **Use AEAD modes (AES-GCM, ChaCha20-Poly1305)**  
✅ **Implement Encrypt-then-MAC if not using AEAD**  
✅ **Verify all inputs from decrypted data**  
✅ **Use established cryptography libraries**  
✅ **Test for bit-flipping vulnerabilities in security assessments**  

## References

- Vaudenay, S. "Security Flaws in Universal Composability"
- CWE-327: Use of Broken Cipher
- NIST SP 800-38D: GCTR/GCM Mode

---

**Status**: Ready for exploitation  
**Difficulty**: Medium  
**Time to Complete**: 45-60 minutes
