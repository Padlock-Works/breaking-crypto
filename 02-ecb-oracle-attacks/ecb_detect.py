#!/usr/bin/env python3
"""
ECB Oracle Attacks - Electronic Codebook Mode Exploitation

Electronic Codebook (ECB) mode encrypts each block independently,
creating predictable patterns in ciphertext. This script demonstrates
how to exploit ECB vulnerabilities through oracle attacks.

Key concepts:
- Same plaintext block → Same ciphertext block
- Patterns in plaintext are preserved in ciphertext
- Block-by-byte decryption through careful plaintext control

Usage:
    python3 ecb_detect.py
    python3 ecb_decrypt_oracle.py
"""

import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


class ECBOracle:
    """
    Simulates an ECB encryption oracle.
    Real scenario: Web service that encrypts user input.
    """
    
    def __init__(self, key=None):
        """
        Initialize the ECB oracle with a secret key.
        
        Args:
            key: 16-byte AES key (generated if None)
        """
        self.key = key or os.urandom(16)
        self.block_size = 16
    
    def encrypt(self, plaintext):
        """
        Encrypt plaintext using AES-ECB.
        
        Args:
            plaintext: bytes to encrypt
        
        Returns:
            bytes: Ciphertext
        """
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        
        cipher = AES.new(self.key, AES.MODE_ECB)
        padded = pad(plaintext, self.block_size)
        return cipher.encrypt(padded)
    
    def decrypt(self, ciphertext):
        """
        Decrypt ciphertext using AES-ECB.
        
        Args:
            ciphertext: bytes to decrypt
        
        Returns:
            bytes: Plaintext
        """
        cipher = AES.new(self.key, AES.MODE_ECB)
        padded = cipher.decrypt(ciphertext)
        return unpad(padded, self.block_size)


def detect_block_size(oracle):
    """
    Detect the cipher block size by analyzing ciphertext length changes.
    
    Args:
        oracle: ECBOracle instance
    
    Returns:
        int: Block size in bytes
    """
    print("[*] Detecting block size...")
    
    # Start with empty input
    prev_length = len(oracle.encrypt(b""))
    
    # Incrementally increase input
    for i in range(1, 64):
        plaintext = b"A" * i
        ciphertext = oracle.encrypt(plaintext)
        curr_length = len(ciphertext)
        
        # Block size is when ciphertext length increases
        if curr_length > prev_length:
            block_size = curr_length - prev_length
            print(f"[+] Detected block size: {block_size} bytes")
            return block_size
        
        prev_length = curr_length
    
    print("[!] Could not detect block size")
    return None


def detect_ecb_mode(oracle, block_size):
    """
    Detect if ECB mode is being used by sending identical blocks.
    
    In ECB mode, identical plaintext blocks produce identical ciphertext blocks.
    In other modes (CBC, CTR, etc.), this doesn't happen.
    
    Args:
        oracle: ECBOracle instance
        block_size: Size of cipher blocks
    
    Returns:
        bool: True if ECB mode detected
    """
    print("\n[*] Detecting ECB mode...")
    print("[*] Sending two identical blocks...")
    
    # Create plaintext with two identical blocks
    plaintext = b"A" * (block_size * 2)
    ciphertext = oracle.encrypt(plaintext)
    
    # Extract the two ciphertext blocks
    block1 = ciphertext[:block_size]
    block2 = ciphertext[block_size:block_size*2]
    
    if block1 == block2:
        print(f"[+] ECB mode detected!")
        print(f"[+] Block 1: {block1.hex()}")
        print(f"[+] Block 2: {block2.hex()}")
        print(f"[+] Blocks are identical (ECB signature)")
        return True
    else:
        print(f"[!] ECB mode NOT detected (blocks are different)")
        print(f"[+] This is likely CBC, CTR, or another mode")
        return False


def build_block_dictionary(oracle, block_size):
    """
    Build a dictionary of plaintext → ciphertext block mappings.
    
    Args:
        oracle: ECBOracle instance
        block_size: Size of cipher blocks
    
    Returns:
        dict: Maps plaintext blocks to ciphertext blocks
    """
    print("\n[*] Building block dictionary...")
    
    dictionary = {}
    
    # Try all possible byte values
    for byte_val in range(256):
        # Create plaintext block with padding
        plaintext = bytes([byte_val]) * block_size
        ciphertext = oracle.encrypt(plaintext)
        
        # Store mapping
        ciphertext_block = ciphertext[:block_size]
        dictionary[ciphertext_block] = plaintext
    
    print(f"[+] Built dictionary with {len(dictionary)} entries")
    return dictionary


def decrypt_secret_byte_by_byte(oracle, secret_prefix, block_size, max_bytes=50):
    """
    Decrypt secret data byte-by-byte using ECB oracle.
    
    This is the core ECB decryption attack.
    
    Args:
        oracle: ECBOracle instance
        secret_prefix: Known prefix before secret
        block_size: Size of cipher blocks
        max_bytes: Maximum bytes to decrypt
    
    Returns:
        bytes: Recovered plaintext
    """
    print("\n[*] Starting byte-by-byte decryption...")
    
    recovered = b""
    
    for position in range(max_bytes):
        print(f"[*] Decrypting byte {position + 1}...")
        
        # Calculate padding needed
        current_length = len(secret_prefix) + len(recovered)
        padding_length = block_size - (current_length % block_size) - 1
        
        if padding_length < 0:
            padding_length += block_size
        
        # Create input that aligns secret to block boundary
        input_bytes = b"A" * padding_length
        
        # Encrypt to get the block containing our secret byte
        ciphertext = oracle.encrypt(secret_prefix + input_bytes + recovered + b"X" * block_size)
        target_block = ciphertext[:block_size]
        
        # Try all possible bytes
        found = False
        for byte_val in range(256):
            test_plaintext = secret_prefix + input_bytes + recovered + bytes([byte_val])
            test_ciphertext = oracle.encrypt(test_plaintext)
            test_block = test_ciphertext[:block_size]
            
            if test_block == target_block:
                recovered += bytes([byte_val])
                print(f"[+] Found byte: {chr(byte_val) if 32 <= byte_val < 127 else hex(byte_val)}")
                found = True
                break
        
        if not found:
            print(f"[!] Could not find byte at position {position}")
            break
    
    return recovered


def demonstrate_ecb_attack():
    """
    Demonstrate the complete ECB oracle attack.
    """
    print("="*70)
    print("ECB Oracle Attack - Complete Demonstration")
    print("="*70)
    
    # Secret data that would be protected by encryption
    secret_message = b"SECRET_PASSWORD_FLAG_IS_HERE"
    
    # Initialize oracle
    print("\n[*] Setting up ECB oracle...")
    oracle = ECBOracle()
    print(f"[+] Oracle initialized with random key")
    
    # Step 1: Detect block size
    print("\n" + "="*70)
    print("STEP 1: Detect Block Size")
    print("="*70)
    block_size = detect_block_size(oracle)
    
    # Step 2: Detect ECB mode
    print("\n" + "="*70)
    print("STEP 2: Detect ECB Mode")
    print("="*70)
    is_ecb = detect_ecb_mode(oracle, block_size)
    
    if not is_ecb:
        print("[!] ECB mode not detected - attack may not work")
        return
    
    # Step 3: Build dictionary
    print("\n" + "="*70)
    print("STEP 3: Build Block Dictionary")
    print("="*70)
    block_dict = build_block_dictionary(oracle, block_size)
    
    # Step 4: Decrypt secret
    print("\n" + "="*70)
    print("STEP 4: Decrypt Secret Data")
    print("="*70)
    secret_prefix = b""
    decrypted = decrypt_secret_byte_by_byte(oracle, secret_prefix, block_size, len(secret_message))
    
    # Results
    print("\n" + "="*70)
    print("ATTACK RESULTS")
    print("="*70)
    print(f"[+] Original secret: {secret_message}")
    print(f"[+] Decrypted data:  {decrypted}")
    print(f"[+] Match: {decrypted == secret_message}")
    print()


def demonstrate_pattern_recognition():
    """
    Demonstrate how ECB preserves plaintext patterns.
    """
    print("\n" + "="*70)
    print("ECB Pattern Recognition - Visual Demonstration")
    print("="*70)
    
    oracle = ECBOracle()
    block_size = 16
    
    print("\n[*] Encrypting messages with repeated patterns...\n")
    
    # Example 1: Repeated word
    msg1 = b"AAAAAAAAAAAAAAAA" + b"AAAAAAAAAAAAAAAA"  # Two identical blocks
    ct1 = oracle.encrypt(msg1)
    print(f"Message:   {msg1}")
    print(f"Ciphertext blocks:")
    for i in range(0, len(ct1), block_size):
        print(f"  Block {i//block_size}: {ct1[i:i+block_size].hex()}")
    
    # Example 2: Different message
    msg2 = b"AAAAAAAAAAAAAAAA" + b"BBBBBBBBBBBBBBBB"  # Two different blocks
    ct2 = oracle.encrypt(msg2)
    print(f"\nMessage:   {msg2}")
    print(f"Ciphertext blocks:")
    for i in range(0, len(ct2), block_size):
        print(f"  Block {i//block_size}: {ct2[i:i+block_size].hex()}")
    
    print("\n[+] Observation:")
    print(f"    Same plaintext (AAA...) → Same ciphertext (ECB weakness)")
    print()


def main():
    """
    Main function.
    """
    # Demonstrate basic ECB attack
    demonstrate_ecb_attack()
    
    # Show pattern recognition
    demonstrate_pattern_recognition()
    
    # Print summary
    print("\n" + "="*70)
    print("ECB Oracle Attack - Key Takeaways")
    print("="*70)
    print("""
[!] VULNERABILITY CHARACTERISTICS:
    - Same plaintext block → Same ciphertext block
    - Patterns in plaintext visible in ciphertext
    - No randomization per block
    - Deterministic encryption

[!] ATTACK VECTORS:
    1. Block size detection (send increasing data)
    2. ECB mode detection (send identical blocks)
    3. Build plaintext ↔ ciphertext dictionary
    4. Decrypt secret byte-by-byte by oracle queries

[!] ATTACK COMPLEXITY:
    - Block size detection: O(n) where n = max block size
    - Dictionary building: O(256 * block_size)
    - Secret decryption: O(secret_length * 256 * block_size)
    - Total queries: ~65,000 per 16-byte secret

[+] PREVENTION:
    - NEVER use ECB mode
    - Use CBC, CTR, GCM, or ChaCha20-Poly1305
    - Add authentication (HMAC or AEAD)
    - Randomize with IV for each message
    - Use PKCS#7 or proper padding schemes
    """)


if __name__ == "__main__":
    main()
