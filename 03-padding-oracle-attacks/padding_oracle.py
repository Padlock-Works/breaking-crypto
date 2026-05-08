#!/usr/bin/env python3
"""
Padding Oracle Attacks - Exploit Padding Validation Leaks

This script demonstrates padding oracle attacks on AES-CBC encryption.
When a server reveals whether decryption failed due to invalid padding,
it leaks enough information to decrypt any ciphertext.

Vulnerability: Server error messages reveal padding validation status.

Usage:
    python3 padding_oracle.py
"""

import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


class PaddingOracleServer:
    """
    Simulates a vulnerable server that reveals padding validation errors.
    """
    
    def __init__(self, key=None):
        """
        Initialize server with encryption key.
        
        Args:
            key: 16-byte AES key (generated if None)
        """
        self.key = key or os.urandom(16)
        self.block_size = 16
    
    def encrypt_message(self, plaintext):
        """
        Encrypt a message (server-side).
        
        Args:
            plaintext: bytes to encrypt
        
        Returns:
            tuple: (iv, ciphertext)
        """
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        
        iv = os.urandom(self.block_size)
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        padded = pad(plaintext, self.block_size)
        ciphertext = cipher.encrypt(padded)
        
        return iv, ciphertext
    
    def decrypt_and_check_padding(self, iv, ciphertext):
        """
        Decrypt and validate padding. Returns True if valid, False otherwise.
        This is the ORACLE - it leaks information about padding validity!
        
        Args:
            iv: Initialization vector
            ciphertext: bytes to decrypt
        
        Returns:
            bool: True if padding is valid, False if invalid
        """
        try:
            cipher = AES.new(self.key, AES.MODE_CBC, iv)
            plaintext = cipher.decrypt(ciphertext)
            # Attempt to unpad - this will raise exception if padding is invalid
            unpad(plaintext, self.block_size)
            return True  # Valid padding
        except ValueError:
            return False  # Invalid padding
    
    def is_valid_padding(self, iv, ciphertext):
        """
        Oracle function: Check if padding is valid.
        Attacker can call this repeatedly to craft valid messages.
        
        Args:
            iv: Initialization vector
            ciphertext: bytes to check
        
        Returns:
            bool: True if padding valid
        """
        return self.decrypt_and_check_padding(iv, ciphertext)


def find_valid_padding_byte(oracle, iv, ciphertext_block, block_size, known_bytes):
    """
    Find a valid padding byte using the oracle.
    
    This is the core of the padding oracle attack.
    By modifying bytes and checking validity, we can deduce plaintext.
    
    Args:
        oracle: PaddingOracleServer instance
        iv: Initialization vector
        ciphertext_block: The block to attack
        block_size: Size of cipher blocks
        known_bytes: Number of known plaintext bytes
    
    Returns:
        int: The plaintext byte value
    """
    # Try all possible byte values
    for byte_val in range(256):
        # Create modified IV/ciphertext
        modified_iv = bytearray(iv)
        modified_iv[-1 - known_bytes] ^= byte_val
        
        # Check if padding would be valid
        # For padding oracle, we want the last byte to be valid padding
        if oracle.is_valid_padding(bytes(modified_iv), ciphertext_block):
            return byte_val
    
    return None


def decrypt_with_padding_oracle(oracle, iv, ciphertext, block_size=16):
    """
    Decrypt ciphertext using padding oracle vulnerability.
    
    Args:
        oracle: PaddingOracleServer instance
        iv: Initialization vector
        ciphertext: bytes to decrypt
        block_size: Size of cipher blocks
    
    Returns:
        bytes: Decrypted plaintext
    """
    print("[*] Starting padding oracle attack...\n")
    
    plaintext = b""
    num_blocks = len(ciphertext) // block_size
    
    # Process each block
    for block_num in range(num_blocks):
        print(f"[*] Attacking block {block_num + 1}/{num_blocks}...")
        
        # Work backwards through the block
        for byte_pos in range(block_size):
            print(f"  [*] Byte {byte_pos + 1}/{block_size}...", end="", flush=True)
            
            # Get the ciphertext block we're attacking
            block_start = block_num * block_size
            ct_block = ciphertext[block_start:block_start + block_size]
            
            # Determine which IV/previous ciphertext to modify
            if block_num == 0:
                base = iv
            else:
                base = ciphertext[(block_num - 1) * block_size:block_num * block_size]
            
            # Try to find valid padding byte
            for test_val in range(256):
                modified = bytearray(base)
                # XOR the position we're attacking
                pos = block_size - 1 - byte_pos
                modified[pos] ^= test_val
                
                if oracle.is_valid_padding(bytes(modified), ct_block):
                    print(f" Found 0x{test_val:02x}")
                    plaintext = bytes([test_val]) + plaintext
                    break
    
    return plaintext


def demonstrate_padding_oracle():
    """
    Demonstrate the complete padding oracle attack.
    """
    print("="*70)
    print("Padding Oracle Attack - Complete Demonstration")
    print("="*70)
    
    # Create vulnerable server
    print("\n[*] Setting up vulnerable server...")
    server = PaddingOracleServer()
    print("[+] Server initialized with random key")
    
    # Secret message to protect
    secret_message = b"admin=true;user="
    print(f"[*] Secret message: {secret_message}")
    
    # Encrypt the message
    print("\n[*] Server encrypts message...")
    iv, ciphertext = server.encrypt_message(secret_message)
    print(f"[+] IV: {iv.hex()}")
    print(f"[+] Ciphertext: {ciphertext.hex()}")
    
    # Attack
    print("\n" + "="*70)
    print("ATTACKING...")
    print("="*70)
    
    decrypted = decrypt_with_padding_oracle(server, iv, ciphertext)
    
    # Results
    print("\n" + "="*70)
    print("ATTACK RESULTS")
    print("="*70)
    print(f"[+] Original:  {secret_message}")
    print(f"[+] Decrypted: {decrypted}")
    print(f"[+] Success:   {decrypted == secret_message}")
    print()


def demonstrate_error_oracle():
    """
    Demonstrate how error messages leak information.
    """
    print("\n" + "="*70)
    print("Padding Oracle - Error Message Leakage")
    print("="*70)
    
    server = PaddingOracleServer()
    
    # Create a test message
    plaintext = b"admin=false"
    iv, ciphertext = server.encrypt_message(plaintext)
    
    print("\n[*] Testing error messages...\n")
    
    # Valid ciphertext
    is_valid = server.is_valid_padding(iv, ciphertext)
    print(f"[*] Valid ciphertext: {is_valid}")
    print(f"    Response: {'200 OK' if is_valid else '400 Bad Request'}")
    
    # Modified ciphertext (invalid)
    modified_ct = bytearray(ciphertext)
    modified_ct[0] ^= 0xFF
    is_valid = server.is_valid_padding(iv, bytes(modified_ct))
    print(f"\n[*] Modified ciphertext: {is_valid}")
    print(f"    Response: {'200 OK' if is_valid else '400 Bad Request - Invalid Padding'}")
    
    print("\n[!] The server's response reveals padding validation status!")
    print("[!] Attacker can use this to forge messages byte-by-byte\n")


def main():
    """
    Main function.
    """
    # Demonstrate the attack
    demonstrate_padding_oracle()
    
    # Show error leakage
    demonstrate_error_oracle()
    
    # Print summary
    print("\n" + "="*70)
    print("Padding Oracle Attack - Key Takeaways")
    print("="*70)
    print("""
[!] VULNERABILITY CHARACTERISTICS:
    - Server reveals padding validation status via error messages
    - Attacker can craft ciphertext that decrypts validly
    - Binary oracle (valid/invalid) leaks plaintext
    - Works on ANY CBC-mode encryption without authentication

[!] ATTACK COMPLEXITY:
    - Queries needed: ~256 * block_count per plaintext byte
    - For 16-byte block: ~4,096 queries to decrypt one block
    - Feasible in real-time on web applications
    - Hundreds of decryptions observed in real CVEs

[!] REAL-WORLD EXAMPLES:
    - ASP.NET ViewState padding oracle (2010)
    - Java deserialization + CBC
    - Many custom implementations of CBC

[+] PREVENTION:
    - Use AEAD modes (AES-GCM, ChaCha20-Poly1305)
    - Never use CBC without HMAC
    - Implement Encrypt-then-MAC (MAC-then-encrypt safe)
    - Use constant-time comparison for validation
    - Don't leak error information about decryption
    - Upgrade to authenticated encryption
    """)


if __name__ == "__main__":
    main()
