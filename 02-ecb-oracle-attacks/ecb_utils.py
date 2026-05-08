#!/usr/bin/env python3
"""
ECB Oracle Attacks - Utilities for ECB Exploitation

Helper functions for ECB oracle attacks including:
- Block analysis
- Pattern detection
- ECB-specific vulnerability checks
"""

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad


def find_repeated_blocks(ciphertext, block_size=16):
    """
    Find repeated blocks in ciphertext (ECB signature).
    
    Args:
        ciphertext: bytes to analyze
        block_size: Size of cipher blocks
    
    Returns:
        dict: Maps ciphertext block to list of positions
    """
    blocks = {}
    
    for i in range(0, len(ciphertext) - block_size + 1, block_size):
        block = ciphertext[i:i + block_size]
        if block not in blocks:
            blocks[block] = []
        blocks[block].append(i // block_size)
    
    repeated = {k: v for k, v in blocks.items() if len(v) > 1}
    return repeated


def analyze_ecb_ciphertext(ciphertext, block_size=16):
    """
    Analyze ciphertext for ECB mode characteristics.
    
    Args:
        ciphertext: bytes to analyze
        block_size: Size of cipher blocks
    
    Returns:
        dict: Analysis results
    """
    total_blocks = len(ciphertext) // block_size
    unique_blocks = len(set(ciphertext[i:i+block_size] 
                           for i in range(0, len(ciphertext) - block_size + 1, block_size)))
    
    repeated = find_repeated_blocks(ciphertext, block_size)
    repetition_ratio = unique_blocks / total_blocks if total_blocks > 0 else 1.0
    
    return {
        'total_blocks': total_blocks,
        'unique_blocks': unique_blocks,
        'repeated_blocks': len(repeated),
        'repetition_ratio': repetition_ratio,
        'is_likely_ecb': repetition_ratio < 0.8  # More than 20% repetition
    }


def estimate_secret_length(oracle, block_size, max_length=100):
    """
    Estimate length of secret data appended by oracle.
    
    Args:
        oracle: ECBOracle instance
        block_size: Size of cipher blocks
        max_length: Maximum length to check
    
    Returns:
        int: Estimated secret length
    """
    base_length = len(oracle.encrypt(b""))
    
    for i in range(1, max_length):
        ciphertext = oracle.encrypt(b"A" * i)
        if len(ciphertext) > base_length:
            secret_length = base_length - i
            return secret_length if secret_length > 0 else 0
    
    return None


def create_attack_payload(prefix, suffix, block_size):
    """
    Create payload for ECB oracle attack with specific alignment.
    
    Args:
        prefix: Known prefix bytes
        suffix: Known suffix bytes
        block_size: Size of cipher blocks
    
    Returns:
        bytes: Attack payload
    """
    total_len = len(prefix) + len(suffix)
    padding = block_size - (total_len % block_size)
    if padding == 0:
        padding = block_size
    
    return prefix + (b"\x00" * padding) + suffix


if __name__ == "__main__":
    print("ECB Utilities - For use in ECB exploitation scripts")
    print("Import this module to use the functions\n")
