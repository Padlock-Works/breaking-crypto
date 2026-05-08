#!/usr/bin/env python3
"""
Padding Oracle Attacks - Utilities

Helper functions for padding oracle exploitation.
"""

from Crypto.Util.Padding import pad


def craft_padding_oracle_payload(position, test_byte, base_data, block_size):
    """
    Craft a payload for padding oracle testing.
    
    Args:
        position: Byte position to modify
        test_byte: Value to XOR
        base_data: Base IV or ciphertext block
        block_size: Size of cipher blocks
    
    Returns:
        bytes: Modified data for oracle testing
    """
    modified = bytearray(base_data)
    modified[position] ^= test_byte
    return bytes(modified)


def check_padding(data, block_size):
    """
    Check if data has valid PKCS#7 padding.
    
    Args:
        data: bytes to check
        block_size: Size of cipher blocks
    
    Returns:
        bool: True if padding is valid
    """
    if len(data) == 0:
        return False
    
    padding_length = data[-1]
    
    if padding_length > block_size or padding_length == 0:
        return False
    
    # Check all padding bytes
    for i in range(padding_length):
        if data[-(i + 1)] != padding_length:
            return False
    
    return True


if __name__ == "__main__":
    print("Padding Oracle Utilities - For use in padding oracle scripts")
    print("Import this module to use the functions\n")
