#!/usr/bin/env python3
"""
Insecure Randomness - Utilities

Helper functions for PRNG analysis and exploitation.
"""

import random
import math


def calculate_entropy(data):
    """
    Calculate Shannon entropy of data.
    
    Args:
        data: bytes to analyze
    
    Returns:
        float: Entropy value (0.0 to 8.0 for bytes)
    """
    if len(data) == 0:
        return 0.0
    
    # Count byte frequencies
    freq = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    
    # Calculate entropy
    entropy = 0.0
    for count in freq.values():
        p = count / len(data)
        entropy -= p * math.log2(p)
    
    return entropy


def test_randomness_chi_squared(data):
    """
    Perform chi-squared test for randomness.
    
    Args:
        data: bytes to test
    
    Returns:
        float: Chi-squared value (lower = more random)
    """
    # Count byte frequencies
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    
    # Expected frequency for random data
    expected = len(data) / 256.0
    
    # Calculate chi-squared
    chi_squared = 0.0
    for count in freq:
        chi_squared += ((count - expected) ** 2) / expected
    
    return chi_squared


def analyze_prng_output(output_stream, sample_size=1000):
    """
    Analyze PRNG output for weaknesses.
    
    Args:
        output_stream: List or generator of PRNG outputs
        sample_size: Size of sample to analyze
    
    Returns:
        dict: Analysis results
    """
    if hasattr(output_stream, '__next__'):
        samples = [next(output_stream) for _ in range(sample_size)]
    else:
        samples = output_stream[:sample_size]
    
    # Convert to bytes
    data = bytes(s & 0xFF for s in samples)
    
    entropy = calculate_entropy(data)
    chi_squared = test_randomness_chi_squared(data)
    
    return {
        'entropy': entropy,
        'chi_squared': chi_squared,
        'is_likely_random': entropy > 7.5 and chi_squared < 300
    }


if __name__ == "__main__":
    print("Insecure Randomness Utilities")
    print("Import this module to use the functions\n")
