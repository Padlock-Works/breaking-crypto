# Cryptographic Attack Tools

Utility scripts and helper functions for cryptographic exploitation.

## Contents

### Python Utilities
- `rsa_utils.py` - RSA factorization and key recovery
- `aes_utils.py` - AES encryption/decryption helpers
- `hash_utils.py` - Hash manipulation utilities
- `oracle_utils.py` - Padding oracle and ECB oracle helpers

### Exploit Scripts
- `rsa_factor.py` - Automated RSA factorization
- `padding_oracle_exploit.py` - Padding oracle attack
- `ecb_decrypt.py` - ECB oracle exploitation
- `bit_flip_exploit.py` - Bit-flipping attack automation

### Analysis Tools
- `entropy_analyzer.py` - Entropy and randomness analysis
- `key_finder.py` - Searches for hardcoded keys in source code
- `hash_extender.py` - Length extension attack implementation

## Installation

```bash
pip install -r requirements.txt
```

## Usage Examples

### RSA Factorization
```bash
python3 rsa_factor.py --modulus 43941819371451617899582143885098799360907134939870946637129466519309346255747
```

### Padding Oracle Attack
```bash
python3 padding_oracle_exploit.py --url http://target.com/decrypt --wordlist wordlist.txt
```

### Entropy Analysis
```bash
python3 entropy_analyzer.py --data randomdata.bin
```

## Tool Categories

### Factorization
- Pollard's rho algorithm
- Trial division
- Fermat's method
- GCD-based attacks

### Cryptanalysis
- Frequency analysis
- Pattern recognition
- Statistical testing
- Entropy calculation

### Oracles
- Padding validation simulation
- ECB oracle simulation
- Bit-flipping automation

### Key Recovery
- Hardcoded secret detection
- PRNG state recovery
- Weak key identification

## Requirements

See `requirements.txt` for Python dependencies.

## Legal Notice

⚠️ These tools are for educational and authorized security testing only.  
Unauthorized access to computer systems is illegal.

---

**Last Updated**: 2026-05-08
