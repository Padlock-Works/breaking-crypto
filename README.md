# Breaking Crypto the Simple Way

Exploiting common cryptographic mistakes.

This repository contains code and resources for learning cryptographic attack techniques and their exploitation using real-world applications. You will understand the mechanics of breaking cryptography through simpler methods, learning how attackers bypass cryptographic protections with minimal effort.

## Module Overview

### 🔐 Breaking Crypto the Simple Way
Exploiting common cryptographic mistakes through practical demonstrations.

### 🗝️ RSA and Weak Prime Generation
Learn about RSA vulnerabilities including:
- **ECB Oracles**: Exploit weaknesses in electronic codebook cipher mode
- **Padding Oracles**: Master techniques to exploit padding vulnerabilities
- **Shared Primes**: Understand how multiple keys sharing common primes can be broken
- **Predictable Prime Generation**: Exploit weak random number generators in RSA key generation

### 🔍 Length Extension Attacks
Learn how hash functions enable attackers to extend and manipulate data using length extension attacks.

### 🎲 Insecure Randomness
Learn how incorrectly configured randomness can lead to application compromise.

### 🔐 Authentication and Integrity
Explore HMAC vulnerabilities and bit-flipping attacks in unauthenticated encryption.

## Repository Structure

```
breaking-crypto/
├── README.md
├── 01-rsa-weak-primes/          # RSA factorization and weak prime exploitation
├── 02-ecb-oracle-attacks/       # ECB mode vulnerabilities
├── 03-padding-oracle-attacks/   # Padding oracle exploitation
├── 04-insecure-randomness/      # Weak random number generation attacks
├── 05-length-extension-attacks/ # Hash function exploitation
├── 06-hardcoded-keys/           # Client-side key exposure vulnerabilities
├── 07-bit-flipping-attacks/     # Unauthenticated encryption attacks
└── tools/                       # Utility scripts and tools
```

## Key Concepts

### Cryptographic Failures
- Weak key generation and management
- Improper encryption modes without authentication
- Hardcoded secrets in client-side code
- Insufficient randomness in cryptographic operations

### Attack Techniques
- **Brute Force**: Testing large key spaces when keys are weak
- **Mathematical Attacks**: Using number theory to factor RSA moduli
- **Oracle Attacks**: Exploiting encryption oracle behavior
- **Bit Flipping**: Manipulating ciphertext to control plaintext
- **Key Derivation Attacks**: Exploiting predictable key generation

## Learning Outcomes

Upon completion, you will have the expertise to:
- Identify and exploit cryptographic vulnerabilities
- Perform RSA factorization attacks
- Execute padding oracle attacks
- Exploit length extension vulnerabilities
- Detect and exploit hardcoded secrets
- Perform bit-flipping attacks on unauthenticated encryption
- Amplify your skills as a penetration tester

## Prerequisites

- Basic understanding of cryptography concepts
- Python 3.6+
- Familiarity with command-line tools
- Understanding of encryption basics (symmetric/asymmetric)

## Required Tools & Libraries

```bash
# Python libraries
pip install pycryptodome sympy requests

# System tools
# hashcat - https://hashcat.net/hashcat/
# FactorDB - https://factordb.com/ (online)
```

## Attack Categories

### 1. RSA Weak Primes
**Vulnerability**: Poorly generated or reused primes in RSA key generation
- Shared primes across multiple keys
- Predictable primes from weak RNGs
- Primes too close together (Fermat's method)

### 2. ECB Oracle Attacks
**Vulnerability**: Electronic Codebook mode reveals patterns in plaintext
- Block alignment exploitation
- Pattern recognition attacks

### 3. Padding Oracle Attacks
**Vulnerability**: Server responses leak padding validation information
- Byte-by-byte plaintext recovery
- Decryption oracle exploitation

### 4. Insecure Randomness
**Vulnerability**: Weak random number generation in cryptographic operations
- Predictable key generation
- Seed prediction attacks

### 5. Length Extension Attacks
**Vulnerability**: Hash functions without truncation are vulnerable to extension
- Message authentication bypass
- Forged signatures (in certain contexts)

### 6. Hardcoded Keys in Client-Side Code
**Vulnerability**: Encryption keys exposed in JavaScript or client applications
- Key extraction from browser storage
- Plaintext key in source code

### 7. Bit-Flipping Attacks
**Vulnerability**: Unauthenticated encryption allows ciphertext manipulation
- Role/privilege escalation
- Data tampering without detection

## Quick Start

### Clone the repository
```bash
git clone git@github.com:Padlock-Works/breaking-crypto.git
cd breaking-crypto
```

### Navigate to a specific attack category
```bash
cd 01-rsa-weak-primes
# Read the README.md for detailed instructions
python3 exploit.py
```

## Disclaimer

⚠️ **This repository is for educational purposes only.**

- Use this knowledge responsibly and ethically
- Only test on systems you own or have explicit written permission to test
- Unauthorized access to computer systems is illegal
- The author assumes no liability for misuse of this material

## Contributing

Contributions are welcome! Please submit pull requests with:
- Clear descriptions of the changes
- Working code examples
- Documentation and comments
- Test cases where applicable
- Ethical considerations

## License

This project is provided for educational and research purposes.

## References

- "P's and Q's: Factoring RSA Moduli" by Ross Anderson and Serge Vaudenay
- OWASP Cryptographic Failures
- PortSwigger Web Security Academy
- TryHackMe Breaking Crypto Module

---

**Last Updated**: 2026-05-08  
**Status**: Active Development  
**Organization**: Padlock Works - Cybersecurity Education
