# Public-Key Encryption System

A visual implementation of the Merkle-Hellman knapsack cryptosystem (1978), built to demonstrate asymmetric encryption concepts through an interactive GUI.

**Security Note:** This implementation is for educational purposes only.

---

## Why This Project

Understanding cryptographic primitives is increasingly relevant for technology-focused roles in consulting and finance:

- **Due diligence on cybersecurity companies** requires evaluating whether technical claims hold up
- **Fintech product assessment** often involves understanding how customer data and transactions are protected
- **Cyber risk modeling** for insurance or investment decisions depends on knowing what "encryption" actually means beyond the buzzword

This project takes a historically important cryptosystem and makes it interactive, showing the actual mathematics rather than treating encryption as a black box. The goal is to build intuition for how public-key cryptography works at a fundamental level.

---

## What It Does

The application walks through the complete encryption lifecycle:

1. **Key Generation** - Creates a public/private keypair using superincreasing sequences and modular arithmetic
2. **Encryption** - Converts plaintext to binary and computes ciphertext using the public key
3. **Decryption** - Recovers the original message using the private key and a greedy subset-sum algorithm

Each step displays intermediate values and explains the underlying operations, making it useful for demonstrations or self-study.

---

## Technical Implementation

**Cryptographic Components**

- Miller-Rabin probabilistic primality testing for modulus selection
- Superincreasing sequence generation (each element exceeds the sum of all previous)
- Modular multiplicative inverse computation for decryption
- UTF-8 encoding with configurable block sizes (16-128 bits)

**Key Generation**
```
Private key: (e, q, w)
  - e: superincreasing sequence
  - q: prime modulus > sum(e)
  - w: multiplier coprime to q

Public key: h where h_i = (w * e_i) mod q
```

**Encryption/Decryption**
```
Encrypt: c = Σ(h_i * m_i) for message bits m
Decrypt: c' = c * w^(-1) mod q, then greedy subset-sum on e
```

---

## Running the Application

Requires Python 3.x with tkinter (included in standard installations).

```bash
python public-key-encryption-system.py
```

No external dependencies.

---

## Context

The Merkle-Hellman knapsack cryptosystem was one of the first practical public-key encryption schemes, published the same year as RSA. Its security relied on the difficulty of the subset-sum problem, but Shamir demonstrated in 1982 that the trapdoor could be exploited using lattice basis reduction.

This history makes it a useful teaching example: it illustrates both how asymmetric encryption works conceptually and why cryptographic security claims require rigorous analysis rather than intuitive assumptions about "hard problems."

---

## Structure

```
public-key-encryption-system.py    # Main application (single file)
README.md                          # This file
```

Built with Python standard library only (tkinter, math, random). 