# File Integrity Checker with Digital Signature

# The decription of the Project 
This project is a File Integrity Checker that uses SHA-256 hashing and RSA digital signatures to verify whether a file has been tampered with or modified.

## The Features
- SHA-256 hashing for file integrity
- RSA public/private key generation
- Digital signature creation
- Signature verification system
- Binary file reading for cross-platform consistency

# How It Works
1. User provides a file path
2. File is read in binary mode
3. SHA-256 hash is generated
4. Hash is signed using RSA private key
5. Signature is verified using public key
6. System outputs whether file is intact or tampered

## How to Run
Install dependencies: