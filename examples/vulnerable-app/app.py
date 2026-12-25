# Example intentionally vulnerable app for scanner demos. Do not deploy.
# RSA key generation, ECDSA secp256k1 signing, Ed25519 signatures,
# X25519 ECDH key exchange: all broken by a cryptographically relevant
# quantum computer running Shor's algorithm.
ALGORITHMS = ["RSA-2048", "ECDSA-secp256k1", "Ed25519", "X25519-ECDH"]
