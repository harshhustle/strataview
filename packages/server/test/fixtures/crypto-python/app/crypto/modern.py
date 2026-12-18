import os

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def make_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # expect: R16


def encrypt_blob(key, data):
    enc = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16)).encryptor()  # expect: R15
    return enc.update(data) + enc.finalize()


def encrypt_ok(data):
    key = os.urandom(32)
    nonce = os.urandom(16)
    return Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor().update(data)
