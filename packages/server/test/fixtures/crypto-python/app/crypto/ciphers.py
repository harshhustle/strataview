import os

from Crypto.Cipher import AES, DES


def encrypt_record(data):
    cipher = AES.new(b"0123456789abcdef", AES.MODE_ECB)  # expect: R15, R21
    return cipher.encrypt(data)


def legacy_encrypt(data, iv):
    cipher = DES.new(os.environ["DES_KEY"].encode(), DES.MODE_CBC, iv)  # expect: R15
    return cipher.encrypt(data)
