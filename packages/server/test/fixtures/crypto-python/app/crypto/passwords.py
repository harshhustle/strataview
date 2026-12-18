import hashlib

import bcrypt


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # expect: R15


def derive_password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)  # expect: R17


def bcrypt_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=8))  # expect: R17
