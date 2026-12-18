import hmac
import hashlib
import os

import jwt


def read_claims(token):
    return jwt.decode(token, options={"verify_signature": False})  # expect: R18


def issue(user_id):
    return jwt.encode({"sub": user_id}, "hard-coded-jwt-secret", algorithm="HS256")  # expect: R21


def verify(token):
    return jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])


def sign_webhook(body):
    return hmac.new(b"webhook-signing-key", body, hashlib.sha256).hexdigest()  # expect: R21
