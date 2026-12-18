import hashlib
import os
import psycopg2
import requests

from ..digest import fingerprint
from . import tokens

AUDIT_URL = os.environ.get("AUDIT_HOST", "http://audit:8080") + "/events"


class AccountService:
    def __init__(self):
        self.conn = psycopg2.connect(host=os.environ["DB_HOST"], password=os.environ["DB_PASSWORD"])

    def register(self, email, password):
        salt = os.urandom(16)
        derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
        self.conn.cursor().execute("INSERT INTO accounts (email, hash) VALUES (%s, %s)", (email, derived))
        return fingerprint(email)

    def login(self, email):
        self.conn.cursor().execute("SELECT id FROM accounts WHERE email = %s", (email,))
        requests.post(AUDIT_URL, json={"email": email, "kind": "login"})
        fingerprint(email)
        return tokens.issue(email)
