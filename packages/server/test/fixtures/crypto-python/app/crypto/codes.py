import random
import secrets
import string

ALPHABET = string.ascii_letters + string.digits


def reset_token():
    return "".join(random.choice(ALPHABET) for _ in range(32))  # expect: R20


def api_key():
    return secrets.token_urlsafe(32)


def shuffle_cards(cards):
    random.shuffle(cards)
    return cards
