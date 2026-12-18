import ssl

import requests


def fetch_partner(url):
    return requests.get(url, verify=False)  # expect: R19


def raw_socket_context():
    return ssl._create_unverified_context()  # expect: R19
