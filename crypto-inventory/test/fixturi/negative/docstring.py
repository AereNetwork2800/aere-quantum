"""Modul fara criptografie.

Documentatia pomeneste rsa.generate_private_key(public_exponent=65537, key_size=1024)
si hashlib.md5(data), dar nu le cheama.
"""
import hashlib


def f(x):
    """Returneaza x. Nu foloseste hashlib.sha1(x)."""
    # hashlib.md5(x) intr-un comentariu nu e o folosire
    text = "hashlib.md5 apare aici doar ca text"
    return x, text, hashlib
