#!/usr/bin/env python3
"""Self-consistency check of the ECDH chapter-content recipe.

Simulates both sides exactly as the app does it (see
ecdh-content-findings.md): client P-256 keypair, y header =
base64(iv + AES-128-CBC-PKCS7(04||X||Y, dh_aes_token, iv)), server
answers its own uncompressed point in y and content =
base64(iv16 + AES-256-CBC-PKCS7(plaintext, shared_secret[:32], iv)).
No network, no credentials. Requires: pip install cryptography
"""
import base64
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# dh_aes_token as already used by the DH route (libencrypt.so value,
# public in fanqie-api-collection upstream/dh.rs).
TOKEN = base64.b64decode("rCXGfd2POMGzeiNIgo4iLg==")


def aes_enc(key, iv, data):
    p = padding.PKCS7(128).padder()
    d = p.update(data) + p.finalize()
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(d) + e.finalize()


def aes_dec(key, iv, data):
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    d = e.update(data) + e.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(d) + u.finalize()


def pub_bytes(priv):
    n = priv.public_key().public_numbers()
    return b"\x04" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def main():
    client = ec.generate_private_key(ec.SECP256R1())
    server = ec.generate_private_key(ec.SECP256R1())

    iv = os.urandom(16)
    y_header = base64.b64encode(iv + aes_enc(TOKEN, iv, pub_bytes(client))).decode()

    # Server: unwrap client point, derive secret, encrypt content.
    blob = base64.b64decode(y_header)
    client_pub_raw = aes_dec(TOKEN, blob[:16], blob[16:])
    assert len(client_pub_raw) == 65 and client_pub_raw[0] == 0x04
    cx = int.from_bytes(client_pub_raw[1:33], "big")
    cy = int.from_bytes(client_pub_raw[33:65], "big")
    client_pub = ec.EllipticCurvePublicNumbers(cx, cy, ec.SECP256R1()).public_key()
    server_secret = server.exchange(ec.ECDH(), client_pub)
    plain = "第一章 空屋 正文内容".encode()
    civ = os.urandom(16)
    content = base64.b64encode(civ + aes_enc(server_secret[:32], civ, plain)).decode()
    server_y = base64.b64encode(pub_bytes(server)).decode()

    # Client: fc1/b.a equivalent.
    sb = base64.b64decode(server_y)
    sx = int.from_bytes(sb[1:33], "big")
    sy = int.from_bytes(sb[33:65], "big")
    server_pub = ec.EllipticCurvePublicNumbers(sx, sy, ec.SECP256R1()).public_key()
    secret = client.exchange(ec.ECDH(), server_pub)
    raw = base64.b64decode(content)
    got = aes_dec(secret[:32], raw[:16], raw[16:])
    assert got == plain, got
    print("ecdh recipe self-check OK: y_header_len", len(y_header),
          "content_len", len(content))


if __name__ == "__main__":
    main()
