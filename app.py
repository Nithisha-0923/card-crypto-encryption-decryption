"""Credit Card Encryption & Decryption app (Flask + cryptography).
Educational project: use test card numbers only. Nothing is stored on the server."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

ITERATIONS = 200_000
ALGOS = {1: "AES-256-GCM", 2: "ChaCha20-Poly1305", 3: "AES-256-CBC"}
IDS = {v: k for k, v in ALGOS.items()}
PEPPER = os.urandom(32)  # secret key for the HMAC demo (resets on restart)


def derive_key(passphrase, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(passphrase.encode())


def seal(algo, key, data):
    """Return (nonce_or_iv, ciphertext)."""
    if algo == 3:  # AES-CBC: padding, no built-in integrity
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return iv, enc.update(padder.update(data) + padder.finalize()) + enc.finalize()
    nonce = os.urandom(12)
    cipher = AESGCM(key) if algo == 1 else ChaCha20Poly1305(key)
    return nonce, cipher.encrypt(nonce, data, None)


def unseal(algo, key, nonce, ct):
    if algo == 3:
        dec = Cipher(algorithms.AES(key), modes.CBC(nonce)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        padded = dec.update(ct) + dec.finalize()
        return unpadder.update(padded) + unpadder.finalize()
    cipher = AESGCM(key) if algo == 1 else ChaCha20Poly1305(key)
    return cipher.decrypt(nonce, ct, None)


def luhn_valid(number):
    if not number.isdigit() or not 13 <= len(number) <= 19:
        return False
    digits = [int(d) for d in number][::-1]
    total = sum(digits[0::2]) + sum(sum(divmod(d * 2, 10)) for d in digits[1::2])
    return total % 10 == 0


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/encrypt")
def encrypt():
    d = request.get_json(force=True)
    holder = (d.get("holder") or "").strip()
    number = re.sub(r"[\s-]", "", d.get("number") or "")
    expiry = (d.get("expiry") or "").strip()
    cvv = (d.get("cvv") or "").strip()
    passphrase = d.get("passphrase") or ""
    algo = IDS.get(d.get("algorithm"), 1)
    strict = bool(d.get("strict"))

    if not holder:
        return jsonify(error="Enter the card holder name."), 400
    if not number:
        return jsonify(error="Enter the card number."), 400
    if not expiry:
        return jsonify(error="Enter the expiry."), 400
    if not cvv:
        return jsonify(error="Enter the CVV."), 400
    if not passphrase:
        return jsonify(error="Enter a passphrase."), 400
    if strict:
        if not luhn_valid(number):
            return jsonify(error="Strict mode: card number failed the Luhn check."), 400
        if not re.fullmatch(r"(0[1-9]|1[0-2])/\d{2}", expiry):
            return jsonify(error="Strict mode: expiry must look like MM/YY."), 400
        if not re.fullmatch(r"\d{3,4}", cvv):
            return jsonify(error="Strict mode: CVV must be 3 or 4 digits."), 400
        if len(passphrase) < 8:
            return jsonify(error="Strict mode: passphrase needs at least 8 characters."), 400

    start = time.perf_counter()
    payload = json.dumps(dict(holder=holder, number=number, expiry=expiry, cvv=cvv)).encode()
    salt = os.urandom(16)
    nonce, ct = seal(algo, derive_key(passphrase, salt), payload)
    ms = round((time.perf_counter() - start) * 1000, 2)
    raw = bytes([algo]) + salt + nonce + ct
    return jsonify(
        token=base64.urlsafe_b64encode(raw).decode(),
        algorithm=ALGOS[algo],
        key_bits=256,
        kdf=f"PBKDF2-SHA256, {ITERATIONS:,} iterations",
        salt=salt.hex(),
        nonce=nonce.hex(),
        token_bytes=len(raw),
        authenticated=algo != 3,
        ms=ms,
    )


@app.post("/api/decrypt")
def decrypt():
    d = request.get_json(force=True)
    try:
        raw = base64.urlsafe_b64decode((d.get("token") or "").strip())
        algo = raw[0]
        n = 16 if algo == 3 else 12
        salt, nonce, ct = raw[1:17], raw[17:17 + n], raw[17 + n:]
        key = derive_key(d.get("passphrase") or "", salt)
        data = json.loads(unseal(algo, key, nonce, ct))
    except Exception:
        return jsonify(error="Decryption failed. Wrong passphrase or the token was changed."), 400
    data["algorithm"] = ALGOS[algo]
    return jsonify(data)


@app.post("/api/protect")
def protect():
    number = re.sub(r"[\s-]", "", (request.get_json(force=True).get("number") or ""))
    if not number:
        return jsonify(error="Enter the card number."), 400 
    return jsonify(
        sha256=hashlib.sha256(number.encode()).hexdigest(),
        hmac=hmac.new(PEPPER, number.encode(), hashlib.sha256).hexdigest(),
        token="tok_" + secrets.token_hex(8),
        masked="**** **** **** " + number[-4:],
    )


@app.get("/api/benchmark")
def benchmark():
    data, key, results = b"x" * 64, os.urandom(32), []
    for algo, name in ALGOS.items():
        start = time.perf_counter()
        for _ in range(2000):
            nonce, ct = seal(algo, key, data)
            unseal(algo, key, nonce, ct)
        results.append(dict(algorithm=name, ms=round((time.perf_counter() - start) * 1000, 1)))
    return jsonify(results=results, runs=2000)


if __name__ == "__main__":
    app.run(debug=True)
    