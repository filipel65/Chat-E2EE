import os
import base64
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()

def b64d(s: str) -> bytes:
    return base64.b64decode(s)


# --- Key generation ---

def gen_sign_keypair():
    """Ed25519 key pair for signing/verifying."""
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()

def gen_dh_keypair():
    """X25519 key pair for ECDH key exchange."""
    priv = X25519PrivateKey.generate()
    return priv, priv.public_key()


# --- Serialization ---

def pub_bytes(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def priv_bytes(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption()
    )

def load_ed25519_pub(b: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(b)

def load_ed25519_priv(b: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(b)

def load_x25519_pub(b: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(b)

def load_x25519_priv(b: bytes) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(b)


# --- Symmetric encryption ---

def aes_gcm_enc(key: bytes, plaintext: bytes, aad: bytes = None):
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ct

def aes_gcm_dec(key: bytes, nonce: bytes, ct: bytes, aad: bytes = None) -> bytes:
    return AESGCM(key).decrypt(nonce, ct, aad)


# --- Key derivation ---

def hkdf_derive(ikm: bytes, length: int, info: bytes, salt: bytes = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)

def scrypt_hash(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    h = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())
    return h, salt

def scrypt_verify(password: str, salt: bytes, expected: bytes) -> bool:
    try:
        Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).verify(password.encode(), expected)
        return True
    except Exception:
        return False


# --- Signing ---

def ed25519_sign(priv: Ed25519PrivateKey, data: bytes) -> bytes:
    return priv.sign(data)

def ed25519_verify(pub: Ed25519PublicKey, sig: bytes, data: bytes) -> bool:
    try:
        pub.verify(sig, data)
        return True
    except InvalidSignature:
        return False


# --- Private key encryption (password-protected local storage) ---

def encrypt_privkey(key_bytes: bytes, password: str) -> dict:
    salt = os.urandom(16)
    k = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())
    nonce, ct = aes_gcm_enc(k, key_bytes)
    return {"salt": b64e(salt), "nonce": b64e(nonce), "ct": b64e(ct)}

def decrypt_privkey(enc: dict, password: str) -> bytes:
    salt = b64d(enc["salt"])
    nonce = b64d(enc["nonce"])
    ct = b64d(enc["ct"])
    k = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())
    return aes_gcm_dec(k, nonce, ct)


# --- E2EE message encryption ---

def e2ee_encrypt(plaintext: str, recipient_dh_pub_bytes: bytes, sender_sign_priv) -> dict:
    """Encrypt plaintext for recipient using ephemeral ECDH + AES-GCM, signed by sender."""
    eph_priv, eph_pub = gen_dh_keypair()
    eph_pub_b = pub_bytes(eph_pub)

    shared = eph_priv.exchange(load_x25519_pub(recipient_dh_pub_bytes))
    msg_key = hkdf_derive(shared, 32, b"e2ee-msg-v1", salt=eph_pub_b)

    nonce, ct = aes_gcm_enc(msg_key, plaintext.encode())

    sig = ed25519_sign(sender_sign_priv, eph_pub_b + nonce + ct)
    return {
        "eph_pub": b64e(eph_pub_b),
        "nonce": b64e(nonce),
        "ct": b64e(ct),
        "sig": b64e(sig),
    }

def e2ee_decrypt(payload: dict, my_dh_priv, sender_sign_pub_bytes: bytes) -> str:
    """Verify and decrypt an E2EE message."""
    eph_pub_b = b64d(payload["eph_pub"])
    nonce = b64d(payload["nonce"])
    ct = b64d(payload["ct"])
    sig = b64d(payload["sig"])

    sender_sign_pub = load_ed25519_pub(sender_sign_pub_bytes)
    if not ed25519_verify(sender_sign_pub, sig, eph_pub_b + nonce + ct):
        raise ValueError("Invalid message signature")

    shared = my_dh_priv.exchange(load_x25519_pub(eph_pub_b))
    msg_key = hkdf_derive(shared, 32, b"e2ee-msg-v1", salt=eph_pub_b)

    return aes_gcm_dec(msg_key, nonce, ct).decode()

def scrypt_hash_with_salt(password: str, salt: bytes) -> bytes:
    """Compute scrypt hash with an existing salt (used client-side during login)."""
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())


def x3dh_encrypt(plaintext: str, IK_pub: bytes, SPK_pub: bytes, sender_sign_priv) -> dict:
    """X3DH encryption: two DH exchanges with recipient's identity key (IK) and signed prekey (SPK).
    The sender uses a fresh ephemeral key, so his private state after sending does not expose the message."""
    eph_priv, eph_pub = gen_dh_keypair()
    eph_pub_b = pub_bytes(eph_pub)

    DH1 = eph_priv.exchange(load_x25519_pub(IK_pub))
    DH2 = eph_priv.exchange(load_x25519_pub(SPK_pub))
    msg_key = hkdf_derive(DH1 + DH2, 32, b"x3dh-msg-v1", salt=eph_pub_b)

    nonce, ct = aes_gcm_enc(msg_key, plaintext.encode())
    sig = ed25519_sign(sender_sign_priv, eph_pub_b + nonce + ct)
    return {
        "eph_pub": b64e(eph_pub_b),
        "nonce": b64e(nonce),
        "ct": b64e(ct),
        "sig": b64e(sig),
        "proto": "x3dh",
    }


def x3dh_decrypt(payload: dict, IK_priv, SPK_priv, sender_sign_pub_bytes: bytes) -> str:
    """Verify and decrypt an X3DH message.
    Mirrors x3dh_encrypt: both DH exchanges use the recipient's private keys against the sender's ephemeral key."""
    eph_pub_b = b64d(payload["eph_pub"])
    nonce = b64d(payload["nonce"])
    ct = b64d(payload["ct"])
    sig = b64d(payload["sig"])

    sender_sign_pub = load_ed25519_pub(sender_sign_pub_bytes)
    if not ed25519_verify(sender_sign_pub, sig, eph_pub_b + nonce + ct):
        raise ValueError("Invalid message signature")

    DH1 = IK_priv.exchange(load_x25519_pub(eph_pub_b))
    DH2 = SPK_priv.exchange(load_x25519_pub(eph_pub_b))
    msg_key = hkdf_derive(DH1 + DH2, 32, b"x3dh-msg-v1", salt=eph_pub_b)

    return aes_gcm_dec(msg_key, nonce, ct).decode()


def x3dh_opk_encrypt(plaintext: str, IK_pub: bytes, SPK_pub: bytes, OPK_pub: bytes,
                     opk_id: str, sender_sign_priv) -> dict:
    """Full X3DH with one-time prekey: three DH exchanges for per-message forward secrecy.
    Even if IK and SPK are later compromised, messages stay safe because OPK is deleted after use."""
    eph_priv, eph_pub = gen_dh_keypair()
    eph_pub_b = pub_bytes(eph_pub)

    DH1 = eph_priv.exchange(load_x25519_pub(IK_pub))
    DH2 = eph_priv.exchange(load_x25519_pub(SPK_pub))
    DH3 = eph_priv.exchange(load_x25519_pub(OPK_pub))
    msg_key = hkdf_derive(DH1 + DH2 + DH3, 32, b"x3dh-opk-v1", salt=eph_pub_b)

    nonce, ct = aes_gcm_enc(msg_key, plaintext.encode())
    sig = ed25519_sign(sender_sign_priv, eph_pub_b + nonce + ct)
    return {
        "eph_pub": b64e(eph_pub_b),
        "nonce": b64e(nonce),
        "ct": b64e(ct),
        "sig": b64e(sig),
        "opk_id": opk_id,
        "proto": "x3dh_opk",
    }


def x3dh_opk_decrypt(payload: dict, IK_priv, SPK_priv, OPK_priv,
                     sender_sign_pub_bytes: bytes) -> str:
    """Verify and decrypt a full X3DH+OPK message. Caller must delete OPK_priv after this call."""
    eph_pub_b = b64d(payload["eph_pub"])
    nonce = b64d(payload["nonce"])
    ct = b64d(payload["ct"])
    sig = b64d(payload["sig"])

    sender_sign_pub = load_ed25519_pub(sender_sign_pub_bytes)
    if not ed25519_verify(sender_sign_pub, sig, eph_pub_b + nonce + ct):
        raise ValueError("Invalid message signature")

    eph_pub = load_x25519_pub(eph_pub_b)
    DH1 = IK_priv.exchange(eph_pub)
    DH2 = SPK_priv.exchange(eph_pub)
    DH3 = OPK_priv.exchange(eph_pub)
    msg_key = hkdf_derive(DH1 + DH2 + DH3, 32, b"x3dh-opk-v1", salt=eph_pub_b)

    return aes_gcm_dec(msg_key, nonce, ct).decode()

