"""TCP framing utilities: length-prefixed JSON messages with optional AES-GCM encryption."""
import json
from crypto_utils import aes_gcm_enc, aes_gcm_dec, b64e, b64d


def _recvall(conn, n: int) -> bytes | None:
    buf = b''
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def send_msg(conn, data: dict, key: bytes = None):
    raw = json.dumps(data).encode()
    if key:
        nonce, ct = aes_gcm_enc(key, raw)
        payload = json.dumps({"_e": 1, "n": b64e(nonce), "c": b64e(ct)}).encode()
    else:
        payload = raw
    conn.sendall(len(payload).to_bytes(4, 'big') + payload)


def recv_msg(conn, key: bytes = None) -> dict | None:
    hdr = _recvall(conn, 4)
    if not hdr:
        return None
    payload = _recvall(conn, int.from_bytes(hdr, 'big'))
    if not payload:
        return None
    obj = json.loads(payload)
    if key and obj.get("_e"):
        plain = aes_gcm_dec(key, b64d(obj["n"]), b64d(obj["c"]))
        return json.loads(plain)
    return obj
