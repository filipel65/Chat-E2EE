"""TCP framing utilities: length-prefixed JSON messages with optional AES-GCM encryption."""
import json
import threading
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

# === Anti-replay protected channel ===

class SecureChannel:
    """Canal cifrado com proteção anti-replay via contadores de sequência na AAD."""


    def __init__(self, conn, key: bytes):
        self.conn = conn
        self.key = key
        self.send_counter = 0
        self.recv_counter = 0
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()

    def send(self, data: dict):
        with self._send_lock:
            raw = json.dumps(data).encode()
            aad = self.send_counter.to_bytes(8, "big")
            nonce, ct = aes_gcm_enc(self.key, raw, aad)
            payload = json.dumps({
                "n": b64e(nonce),
                "c": b64e(ct),
                "seq": self.send_counter,
            }).encode()
            self.conn.sendall(len(payload).to_bytes(4, "big") + payload)
            self.send_counter += 1

    def recv(self) -> dict | None:
        with self._recv_lock:
            hdr = _recvall(self.conn, 4)
            if not hdr:
                return None
            payload = _recvall(self.conn, int.from_bytes(hdr, "big"))
            if not payload:
                return None
            obj = json.loads(payload)

            seq = obj.get("seq")
            if seq is None:
                raise ValueError("SecureChannel: missing sequence number")
            if seq != self.recv_counter:
                raise ValueError(
                    f"SecureChannel: sequence mismatch (got {seq}, expected {self.recv_counter})"
                )

            aad = seq.to_bytes(8, "big")
            plain = aes_gcm_dec(self.key, b64d(obj["n"]), b64d(obj["c"]), aad)
            self.recv_counter += 1
            return json.loads(plain)
