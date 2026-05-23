"""
Secure chat client.
Commands:
  /register <username>            - Create account (generates local key pair)
  /login <username>               - Authenticate and load local keys
  /list                           - Show online users
  /getkey <username>              - Fetch and cache a user's public keys
  /msg <username> <text>          - Send an E2EE message (X3DH if available)
  /group <user1,user2,...> <text> - Send a group E2EE message
  /quit                           - Disconnect
"""
import socket
import threading
import queue
import time
import json
import os
import getpass

from cryptography.exceptions import InvalidTag

from crypto_utils import (
    b64e, b64d,
    gen_sign_keypair, gen_dh_keypair,
    pub_bytes, priv_bytes,
    load_ed25519_pub, load_ed25519_priv,
    load_x25519_pub, load_x25519_priv,
    hkdf_derive,
    ed25519_sign, ed25519_verify,
    scrypt_hash, scrypt_hash_with_salt,
    encrypt_privkey, decrypt_privkey,
    e2ee_encrypt, e2ee_decrypt,
    x3dh_encrypt, x3dh_decrypt,
    x3dh_opk_encrypt, x3dh_opk_decrypt,
)
from net import send_msg, recv_msg, SecureChannel

HOST = '127.0.0.1'
PORT = 5000
KEYS_DIR = 'keys'
SERVER_PUB_FILE = 'server_pub.bin'


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------

def _do_handshake(conn) -> tuple[bytes, bytes]:
    """
    Receive server hello, verify signature, send client ephemeral key.
    Returns (session_key, server_sign_pub_bytes).
    On MITM detection raises RuntimeError.
    """
    msg = recv_msg(conn)
    if not msg or msg.get("type") != "hello":
        raise RuntimeError("Invalid server hello")

    eph_pub_b = b64d(msg["eph_pub"])
    sign_pub_b = b64d(msg["sign_pub"])
    sig = b64d(msg["sig"])

    server_sign_pub = load_ed25519_pub(sign_pub_b)
    if not ed25519_verify(server_sign_pub, sig, eph_pub_b):
        raise RuntimeError("Server signature verification failed — possible MITM!")

    # Trust-on-first-use: persist server key and verify on subsequent connections
    if os.path.exists(SERVER_PUB_FILE):
        with open(SERVER_PUB_FILE, 'rb') as f:
            known = f.read()
        if known != sign_pub_b:
            raise RuntimeError("Server key changed! Aborting — possible MITM attack!")
    else:
        with open(SERVER_PUB_FILE, 'wb') as f:
            f.write(sign_pub_b)
        print("[*] Server key saved (Trust On First Use).")

    # Send our ephemeral key
    eph_priv, eph_pub = gen_dh_keypair()
    eph_pub_bytes = pub_bytes(eph_pub)
    send_msg(conn, {"type": "hello", "eph_pub": b64e(eph_pub_bytes)})

    # Derive session key
    shared = eph_priv.exchange(load_x25519_pub(eph_pub_b))
    session_key = hkdf_derive(shared, 32, b"chat-session-v1")
    return session_key, sign_pub_b


# ---------------------------------------------------------------------------
# Local key storage
# ---------------------------------------------------------------------------

def _keys_path(username: str) -> str:
    return os.path.join(KEYS_DIR, f"{username}.json")

def _save_local_keys(username, sign_priv_enc, dh_priv_enc, spk_priv_enc,
                      sign_pub_b, dh_pub_b, spk_pub_b):
    os.makedirs(KEYS_DIR, exist_ok=True)
    with open(_keys_path(username), 'w') as f:
        json.dump({
            "sign_priv_enc": sign_priv_enc,
            "dh_priv_enc": dh_priv_enc,
            "spk_priv_enc": spk_priv_enc,
            "sign_pub": b64e(sign_pub_b),
            "dh_pub": b64e(dh_pub_b),
            "spk_pub": b64e(spk_pub_b),
        }, f, indent=2)

def _load_local_keys(username: str, password: str) -> dict | None:
    path = _keys_path(username)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        d = json.load(f)
    sign_priv_b = decrypt_privkey(d["sign_priv_enc"], password)
    dh_priv_b = decrypt_privkey(d["dh_priv_enc"], password)
    spk_priv_b = decrypt_privkey(d["spk_priv_enc"], password)
    # Decrypt all OPK private keys into memory at login time
    opks = {}
    for opk_id, enc in d.get("opks_enc", {}).items():
        opks[opk_id] = load_x25519_priv(decrypt_privkey(enc, password))
    return {
        "sign_priv": load_ed25519_priv(sign_priv_b),
        "dh_priv": load_x25519_priv(dh_priv_b),
        "spk_priv": load_x25519_priv(spk_priv_b),
        "sign_pub": b64d(d["sign_pub"]),
        "dh_pub": b64d(d["dh_pub"]),
        "spk_pub": b64d(d["spk_pub"]),
        "opks": opks,  # {opk_id: X25519PrivateKey}
    }

def _generate_opks(password: str, count: int = 10):
    """Generate a batch of OPKs. Returns (pub_list_for_server, enc_dict_for_local)."""
    opks_pub = []   # [{id, pub}, ...] — sent to server
    opks_enc = {}   # {id: encrypt_privkey result} — stored locally
    for _ in range(count):
        opk_id = os.urandom(4).hex()  # 8-char random hex ID
        priv, pub = gen_dh_keypair()
        opks_pub.append({"id": opk_id, "pub": b64e(pub_bytes(pub))})
        opks_enc[opk_id] = encrypt_privkey(priv_bytes(priv), password)
    return opks_pub, opks_enc

def _add_opks_to_file(username: str, opks_enc: dict):
    """Append new OPK encrypted private keys to the local keys file."""
    path = _keys_path(username)
    with open(path) as f:
        d = json.load(f)
    d.setdefault("opks_enc", {}).update(opks_enc)
    with open(path, 'w') as f:
        json.dump(d, f, indent=2)

def _delete_opk_from_file(username: str, opk_id: str):
    """Remove a consumed OPK from local storage — this is what enforces forward secrecy."""
    path = _keys_path(username)
    with open(path) as f:
        d = json.load(f)
    d.get("opks_enc", {}).pop(opk_id, None)
    with open(path, 'w') as f:
        json.dump(d, f, indent=2)


# ---------------------------------------------------------------------------
# Client class
# ---------------------------------------------------------------------------

class ChatClient:
    def __init__(self):
        self.conn = None
        self.session_key = None
        self.username: str | None = None
        self.keys: dict | None = None
        self._key_cache: dict = {}          # username -> {sign_pub, dh_pub}
        self._pending_msgs: list = []       # (sender, payload) waiting for key fetch
        self._resp_queue: queue.Queue = queue.Queue()
        self._running = False
        self._req_counter = 0
        self._req_lock = threading.Lock()
        self.channel: SecureChannel | None = None

    # --- Connection ---

    def connect(self):
        self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conn.connect((HOST, PORT))
        self.session_key, self._server_pub = _do_handshake(self.conn)
        self.channel = SecureChannel(self.conn, self.session_key)
        self._running = True
        threading.Thread(target=self._recv_loop, daemon=True).start()
        print("[*] Secure channel established.")

    def _send(self, data: dict):
        self.channel.send(data)

    def _send_recv(self, data: dict, timeout: float = 6.0) -> dict | None:
        """Send a command and block until the server responds."""
        with self._req_lock:
            self._req_counter += 1
            rid = str(self._req_counter)
        data["_rid"] = rid
        self._send(data)
        try:
            return self._resp_queue.get(timeout=timeout)
        except queue.Empty:
            print("[!] Server response timeout.")
            return None

    # --- Receive loop ---

    def _recv_loop(self):
        while self._running:
            try:
                msg = self.channel.recv()
                if msg is None:
                    print("\n[!] Connection closed by server.")
                    self._running = False
                    break
                if msg.get("type") == "incoming":
                    self._handle_incoming(msg)
                else:
                    self._resp_queue.put(msg)
            except Exception as e:
                if self._running:
                    print(f"\n[!] Receive error: {e}")
                self._running = False
                break

    def _handle_incoming(self, msg: dict):
        sender = msg["from"]
        payload = msg["payload"]
        if sender not in self._key_cache:
            self._pending_msgs.append((sender, payload))
            print(f"\n[chat] Message from {sender} (run /getkey {sender} to read it)")
            print("> ", end="", flush=True)
            return
        self._decrypt_and_print(sender, payload)

    def _decrypt_and_print(self, sender: str, payload: dict):
        if not self.keys:
            return
        try:
            sender_sign_pub = b64d(self._key_cache[sender]["sign_pub"])
            proto = payload.get("proto", "e2ee")

            if proto == "x3dh_opk":
                opk_id = payload.get("opk_id")
                opk_priv = self.keys.get("opks", {}).get(opk_id)
                if not opk_priv:
                    raise ValueError(f"OPK '{opk_id}' not found — already used or unknown")
                text = x3dh_opk_decrypt(
                    payload, self.keys["dh_priv"], self.keys["spk_priv"], opk_priv, sender_sign_pub
                )
                # Forward secrecy: delete OPK from memory and disk immediately after use
                del self.keys["opks"][opk_id]
                _delete_opk_from_file(self.username, opk_id)
            elif proto == "x3dh":
                text = x3dh_decrypt(payload, self.keys["dh_priv"], self.keys["spk_priv"], sender_sign_pub)
            else:
                text = e2ee_decrypt(payload, self.keys["dh_priv"], sender_sign_pub)
            print(f"\n[{sender}]: {text}")
            print("> ", end="", flush=True)
        except Exception as e:
            print(f"\n[!] Could not decrypt message from {sender}: {e}")
            print("> ", end="", flush=True)

    # --- Commands ---

    def cmd_register(self, username: str, password: str):
        sign_priv, sign_pub = gen_sign_keypair()
        dh_priv, dh_pub = gen_dh_keypair()
        spk_priv, spk_pub = gen_dh_keypair()

        sign_pub_b = pub_bytes(sign_pub)
        dh_pub_b = pub_bytes(dh_pub)
        spk_pub_b = pub_bytes(spk_pub)

        # sign the prekey with our identity key — anyone who fetches it can verify it belongs to us
        spk_sig = ed25519_sign(sign_priv, spk_pub_b)

        sign_priv_enc = encrypt_privkey(priv_bytes(sign_priv), password)
        dh_priv_enc = encrypt_privkey(priv_bytes(dh_priv), password)
        spk_priv_enc = encrypt_privkey(priv_bytes(spk_priv), password)
        pw_hash, pw_salt = scrypt_hash(password)

        # Generate initial batch of one-time prekeys
        opks_pub, opks_enc = _generate_opks(password, count=10)

        resp = self._send_recv({
            "cmd": "register",
            "username": username,
            "pw_hash": b64e(pw_hash),
            "pw_salt": b64e(pw_salt),
            "sign_pub": b64e(sign_pub_b),
            "dh_pub": b64e(dh_pub_b),
            "spk_pub": b64e(spk_pub_b),
            "spk_sig": b64e(spk_sig),
            "opks": opks_pub,
        })
        if resp and resp.get("ok"):
            _save_local_keys(username, sign_priv_enc, dh_priv_enc, spk_priv_enc,
                              sign_pub_b, dh_pub_b, spk_pub_b)
            _add_opks_to_file(username, opks_enc)
            print(f"[+] Registered as '{username}' with {len(opks_pub)} prekeys. You can now /login.")
        else:
            print(f"[!] Registration failed: {resp.get('error') if resp else 'timeout'}")

    def cmd_login(self, username: str, password: str):
        try:
            keys = _load_local_keys(username, password)
        except InvalidTag:
            print(f"[!] Wrong password for '{username}'.")
            return
        if keys is None:
            print(f"[!] No local keys for '{username}'. Register on this device first.")
            return

        # Step 1: request the salt so we can compute the hash locally
        challenge = self._send_recv({"cmd": "login_challenge", "username": username})
        if not challenge or not challenge.get("ok"):
            print(f"[!] Login failed: {challenge.get('error') if challenge else 'timeout'}")
            return

        # Step 2: compute scrypt hash client-side and send only the hash
        pw_salt = b64d(challenge["pw_salt"])
        pw_hash = scrypt_hash_with_salt(password, pw_salt)

        resp = self._send_recv({
            "cmd": "login",
            "username": username,
            "pw_hash": b64e(pw_hash),
        })
        if resp and resp.get("ok"):
            self.username = username
            self.keys = keys
            print(f"[+] Logged in as '{username}' ({len(keys.get('opks', {}))} prekeys available).")
            # Replenish prekeys if running low (threshold: 3)
            if len(keys.get("opks", {})) < 3:
                self._upload_prekeys(username, password)
        else:
            print(f"[!] Login failed: {resp.get('error') if resp else 'timeout'}")

    def _upload_prekeys(self, username: str, password: str, count: int = 10):
        """Generate and upload a fresh batch of OPKs to the server."""
        opks_pub, opks_enc = _generate_opks(password, count)
        resp = self._send_recv({"cmd": "upload_prekeys", "opks": opks_pub})
        if resp and resp.get("ok"):
            _add_opks_to_file(username, opks_enc)
            for opk_id, enc in opks_enc.items():
                self.keys["opks"][opk_id] = load_x25519_priv(decrypt_privkey(enc, password))
            print(f"[*] Uploaded {count} new prekeys.")

    def _get_opk(self, username: str):
        """Fetch one OPK from the server for a recipient. Returns (opk_id, opk_pub_bytes) or None."""
        resp = self._send_recv({"cmd": "get_opk", "username": username})
        if resp and resp.get("ok") and resp.get("opk_pub"):
            return resp["opk_id"], b64d(resp["opk_pub"])
        return None

    def cmd_list(self):
        resp = self._send_recv({"cmd": "list"})
        if resp and resp.get("ok"):
            users = resp["users"]
            print("Online: " + (", ".join(users) if users else "(nobody)"))
        else:
            print(f"[!] {resp.get('error') if resp else 'timeout'}")

    def _verify_cert(self, cert: dict, expected_username: str) -> bool:
        """Verify CA signature, subject username, and temporal validity."""
        # 1. Verificar a assinatura do CA sobre o cert
        sig = b64d(cert["signature"])
        cert_data = {k: v for k, v in cert.items() if k != "signature"}
        cert_bytes = json.dumps(cert_data, sort_keys=True).encode()
        server_pub = load_ed25519_pub(self._server_pub)
        if not ed25519_verify(server_pub, sig, cert_bytes):
            return False

        # 2. Verificar que o username do cert corresponde ao pedido
        if cert.get("username") != expected_username:
            return False

        # 3. Verificar que o cert está dentro do período de validade
        now = int(time.time())
        issued_at = cert.get("issued_at")
        expires_at = cert.get("expires_at")
        if issued_at is None or expires_at is None:
            return False
        if now < issued_at or now > expires_at:
            return False

        return True

    def cmd_getkey(self, username: str):
        resp = self._send_recv({"cmd": "getkey", "username": username})
        if resp and resp.get("ok"):
            cert = resp.get("cert")
            if not cert or not self._verify_cert(cert, username):
                print(f"[!!!] Certificate verification FAILED for '{username}' — keys rejected!")
                return

            # verify the signed prekey: the user signed their own SPK with their identity key
            spk_pub_b = b64d(resp["spk_pub"]) if resp.get("spk_pub") else None
            spk_sig = b64d(resp["spk_sig"]) if resp.get("spk_sig") else None
            sign_pub = load_ed25519_pub(b64d(cert["sign_pub"]))
            if spk_pub_b and spk_sig and not ed25519_verify(sign_pub, spk_sig, spk_pub_b):
                print(f"[!!!] Signed prekey verification FAILED for '{username}' — keys rejected!")
                return

            self._key_cache[username] = {
                "sign_pub": cert["sign_pub"],
                "dh_pub": cert["dh_pub"],
                "spk_pub": resp.get("spk_pub", ""),
            }
            proto = "X3DH" if spk_pub_b else "E2EE"
            print(f"[+] Keys verified and cached for '{username}' (protocol: {proto}).")
            # decrypt any pending messages from this user
            remaining = []
            for sender, payload in self._pending_msgs:
                if sender == username:
                    self._decrypt_and_print(sender, payload)
                else:
                    remaining.append((sender, payload))
            self._pending_msgs = remaining
        else:
            print(f"[!] {resp.get('error') if resp else 'timeout'}")

    def cmd_msg(self, recipient: str, text: str):
        if not self.username or not self.keys:
            print("[!] You must /login first.")
            return
        if recipient not in self._key_cache:
            print(f"[!] Run /getkey {recipient} first.")
            return

        cached = self._key_cache[recipient]
        spk_pub = cached.get("spk_pub", "")

        # Try full X3DH+OPK first (best forward secrecy)
        opk_result = self._get_opk(recipient) if spk_pub else None
        if opk_result and spk_pub:
            opk_id, opk_pub = opk_result
            payload = x3dh_opk_encrypt(
                text, b64d(cached["dh_pub"]), b64d(spk_pub), opk_pub, opk_id, self.keys["sign_priv"]
            )
        elif spk_pub:
            # OPKs exhausted — fall back to X3DH without OPK
            payload = x3dh_encrypt(text, b64d(cached["dh_pub"]), b64d(spk_pub), self.keys["sign_priv"])
        else:
            # Legacy: recipient has no SPK
            payload = e2ee_encrypt(text, b64d(cached["dh_pub"]), self.keys["sign_priv"])

        resp = self._send_recv({"cmd": "msg", "to": recipient, "payload": payload})
        if resp and resp.get("ok"):
            print(f"[you -> {recipient}]: {text}")
        else:
            print(f"[!] {resp.get('error') if resp else 'timeout'}")

    def cmd_group(self, recipients: list[str], text: str):
        """Encrypt the message independently for each recipient and send in one request."""
        if not self.username or not self.keys:
            print("[!] You must /login first.")
            return

        missing = [r for r in recipients if r not in self._key_cache]
        if missing:
            print(f"[!] Missing keys for: {', '.join(missing)}. Run /getkey for each first.")
            return

        payloads = {}
        for r in recipients:
            cached = self._key_cache[r]
            spk_pub = cached.get("spk_pub", "")
            if spk_pub:
                payloads[r] = x3dh_encrypt(text, b64d(cached["dh_pub"]), b64d(spk_pub), self.keys["sign_priv"])
            else:
                payloads[r] = e2ee_encrypt(text, b64d(cached["dh_pub"]), self.keys["sign_priv"])

        resp = self._send_recv({"cmd": "group_msg", "payloads": payloads})
        if resp and resp.get("ok"):
            print(f"[you -> {', '.join(recipients)}]: {text}")
        else:
            print(f"[!] {resp.get('error') if resp else 'timeout'}")

    def cmd_quit(self):
        self._send({"cmd": "quit"})
        self._running = False
        self.conn.close()


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def main():
    client = ChatClient()
    try:
        client.connect()
    except RuntimeError as e:
        print(f"[!!!] {e}")
        return
    except ConnectionRefusedError:
        print(f"[!] Could not connect to server at {HOST}:{PORT}")
        return

    print("Commands: /register <user>  /login <user>  /list  /getkey <user>  /msg <user> <text>  /group <u1,u2,...> <text>  /quit")
    print()

    while client._running:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not line:
            continue

        parts = line.split(" ", 2)
        cmd = parts[0]

        if cmd == "/register":
            if len(parts) < 2:
                print("Usage: /register <username>")
            else:
                pw = getpass.getpass("Choose password: ")
                pw2 = getpass.getpass("Confirm password: ")
                if pw != pw2:
                    print("[!] Passwords do not match.")
                else:
                    client.cmd_register(parts[1], pw)

        elif cmd == "/login":
            if len(parts) < 2:
                print("Usage: /login <username>")
            else:
                pw = getpass.getpass("Password: ")
                client.cmd_login(parts[1], pw)

        elif cmd == "/list":
            client.cmd_list()

        elif cmd == "/getkey":
            if len(parts) < 2:
                print("Usage: /getkey <username>")
            else:
                client.cmd_getkey(parts[1])

        elif cmd == "/msg":
            if len(parts) < 3:
                print("Usage: /msg <username> <message>")
            else:
                client.cmd_msg(parts[1], parts[2])

        elif cmd == "/group":
            if len(parts) < 3:
                print("Usage: /group <user1,user2,...> <message>")
            else:
                recipients = [r.strip() for r in parts[1].split(",") if r.strip()]
                if not recipients:
                    print("Usage: /group <user1,user2,...> <message>")
                else:
                    client.cmd_group(recipients, parts[2])

        elif cmd == "/quit":
            client.cmd_quit()
            break

        else:
            print("Unknown command. Try /register, /login, /list, /getkey, /msg, /group, /quit")

    print("Bye.")


if __name__ == "__main__":
    main()
