"""
Secure chat client.
Commands:
  /register <username>   - Create account (generates local key pair)
  /login <username>      - Authenticate and load local keys
  /list                  - Show online users
  /getkey <username>     - Fetch and cache a user's public keys
  /msg <username> <text> - Send an E2EE message
  /quit                  - Disconnect
"""
import socket
import threading
import queue
import json
import os
import getpass

from crypto_utils import (
    b64e, b64d,
    gen_sign_keypair, gen_dh_keypair,
    pub_bytes, priv_bytes,
    load_ed25519_pub, load_ed25519_priv,
    load_x25519_pub, load_x25519_priv,
    hkdf_derive,
    ed25519_verify,
    scrypt_hash,
    encrypt_privkey, decrypt_privkey,
    e2ee_encrypt, e2ee_decrypt,
)
from net import send_msg, recv_msg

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

def _save_local_keys(username, sign_priv_enc, dh_priv_enc, sign_pub_b, dh_pub_b):
    os.makedirs(KEYS_DIR, exist_ok=True)
    with open(_keys_path(username), 'w') as f:
        json.dump({
            "sign_priv_enc": sign_priv_enc,
            "dh_priv_enc": dh_priv_enc,
            "sign_pub": b64e(sign_pub_b),
            "dh_pub": b64e(dh_pub_b),
        }, f, indent=2)

def _load_local_keys(username: str, password: str) -> dict | None:
    path = _keys_path(username)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        d = json.load(f)
    sign_priv_b = decrypt_privkey(d["sign_priv_enc"], password)
    dh_priv_b = decrypt_privkey(d["dh_priv_enc"], password)
    return {
        "sign_priv": load_ed25519_priv(sign_priv_b),
        "dh_priv": load_x25519_priv(dh_priv_b),
        "sign_pub": b64d(d["sign_pub"]),
        "dh_pub": b64d(d["dh_pub"]),
    }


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

    # --- Connection ---

    def connect(self):
        self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conn.connect((HOST, PORT))
        self.session_key, self._server_pub = _do_handshake(self.conn)
        self._running = True
        threading.Thread(target=self._recv_loop, daemon=True).start()
        print("[*] Secure channel established.")

    def _send(self, data: dict):
        send_msg(self.conn, data, self.session_key)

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
                msg = recv_msg(self.conn, self.session_key)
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

        sign_pub_b = pub_bytes(sign_pub)
        dh_pub_b = pub_bytes(dh_pub)
        sign_priv_enc = encrypt_privkey(priv_bytes(sign_priv), password)
        dh_priv_enc = encrypt_privkey(priv_bytes(dh_priv), password)
        pw_hash, pw_salt = scrypt_hash(password)

        resp = self._send_recv({
            "cmd": "register",
            "username": username,
            "pw_hash": b64e(pw_hash),
            "pw_salt": b64e(pw_salt),
            "sign_pub": b64e(sign_pub_b),
            "dh_pub": b64e(dh_pub_b),
        })
        if resp and resp.get("ok"):
            _save_local_keys(username, sign_priv_enc, dh_priv_enc, sign_pub_b, dh_pub_b)
            print(f"[+] Registered as '{username}'. You can now /login.")
        else:
            print(f"[!] Registration failed: {resp.get('error') if resp else 'timeout'}")

    def cmd_login(self, username: str, password: str):
        keys = _load_local_keys(username, password)
        if keys is None:
            print(f"[!] No local keys for '{username}'. Register on this device first.")
            return

        resp = self._send_recv({
            "cmd": "login",
            "username": username,
            "password": password,
        })
        if resp and resp.get("ok"):
            self.username = username
            self.keys = keys
            print(f"[+] Logged in as '{username}'.")
        else:
            print(f"[!] Login failed: {resp.get('error') if resp else 'timeout'}")

    def cmd_list(self):
        resp = self._send_recv({"cmd": "list"})
        if resp and resp.get("ok"):
            users = resp["users"]
            print("Online: " + (", ".join(users) if users else "(nobody)"))
        else:
            print(f"[!] {resp.get('error') if resp else 'timeout'}")

    def _verify_cert(self, cert: dict) -> bool:
        """Verify the CA signature on a user certificate."""
        sig = b64d(cert["signature"])
        # rebuild the data that was signed: same dict without the signature field
        cert_data = {k: v for k, v in cert.items() if k != "signature"}
        cert_bytes = json.dumps(cert_data, sort_keys=True).encode()
        server_pub = load_ed25519_pub(self._server_pub)
        return ed25519_verify(server_pub, sig, cert_bytes)

    def cmd_getkey(self, username: str):
        resp = self._send_recv({"cmd": "getkey", "username": username})
        if resp and resp.get("ok"):
            cert = resp.get("cert")
            if not cert or not self._verify_cert(cert):
                print(f"[!!!] Certificate verification FAILED for '{username}' — keys rejected!")
                return
            self._key_cache[username] = {"sign_pub": resp["sign_pub"], "dh_pub": resp["dh_pub"]}
            print(f"[+] Keys verified and cached for '{username}'.")
            # Try to decrypt any pending messages from this user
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

        recipient_dh_pub = b64d(self._key_cache[recipient]["dh_pub"])
        payload = e2ee_encrypt(text, recipient_dh_pub, self.keys["sign_priv"])

        resp = self._send_recv({"cmd": "msg", "to": recipient, "payload": payload})
        if resp and resp.get("ok"):
            print(f"[you -> {recipient}]: {text}")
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

    print("Commands: /register <user>  /login <user>  /list  /getkey <user>  /msg <user> <text>  /quit")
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

        elif cmd == "/quit":
            client.cmd_quit()
            break

        else:
            print("Unknown command. Try /register, /login, /list, /getkey, /msg, /quit")

    print("Bye.")


if __name__ == "__main__":
    main()
