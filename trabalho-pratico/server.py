"""
Secure chat server.
- Manages user registration/login and key distribution.
- Routes E2EE messages between clients (cannot read them).
- Establishes an encrypted channel (ECDH + AES-GCM) with every client.
"""
import socket
import threading
import json
import os
import time

from crypto_utils import (
    b64e, b64d,
    gen_sign_keypair, gen_dh_keypair,
    pub_bytes, priv_bytes,
    load_ed25519_priv, load_ed25519_pub,
    load_x25519_pub,
    hkdf_derive,
    ed25519_sign,
    scrypt_verify,
)
from net import send_msg, recv_msg

HOST = '127.0.0.1'
PORT = 5000
USERS_FILE = 'users.json'
SERVER_KEYS_FILE = 'server_keys.json'
OFFLINE_FILE = 'offline_msgs.json'

# username -> {"conn", "lock", "key"}
_sessions: dict = {}
_sessions_lock = threading.Lock()
_users_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

def _load_users() -> dict:
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE) as f:
            return json.load(f)
    return {}

def _save_users(users: dict):
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=2)

def _load_offline() -> dict:
    if os.path.exists(OFFLINE_FILE):
        with open(OFFLINE_FILE) as f:
            return json.load(f)
    return {}

def _save_offline(data: dict):
    with open(OFFLINE_FILE, 'w') as f:
        json.dump(data, f, indent=2)

def _load_server_keys():
    if os.path.exists(SERVER_KEYS_FILE):
        with open(SERVER_KEYS_FILE) as f:
            d = json.load(f)
        return load_ed25519_priv(b64d(d['priv'])), load_ed25519_pub(b64d(d['pub']))
    priv, pub = gen_sign_keypair()
    with open(SERVER_KEYS_FILE, 'w') as f:
        json.dump({'priv': b64e(priv_bytes(priv)), 'pub': b64e(pub_bytes(pub))}, f)
    print(f"[*] Generated new server signing key.")
    return priv, pub


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------

def _handshake(conn, sign_priv, sign_pub) -> bytes | None:
    """
    Ephemeral ECDH handshake.
    Server signs its ephemeral X25519 public key with its long-term Ed25519 key
    so the client can authenticate the server (TOFU or pre-shared key check).
    """
    eph_priv, eph_pub = gen_dh_keypair()
    eph_pub_b = pub_bytes(eph_pub)
    sign_pub_b = pub_bytes(sign_pub)
    sig = ed25519_sign(sign_priv, eph_pub_b)

    send_msg(conn, {
        "type": "hello",
        "eph_pub": b64e(eph_pub_b),
        "sign_pub": b64e(sign_pub_b),
        "sig": b64e(sig),
    })

    msg = recv_msg(conn)
    if not msg or msg.get("type") != "hello":
        return None

    client_eph_pub = load_x25519_pub(b64d(msg["eph_pub"]))
    shared = eph_priv.exchange(client_eph_pub)
    return hkdf_derive(shared, 32, b"chat-session-v1")


# ---------------------------------------------------------------------------
# Client handler
# ---------------------------------------------------------------------------

def _reply(conn, key, rid, data: dict):
    if rid:
        data["_rid"] = rid
    send_msg(conn, data, key)

def _forward(username: str, data: dict):
    with _sessions_lock:
        session = _sessions.get(username)
    if session:
        with session["lock"]:
            send_msg(session["conn"], data, session["key"])
        return True
    return False


def _handle_client(conn, addr, sign_priv, sign_pub):  # sign_priv used for CA cert signing
    print(f"[+] Connection from {addr}")
    key = _handshake(conn, sign_priv, sign_pub)
    if not key:
        conn.close()
        return
    print(f"[*] Secure channel established with {addr}")

    username = None
    send_lock = threading.Lock()

    def reply(rid, data):
        with send_lock:
            _reply(conn, key, rid, data)

    try:
        while True:
            msg = recv_msg(conn, key)
            if not msg:
                break

            cmd = msg.get("cmd")
            rid = msg.get("_rid")

            # --- REGISTER ---
            if cmd == "register":
                uname = msg.get("username", "").strip()
                if not uname:
                    reply(rid, {"ok": False, "error": "Empty username"})
                    continue
                with _users_lock:
                    users = _load_users()
                    if uname in users:
                        reply(rid, {"ok": False, "error": "Username already taken"})
                        continue
                    # build the certificate data (no signature yet)
                    cert = {
                        "username": uname,
                        "sign_pub": msg["sign_pub"],
                        "dh_pub": msg["dh_pub"],
                        "issued_at": int(time.time()),
                        "expires_at": int(time.time()) + 365 * 86400,
                    }
                    # sign the certificate data deterministically
                    cert_bytes = json.dumps(cert, sort_keys=True).encode()
                    cert["signature"] = b64e(ed25519_sign(sign_priv, cert_bytes))

                    users[uname] = {
                        "pw_hash": msg["pw_hash"],
                        "pw_salt": msg["pw_salt"],
                        "sign_pub": msg["sign_pub"],
                        "dh_pub": msg["dh_pub"],
                        "spk_pub": msg.get("spk_pub", ""),
                        "spk_sig": msg.get("spk_sig", ""),
                        "opks": msg.get("opks", []),  # list of {id, pub}
                        "cert": cert,
                    }
                    _save_users(users)
                reply(rid, {"ok": True})
                print(f"[+] Registered: {uname}")

            # --- LOGIN CHALLENGE ---
            # Client requests the salt for its username so it can compute the hash locally.
            # This way the server never receives the raw password.
            elif cmd == "login_challenge":
                uname = msg.get("username", "")
                with _users_lock:
                    users = _load_users()
                if uname not in users:
                    reply(rid, {"ok": False, "error": "User not found"})
                    continue
                reply(rid, {"ok": True, "pw_salt": users[uname]["pw_salt"]})

            # --- LOGIN ---
            elif cmd == "login":
                uname = msg.get("username", "")
                with _users_lock:
                    users = _load_users()
                if uname not in users:
                    reply(rid, {"ok": False, "error": "User not found"})
                    continue
                u = users[uname]
                # client sends the scrypt hash computed locally; compare directly
                if b64d(msg["pw_hash"]) != b64d(u["pw_hash"]):
                    reply(rid, {"ok": False, "error": "Wrong password"})
                    continue
                username = uname
                with _sessions_lock:
                    _sessions[username] = {"conn": conn, "lock": send_lock, "key": key}
                reply(rid, {"ok": True})
                print(f"[+] Login: {username}")
                # deliver any messages that arrived while offline
                offline = _load_offline()
                pending = offline.pop(username, [])
                if pending:
                    _save_offline(offline)
                    for m in pending:
                        with send_lock:
                            send_msg(conn, {"type": "incoming", "from": m["from"], "payload": m["payload"]}, key)
                    print(f"[*] Delivered {len(pending)} offline message(s) to {username}")

            # --- LIST ---
            elif cmd == "list":
                with _sessions_lock:
                    online = list(_sessions.keys())
                reply(rid, {"ok": True, "users": online})

            # --- GETKEY ---
            elif cmd == "getkey":
                target = msg.get("username", "")
                with _users_lock:
                    users = _load_users()
                if target not in users:
                    reply(rid, {"ok": False, "error": "User not found"})
                    continue
                u = users[target]
                reply(rid, {
                    "ok": True,
                    "sign_pub": u["sign_pub"],
                    "dh_pub": u["dh_pub"],
                    "spk_pub": u.get("spk_pub", ""),
                    "spk_sig": u.get("spk_sig", ""),
                    "cert": u["cert"],
                })

            # --- MSG ---
            elif cmd == "msg":
                if not username:
                    reply(rid, {"ok": False, "error": "Not logged in"})
                    continue
                recipient = msg.get("to", "")
                delivered = _forward(recipient, {
                    "type": "incoming",
                    "from": username,
                    "payload": msg["payload"],
                })
                if not delivered:
                    offline = _load_offline()
                    offline.setdefault(recipient, []).append({
                        "from": username,
                        "payload": msg["payload"],
                        "ts": time.time(),
                    })
                    _save_offline(offline)
                reply(rid, {"ok": True})

            # --- GROUP MSG ---
            # Server routes one independently-encrypted payload to each recipient.
            # It cannot read any of them — pure routing.
            elif cmd == "group_msg":
                if not username:
                    reply(rid, {"ok": False, "error": "Not logged in"})
                    continue
                payloads = msg.get("payloads", {})
                offline = _load_offline()
                offline_changed = False
                for recipient, payload in payloads.items():
                    delivered = _forward(recipient, {
                        "type": "incoming",
                        "from": username,
                        "payload": payload,
                    })
                    if not delivered:
                        offline.setdefault(recipient, []).append({
                            "from": username,
                            "payload": payload,
                            "ts": time.time(),
                        })
                        offline_changed = True
                if offline_changed:
                    _save_offline(offline)
                reply(rid, {"ok": True})

            # --- GET_OPK ---
            # Pops one OPK from the recipient's list and returns it.
            # The server deletes it immediately — it will never be handed out again.
            elif cmd == "get_opk":
                target = msg.get("username", "")
                with _users_lock:
                    users = _load_users()
                    if target not in users:
                        reply(rid, {"ok": False, "error": "User not found"})
                        continue
                    opks = users[target].get("opks", [])
                    if not opks:
                        reply(rid, {"ok": True, "opk_pub": None, "opk_id": None})
                        continue
                    opk = opks.pop(0)
                    users[target]["opks"] = opks
                    _save_users(users)
                reply(rid, {"ok": True, "opk_id": opk["id"], "opk_pub": opk["pub"]})

            # --- UPLOAD_PREKEYS ---
            # Client sends a fresh batch of OPKs when its supply runs low.
            elif cmd == "upload_prekeys":
                if not username:
                    reply(rid, {"ok": False, "error": "Not logged in"})
                    continue
                new_opks = msg.get("opks", [])
                with _users_lock:
                    users = _load_users()
                    users[username].setdefault("opks", []).extend(new_opks)
                    _save_users(users)
                reply(rid, {"ok": True})
                print(f"[*] {username} uploaded {len(new_opks)} prekeys ({len(users[username]['opks'])} total)")

            # --- QUIT ---
            elif cmd == "quit":
                break

            else:
                reply(rid, {"ok": False, "error": f"Unknown command: {cmd}"})

    except Exception as e:
        print(f"[-] Error with {addr}: {e}")
    finally:
        if username:
            with _sessions_lock:
                _sessions.pop(username, None)
        conn.close()
        print(f"[-] Disconnected: {addr} ({username or 'unauthenticated'})")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    sign_priv, sign_pub = _load_server_keys()
    print(f"[*] Server key: {b64e(pub_bytes(sign_pub))[:24]}...")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        print(f"[*] Listening on {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()
            t = threading.Thread(
                target=_handle_client,
                args=(conn, addr, sign_priv, sign_pub),
                daemon=True,
            )
            t.start()


if __name__ == "__main__":
    main()
