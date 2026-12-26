#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""freecode 凭证解密 / 回写工具（Windows）

目标文件：%USERPROFILE%\\.freecode\\native\\desktop\\session.json
    {"version":3,"protection":"electron-safe-storage","protectedSessionToken":"<base64>"}

Electron safeStorage 在 Windows 上走 Chromium OSCrypt：
  * 若 Local State 里有 os_crypt.encrypted_key（本机就是这种）：
        blob = "v10" || IV(12) || AES-256-GCM(ciphertext||tag)，密钥 = DPAPI("DPAPI"+encrypted_key)
  * 否则退回裸 DPAPI（blob 直接是 CryptProtectData 输出）

明文格式（runtime.mjs::encodeCredential）：
    "fcv3:" + JSON({"refreshToken": "...", "dpopPrivateJwk": {kty,crv,x,y,d,key_ops,ext}})

零第三方依赖：AES-256-GCM 用纯 Python 实现，DPAPI 用 ctypes 调 crypt32。

用法：
    python decrypt_credential.py                     # 脱敏摘要
    python decrypt_credential.py --raw               # 打印明文（敏感）
    python decrypt_credential.py --out cred.json     # 明文写入文件（0600）
    python decrypt_credential.py --protect <明文>    # 重新加密写回 session.json（刷新令牌轮换后用）
"""

import argparse
import base64
import ctypes
import json
import os
import secrets
import sys
import tempfile
from ctypes import wintypes

USERPROFILE = os.environ.get("USERPROFILE", os.path.expanduser("~"))
DEFAULT_SESSION = os.path.join(USERPROFILE, ".freecode", "native", "desktop", "session.json")
DEFAULT_LOCAL_STATE = os.path.join(os.environ.get("APPDATA", ""), "freecode-desktop", "Local State")

CRYPTPROTECT_UI_FORBIDDEN = 0x01
PREFIX = "fcv3:"
V10 = b"v10"
IV_SIZE = 12
TAG_SIZE = 16

# --------------------------------------------------------------------------- DPAPI


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _crypt32():
    lib = ctypes.WinDLL("crypt32", use_last_error=True)
    lib.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    lib.CryptUnprotectData.restype = wintypes.BOOL
    lib.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    lib.CryptProtectData.restype = wintypes.BOOL
    return lib


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_unprotect(blob: bytes) -> bytes:
    lib = _crypt32()
    err = None
    for flags in (CRYPTPROTECT_UI_FORBIDDEN, 0):
        in_blob, _keep = _blob(blob)
        out = DATA_BLOB()
        desc = wintypes.LPWSTR()
        if lib.CryptUnprotectData(ctypes.byref(in_blob), ctypes.byref(desc), None, None,
                                  None, flags, ctypes.byref(out)):
            try:
                return ctypes.string_at(out.pbData, out.cbData)
            finally:
                ctypes.windll.kernel32.LocalFree(out.pbData)
        err = ctypes.get_last_error()
    raise OSError("CryptUnprotectData failed, winerror=%s" % err)


def dpapi_protect(plain: bytes, description: str = "DPAPI") -> bytes:
    lib = _crypt32()
    in_blob, _keep = _blob(plain)
    out = DATA_BLOB()
    if not lib.CryptProtectData(ctypes.byref(in_blob), description, None, None, None,
                                CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise OSError("CryptProtectData failed, winerror=%s" % ctypes.get_last_error())
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


# --------------------------------------------------------------------------- AES-256-GCM（纯 Python）


def _gf_mul8(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r & 0xFF


def _build_sbox():
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gf_mul8(a, b) == 1:
                inv[a] = b
                break
    sbox = [0] * 256
    for i in range(256):
        x = inv[i]
        y = x
        for _ in range(4):
            y = ((y << 1) | (y >> 7)) & 0xFF
            x ^= y
        sbox[i] = x ^ 0x63
    return sbox


SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8]


def _key_expansion(key: bytes):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w, nr


def _aes_encrypt_block(w, nr, block: bytes) -> bytes:
    s = list(block)
    def add_round_key(rnd):
        base = 4 * rnd
        for c in range(4):
            word = w[base + c]
            for r in range(4):
                s[4 * c + r] ^= word[r]
    add_round_key(0)
    for rnd in range(1, nr + 1):
        for i in range(16):
            s[i] = SBOX[s[i]]
        for r in range(1, 4):
            row = [s[r + 4 * c] for c in range(4)]
            row = row[r:] + row[:r]
            for c in range(4):
                s[r + 4 * c] = row[c]
        if rnd != nr:
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                s[4 * c + 0] = _gf_mul8(a[0], 2) ^ _gf_mul8(a[1], 3) ^ a[2] ^ a[3]
                s[4 * c + 1] = a[0] ^ _gf_mul8(a[1], 2) ^ _gf_mul8(a[2], 3) ^ a[3]
                s[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul8(a[2], 2) ^ _gf_mul8(a[3], 3)
                s[4 * c + 3] = _gf_mul8(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul8(a[3], 2)
        add_round_key(rnd)
    return bytes(s)


def _ghash_mul(x: int, y: int) -> int:
    r = 0xE1 << 120
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ r
        else:
            v >>= 1
    return z


def _ghash(h: int, data: bytes) -> int:
    y = 0
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        block = block + b"\x00" * (16 - len(block))
        y = _ghash_mul(y ^ int.from_bytes(block, "big"), h)
    return y


def _gcm_keystream(w, nr, j0: bytes, nblocks: int):
    ctr = int.from_bytes(j0, "big")
    out = bytearray()
    for _ in range(nblocks):
        ctr = (ctr & ~0xFFFFFFFF) | ((ctr + 1) & 0xFFFFFFFF)
        out += _aes_encrypt_block(w, nr, ctr.to_bytes(16, "big"))
    return bytes(out)


def aes_gcm_decrypt(key: bytes, iv: bytes, data: bytes, aad: bytes = b"") -> bytes:
    if len(iv) != IV_SIZE:
        raise ValueError("only 96-bit IV supported")
    ct, tag = data[:-TAG_SIZE], data[-TAG_SIZE:]
    w, nr = _key_expansion(key)
    h = int.from_bytes(_aes_encrypt_block(w, nr, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    blocks = (len(ct) + 15) // 16
    ks = _gcm_keystream(w, nr, j0, blocks)
    pt = bytes(a ^ b for a, b in zip(ct, ks[:len(ct)]))
    pad_a = b"\x00" * ((16 - len(aad) % 16) % 16)
    pad_c = b"\x00" * ((16 - len(ct) % 16) % 16)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    s = _ghash(h, aad + pad_a + ct + pad_c + lens)
    t = bytes(a ^ b for a, b in zip(_aes_encrypt_block(w, nr, j0),
                                    s.to_bytes(16, "big")))
    if not secrets.compare_digest(t, tag):
        raise ValueError("GCM tag mismatch (wrong key or corrupted blob)")
    return pt


def aes_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    if len(iv) != IV_SIZE:
        raise ValueError("only 96-bit IV supported")
    w, nr = _key_expansion(key)
    h = int.from_bytes(_aes_encrypt_block(w, nr, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    blocks = (len(plaintext) + 15) // 16
    ks = _gcm_keystream(w, nr, j0, blocks)
    ct = bytes(a ^ b for a, b in zip(plaintext, ks[:len(plaintext)]))
    pad_a = b"\x00" * ((16 - len(aad) % 16) % 16)
    pad_c = b"\x00" * ((16 - len(ct) % 16) % 16)
    lens = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    s = _ghash(h, aad + pad_a + ct + pad_c + lens)
    tag = bytes(a ^ b for a, b in zip(_aes_encrypt_block(w, nr, j0),
                                     s.to_bytes(16, "big")))
    return ct + tag


# --------------------------------------------------------------------------- OSCrypt


def load_os_crypt_key(local_state=DEFAULT_LOCAL_STATE):
    """返回 32 字节 AES 密钥；Local State 里没有 os_crypt.encrypted_key 时返回 None。"""
    if not local_state or not os.path.exists(local_state):
        return None
    with open(local_state, "r", encoding="utf-8") as f:
        state = json.load(f)
    raw = state.get("os_crypt", {}).get("encrypted_key")
    if not raw:
        return None
    decoded = base64.b64decode(raw)
    if not decoded.startswith(b"DPAPI"):
        raise SystemExit("unexpected os_crypt key prefix: %r" % decoded[:8])
    key = dpapi_unprotect(decoded[5:])
    if len(key) != 32:
        raise SystemExit("unexpected os_crypt key length: %d" % len(key))
    return key


def unprotect_token(blob: bytes, key):
    if blob.startswith(V10):
        if key is None:
            raise SystemExit("blob is v10 but no os_crypt key found (check --local-state)")
        return aes_gcm_decrypt(key, blob[3:3 + IV_SIZE], blob[3 + IV_SIZE:])
    return dpapi_unprotect(blob)


def protect_token(plain: bytes, key):
    if key is not None:
        iv = secrets.token_bytes(IV_SIZE)
        return V10 + iv + aes_gcm_encrypt(key, iv, plain)
    return dpapi_protect(plain)


# --------------------------------------------------------------------------- 高层接口


def read_session(path=DEFAULT_SESSION):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def decrypt_token(session_path=DEFAULT_SESSION, local_state=DEFAULT_LOCAL_STATE) -> str:
    entry = read_session(session_path)
    blob = base64.b64decode(entry["protectedSessionToken"])
    key = load_os_crypt_key(local_state)
    token = unprotect_token(blob, key).decode("utf-8")
    if not token.startswith(PREFIX):
        raise SystemExit("decrypted value has no %r prefix (got %r...)" % (PREFIX, token[:12]))
    return token


def parse_credential(token: str):
    return json.loads(token[len(PREFIX):])


def redact(cred):
    jwk = cred.get("dpopPrivateJwk") or {}
    rt = cred.get("refreshToken") or ""
    return {
        "kind": cred.get("kind"),
        "refreshToken": {"length": len(rt), "head": rt[:6], "tail": rt[-4:]},
        "dpopPrivateJwk": {
            "kty": jwk.get("kty"), "crv": jwk.get("crv"),
            "x_len": len(jwk.get("x", "")), "y_len": len(jwk.get("y", "")),
            "d_len": len(jwk.get("d", "")), "key_ops": jwk.get("key_ops"),
        },
    }


def write_session(session_path, token: str, local_state=DEFAULT_LOCAL_STATE):
    entry = read_session(session_path)
    key = load_os_crypt_key(local_state)
    blob = protect_token(token.encode("utf-8"), key)
    entry["protectedSessionToken"] = base64.b64encode(blob).decode("ascii")
    directory = os.path.dirname(os.path.abspath(session_path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".session.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entry, separators=(",", ":")) + "\n")
        os.replace(tmp, session_path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", default=DEFAULT_SESSION)
    ap.add_argument("--local-state", default=DEFAULT_LOCAL_STATE)
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--protect", help="把这段明文重新加密写回 session.json；传 '-' 表示从 stdin 读")
    args = ap.parse_args()

    if args.protect is not None:
        plain = sys.stdin.read() if args.protect == "-" else args.protect
        plain = plain.strip()
        token = plain if plain.startswith(PREFIX) else PREFIX + plain
        write_session(args.session, token, args.local_state)
        print(json.dumps({"ok": True, "written": args.session}, ensure_ascii=False))
        return

    if not os.path.exists(args.session):
        raise SystemExit("not found: %s" % args.session)
    token = decrypt_token(args.session, args.local_state)
    cred = parse_credential(token)
    if args.raw:
        print(token)
    else:
        entry = read_session(args.session)
        print(json.dumps({
            "session": args.session,
            "localState": args.local_state if os.path.exists(args.local_state) else None,
            "entry": {k: v for k, v in entry.items() if k != "protectedSessionToken"},
            "credential": redact(cred),
        }, ensure_ascii=False, indent=2))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(cred, f, ensure_ascii=False)
        try:
            os.chmod(args.out, 0o600)
        except OSError:
            pass
        print("wrote %s" % args.out, file=sys.stderr)


if __name__ == "__main__":
    main()
