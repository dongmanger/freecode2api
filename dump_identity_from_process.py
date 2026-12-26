#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从正在运行的 freecode 进程内存里捞出 x-freecode-machine-identity 头（只读）

用途：给 relay 提供"和桌面端完全一致"的设备指纹，或用来校验 machine_identity.mjs 的复算结果。
只读内存，不写进程，不改状态。

用法：
    python dump_identity_from_process.py                 # 扫所有 freecode.exe
    python dump_identity_from_process.py --pid 17896
    python dump_identity_from_process.py --json          # 只输出 JSON
"""

import argparse
import base64
import ctypes
import json
import re
import sys
from ctypes import wintypes

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}  # R, RW, WC, EXECUTE_READ, EXECUTE_RW, EXECUTE_READWRITE, EXECUTE_WRITECOPY

B64URL = re.compile(rb"[A-Za-z0-9_-]{40,4096}")
MARK = b"eyJ2Ijox"  # base64url of '{"v":1'
HASH_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


def list_pids():
    out = []
    try:
        import subprocess
        ps = ("Get-CimInstance Win32_Process -Filter \"Name='freecode.exe'\" | "
              "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress")
        raw = subprocess.run(["powershell", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps],
                             capture_output=True, text=True, timeout=30).stdout.strip()
        data = json.loads(raw) if raw else []
        if isinstance(data, dict):
            data = [data]
        for item in data:
            out.append((int(item["ProcessId"]), item.get("CommandLine") or ""))
    except Exception as error:  # noqa: BLE001
        print("warn: 枚举进程失败: %s" % error, file=sys.stderr)
    return out


def scan(pid, limit_mb=2048):
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                        ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
    kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        raise OSError("OpenProcess failed for pid %d (winerror=%d)" % (pid, ctypes.get_last_error()))

    found = {}
    address = 0
    scanned = 0
    chunk = 1 << 20
    buf = (ctypes.c_char * chunk)()
    try:
        while address < (1 << 47) and scanned < limit_mb * (1 << 20):
            mbi = MEMORY_BASIC_INFORMATION()
            if not kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                break
            size = mbi.RegionSize
            base = mbi.BaseAddress or address
            if (mbi.State == MEM_COMMIT and mbi.Protect in READABLE
                    and not (mbi.Protect & PAGE_GUARD) and mbi.Protect != PAGE_NOACCESS):
                offset = 0
                while offset < size:
                    want = min(chunk, size - offset)
                    read = ctypes.c_size_t(0)
                    ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(base + offset), buf, want,
                                                    ctypes.byref(read))
                    if ok and read.value:
                        data = ctypes.string_at(buf, read.value)
                        scanned += read.value
                        idx = data.find(MARK)
                        while idx != -1:
                            for match in B64URL.finditer(data, idx):
                                candidate = match.group(0)
                                try:
                                    raw = base64.urlsafe_b64decode(candidate + b"=" * (-len(candidate) % 4))
                                    payload = json.loads(raw.decode("utf-8"))
                                except Exception:  # noqa: BLE001
                                    break
                                if (payload.get("v") == 1 and isinstance(payload.get("f"), str)
                                        and HASH_RE.match(payload["f"]) and payload.get("q") in ("strong", "medium", "weak")
                                        and isinstance(payload.get("c"), dict)):
                                    header = candidate.decode("ascii")
                                    found.setdefault(header, payload)
                                break
                            idx = data.find(MARK, idx + 1)
                    offset += want
            address = base + size if size else address + 0x1000
    finally:
        kernel32.CloseHandle(handle)
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    targets = [(args.pid, "")] if args.pid else list_pids()
    if not targets:
        raise SystemExit("没有找到 freecode.exe 进程")

    results = {}
    for pid, cmdline in targets:
        try:
            found = scan(pid)
        except OSError as error:
            print("pid %d: %s" % (pid, error), file=sys.stderr)
            continue
        for header, payload in found.items():
            results.setdefault(header, {"pids": [], "payload": payload})
            results[header]["pids"].append(pid)
        print("pid %d (%s): %d 个候选" % (pid, (cmdline or "")[:60], len(found)), file=sys.stderr)

    if args.json:
        print(json.dumps([{"header": h, **v} for h, v in results.items()], ensure_ascii=False, indent=2))
        return
    for header, info in results.items():
        payload = info["payload"]
        print("=" * 80)
        print("pids      :", info["pids"])
        print("quality   :", payload.get("q"))
        print("fingerprint:", payload.get("f"))
        print("components:", json.dumps(payload.get("c"), ensure_ascii=False))
        print("header    :", header)


if __name__ == "__main__":
    main()
