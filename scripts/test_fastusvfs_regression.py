# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 FastUSVFS contributors.
"""Automated FastUSVFS regression suite.

Exercises:
1. Synthetic multi-mod VFS dump parity (parallel bulk link vs USVFS_NO_PARALLEL_LINK=1),
   covering Unicode/emoji names, case collisions, file-overwrites-directory, skip lists,
   LINKFLAG_CREATETARGET, and repeated usvfsClearVirtualMappings() SHM slab reclamation.
2. Live hooked multi-process write-heavy tool simulation (xEdit / BodySlide / Nemesis /
   DynDOLOD patterns): in-place CreateFileW overwrite, SetFileAttributesW, atomic temp +
   MoveFileExW(MOVEFILE_REPLACE_EXISTING), CopyFileExW, DeleteFileW, CreateDirectoryW,
   RemoveDirectoryW, and cross-process SHM CachedFileStat + epoch invalidation.
3. Win32 GetPrivateProfileStringA/W parity vs native kernel32 across edge cases (duplicate
   sections/keys, quotes, inline semicolons, trailing spaces, nSize=1, UTF-8/UTF-16 BOM,
   non-ASCII paths/values, WritePrivateProfileStringA/W, cross-process INI overwrite).
4. Physical directory junction inside FLAG_CREATETARGET root (PhysicalRootCache safety).
5. PE export & Release CRT verification for usvfs_x64.dll and usvfs_x86.dll.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LINKFLAG_FAILIFEXISTS = 0x01
LINKFLAG_FAILIFSKIPPED = 0x02
LINKFLAG_CREATETARGET = 0x04
LINKFLAG_RECURSIVE = 0x08

CREATE_UNICODE_ENVIRONMENT = 0x00000400


def load_usvfs(dll_path: str):
    dll = ctypes.WinDLL(dll_path)
    dll.usvfsCreateParameters.restype = ctypes.c_void_p
    dll.usvfsFreeParameters.argtypes = [ctypes.c_void_p]
    dll.usvfsSetInstanceName.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    dll.usvfsSetDebugMode.argtypes = [ctypes.c_void_p, wt.BOOL]
    dll.usvfsSetLogLevel.argtypes = [ctypes.c_void_p, ctypes.c_int]
    dll.usvfsCreateVFS.argtypes = [ctypes.c_void_p]
    dll.usvfsCreateVFS.restype = wt.BOOL
    dll.usvfsDisconnectVFS.argtypes = []
    dll.usvfsClearVirtualMappings.argtypes = []
    dll.usvfsAddSkipDirectory.argtypes = [wt.LPCWSTR]
    dll.usvfsAddSkipFileSuffix.argtypes = [wt.LPCWSTR]
    dll.usvfsVirtualLinkDirectoryStatic.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint]
    dll.usvfsVirtualLinkDirectoryStatic.restype = wt.BOOL
    dll.usvfsVirtualLinkFile.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint]
    dll.usvfsVirtualLinkFile.restype = wt.BOOL
    dll.usvfsCreateVFSDump.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
    dll.usvfsCreateVFSDump.restype = wt.BOOL
    return dll


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("lpReserved", wt.LPWSTR),
        ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR),
        ("dwX", wt.DWORD),
        ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD),
        ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
    ]


def get_vfs_dump(dll) -> bytes:
    sz = ctypes.c_size_t(0)
    dll.usvfsCreateVFSDump(None, ctypes.byref(sz))
    buf = ctypes.create_string_buffer(sz.value + 1)
    sz2 = ctypes.c_size_t(sz.value + 1)
    ok = dll.usvfsCreateVFSDump(buf, ctypes.byref(sz2))
    assert ok, f"usvfsCreateVFSDump failed (size={sz.value})"
    return buf.raw[: sz2.value]


def run_hooked_python(dll, script_code: str, cwd: str) -> tuple[int, str]:
    dll.usvfsCreateProcessHooked.argtypes = [
        wt.LPCWSTR,
        wt.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.BOOL,
        wt.DWORD,
        ctypes.c_void_p,
        wt.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    dll.usvfsCreateProcessHooked.restype = wt.BOOL

    out_path = os.path.join(cwd, f"child_out_{os.getpid()}_{time.perf_counter_ns()}.txt")
    wrapped = (
        "import sys, traceback\n"
        f"_out = open({out_path!r}, 'w', encoding='utf-8')\n"
        "sys.stdout = _out; sys.stderr = _out\n"
        "try:\n"
        + "\n".join("    " + line for line in script_code.splitlines())
        + "\nexcept BaseException:\n"
        "    traceback.print_exc()\n"
        "    _out.flush(); _out.close()\n"
        "    sys.exit(1)\n"
        "_out.flush(); _out.close()\n"
    )
    script_path = os.path.join(cwd, f"child_{time.perf_counter_ns()}.py")
    Path(script_path).write_text(wrapped, encoding="utf-8")

    cmd = ctypes.create_unicode_buffer(f'"{sys.executable}" "{script_path}"')
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    ok = dll.usvfsCreateProcessHooked(
        sys.executable,
        cmd,
        None,
        None,
        False,
        0,
        None,
        cwd,
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    assert ok, f"usvfsCreateProcessHooked failed (err={ctypes.get_last_error()})"
    k32 = ctypes.windll.kernel32
    wait_res = k32.WaitForSingleObject(pi.hProcess, 30000)
    assert wait_res == 0, f"Child process timed out (wait={wait_res})"
    code = wt.DWORD(0)
    k32.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
    k32.CloseHandle(pi.hThread)
    k32.CloseHandle(pi.hProcess)
    output = Path(out_path).read_text(encoding="utf-8") if os.path.exists(out_path) else ""
    return int(code.value), output


def build_synthetic_fixture(root: Path):
    data_dir = root / "Data"
    data_dir.mkdir(parents=True)
    (data_dir / "base.esm").write_bytes(b"BASE" * 16)

    mods = []
    # Create 10 mods to trigger RAM pre-merge (>=4 consecutive dirs), skip lists, case collisions,
    # Unicode filenames, and file-overwrites-directory edge cases.
    for i in range(8):
        m = root / "mods" / f"Mod_{i:02d}_Ärger"
        (m / "Meshes" / "Armor").mkdir(parents=True)
        (m / "SKSE" / "Plugins").mkdir(parents=True)
        (m / ".git").mkdir(parents=True)
        (m / ".git" / "HEAD").write_text("ref: main\n", encoding="utf-8")
        (m / "meta.ini").write_text("[General]\nmodid=1\n", encoding="utf-8")
        (m / f"mod_{i}.esp").write_bytes(f"ESP_{i}".encode() * (i + 1))
        (m / "Meshes" / "Armor" / "Shared.nif").write_bytes(f"NIF_{i}".encode() * 10)
        (m / "Meshes" / "Armor" / f"skip_{i}.nif.mohidden").write_bytes(b"HIDDEN")
        (m / "SKSE" / "Plugins" / f"plug_{i}.dll").write_bytes(b"MZ" + bytes(i + 10))
        if i in (0, 1):
            (m / "SKSE" / "Plugins" / "shared_override.dll").write_bytes(f"MZ_MOD_{i}".encode())
        if i == 2:
            # Case collision with Shared.nif
            (m / "Meshes" / "Armor" / "shared.NIF").write_bytes(b"CASE_WIN")
            # Unicode & emoji filenames
            (m / "Meshes" / "日本語_über_🌸.nif").write_bytes(b"UNICODE_DATA_12345")
        if i == 3:
            (m / "collide_dir_file").mkdir()
            (m / "collide_dir_file" / "inside.txt").write_text("inside", encoding="utf-8")
        if i == 5:
            # File overwrites directory name in later priority mod
            (m / "collide_dir_file").write_text("now_a_file", encoding="utf-8")
        mods.append((str(m), LINKFLAG_RECURSIVE))

    # INI test mod
    ini_mod = root / "mods" / "Mod_INI"
    (ini_mod / "SKSE" / "Plugins").mkdir(parents=True)
    (ini_mod / "SKSE" / "Plugins" / "test_ansi.ini").write_bytes(
        b"; comment line\r\n"
        b"[General]\r\n"
        b"  sKey1 = \"quoted value\"  \r\n"
        b"sKey1 = second_ignored\r\n"
        b"sKey2 = 'single quoted'\r\n"
        b"sKey3 = keep ; inline semicolon  \r\n"
        b"iCount = 42\r\n"
        b"[General]\r\n"
        b"sKeyInDupSection = ignored_by_win32\r\n"
        b"[Other]\r\n"
        b"bFlag = true\r\n"
    )
    (ini_mod / "SKSE" / "Plugins" / "test_utf8bom.ini").write_bytes(
        b"\xef\xbb\xbf[General]\r\nsKey = bom_val\r\n"
    )
    (ini_mod / "SKSE" / "Plugins" / "test_utf16.ini").write_bytes(
        "[General]\r\nsKey = utf16_val\r\n".encode("utf-16")
    )
    (ini_mod / "SKSE" / "Plugins" / "Ärger_ü.ini").write_bytes(
        b"[General]\r\nsKey = unicode_path_val\r\n"
    )
    (ini_mod / "phys_alias_target.bin").write_bytes(b"INITIAL_16_BYTES")
    mods.append((str(ini_mod), LINKFLAG_RECURSIVE))

    overwrite = root / "overwrite"
    overwrite.mkdir(parents=True)
    mods.append((str(overwrite), LINKFLAG_RECURSIVE | LINKFLAG_CREATETARGET))
    return data_dir, mods, overwrite


def test_dump_parity_and_clear_reclaim(dll_path: str):
    print("[1/5] Testing VFS dump parity (parallel vs sync) & repeated clear() reclamation...")
    with tempfile.TemporaryDirectory(prefix="fastusvfs_parity_") as td:
        root = Path(td)
        data_dir, mods, _ = build_synthetic_fixture(root)

        helper = (
            "import ctypes, ctypes.wintypes as wt, hashlib, json, os, sys\n"
            "dll_path, data_dir, mods_json, repeat_clears = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])\n"
            "mods = json.loads(mods_json)\n"
            "dll = ctypes.WinDLL(dll_path)\n"
            "dll.usvfsCreateParameters.restype = ctypes.c_void_p\n"
            "dll.usvfsFreeParameters.argtypes = [ctypes.c_void_p]\n"
            "dll.usvfsSetInstanceName.argtypes = [ctypes.c_void_p, ctypes.c_char_p]\n"
            "dll.usvfsSetDebugMode.argtypes = [ctypes.c_void_p, wt.BOOL]\n"
            "dll.usvfsSetLogLevel.argtypes = [ctypes.c_void_p, ctypes.c_int]\n"
            "dll.usvfsCreateVFS.argtypes = [ctypes.c_void_p]; dll.usvfsCreateVFS.restype = wt.BOOL\n"
            "dll.usvfsDisconnectVFS.argtypes = []\n"
            "dll.usvfsClearVirtualMappings.argtypes = []\n"
            "dll.usvfsAddSkipDirectory.argtypes = [wt.LPCWSTR]\n"
            "dll.usvfsAddSkipFileSuffix.argtypes = [wt.LPCWSTR]\n"
            "dll.usvfsVirtualLinkDirectoryStatic.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.c_uint]\n"
            "dll.usvfsVirtualLinkDirectoryStatic.restype = wt.BOOL\n"
            "dll.usvfsCreateVFSDump.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]\n"
            "dll.usvfsCreateVFSDump.restype = wt.BOOL\n"
            "params = dll.usvfsCreateParameters()\n"
            "dll.usvfsSetInstanceName(params, f'FastUSVFSParity_{os.getpid()}'.encode())\n"
            "dll.usvfsSetDebugMode(params, False)\n"
            "dll.usvfsSetLogLevel(params, 3)\n"
            "assert dll.usvfsCreateVFS(params)\n"
            "try:\n"
            "    dll.usvfsAddSkipDirectory('.git')\n"
            "    dll.usvfsAddSkipFileSuffix('.mohidden')\n"
            "    dll.usvfsAddSkipFileSuffix('meta.ini')\n"
            "    digests = []\n"
            "    for r in range(repeat_clears):\n"
            "        if r > 0:\n"
            "            dll.usvfsClearVirtualMappings()\n"
            "        for src, fl in mods:\n"
            "            assert dll.usvfsVirtualLinkDirectoryStatic(src, data_dir, fl)\n"
            "        sz = ctypes.c_size_t(0)\n"
            "        dll.usvfsCreateVFSDump(None, ctypes.byref(sz))\n"
            "        buf = ctypes.create_string_buffer(sz.value + 1)\n"
            "        sz2 = ctypes.c_size_t(sz.value + 1)\n"
            "        assert dll.usvfsCreateVFSDump(buf, ctypes.byref(sz2))\n"
            "        raw = buf.raw[:sz2.value]\n"
            "        digests.append(hashlib.sha256(raw).hexdigest())\n"
            "    print(json.dumps({'digests': digests, 'lines': raw.count(b'\\n'), 'has_emoji': ('🌸'.encode('utf-8') in raw)}))\n"
            "finally:\n"
            "    dll.usvfsDisconnectVFS()\n"
            "    dll.usvfsFreeParameters(params)\n"
        )
        mods_json = json.dumps(mods)
        env_par = os.environ.copy()
        env_par.pop("USVFS_NO_PARALLEL_LINK", None)
        p_par = subprocess.run(
            [sys.executable, "-c", helper, dll_path, str(data_dir), mods_json, "12"],
            env=env_par,
            capture_output=True,
            text=True,
            check=True,
        )
        res_par = json.loads(p_par.stdout.strip().splitlines()[-1])

        env_sync = os.environ.copy()
        env_sync["USVFS_NO_PARALLEL_LINK"] = "1"
        p_sync = subprocess.run(
            [sys.executable, "-c", helper, dll_path, str(data_dir), mods_json, "1"],
            env=env_sync,
            capture_output=True,
            text=True,
            check=True,
        )
        res_sync = json.loads(p_sync.stdout.strip().splitlines()[-1])

        assert len(set(res_par["digests"])) == 1, f"Inconsistent dumps across clear() cycles: {res_par['digests']}"
        assert res_par["has_emoji"], "UTF-8 emoji filename missing from parallel dump!"
        assert res_par["lines"] == res_sync["lines"], f"Line count mismatch: {res_par['lines']} vs {res_sync['lines']}"
        print(
            f"  PASS: 12 consecutive clear()+rebuild cycles identical ({res_par['lines']} lines, "
            f"emoji preserved, sha256={res_par['digests'][0][:16]}...)"
        )


def test_write_tools_and_ini_and_junctions(dll_path: str):
    print("[2/5] Testing write-heavy tool mutations, cross-process invalidation, Win32 INI parity, & junctions...")
    with tempfile.TemporaryDirectory(prefix="fastusvfs_live_") as td:
        root = Path(td)
        data_dir, mods, overwrite = build_synthetic_fixture(root)

        # Create a physical junction inside Data\ pointing to an external dir (RootBuilder pattern)
        ext_dir = root / "external_rootbuilder"
        ext_dir.mkdir()
        (ext_dir / "linked_asset.txt").write_text("from_junction", encoding="utf-8")
        junc_path = data_dir / "JunctionDir"
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_path), str(ext_dir)],
            check=True,
            capture_output=True,
        )

        dll = load_usvfs(dll_path)
        params = dll.usvfsCreateParameters()
        dll.usvfsSetInstanceName(params, f"FastUSVFSLive_{os.getpid()}".encode())
        dll.usvfsSetDebugMode(params, False)
        dll.usvfsSetLogLevel(params, 3)
        assert dll.usvfsCreateVFS(params), "usvfsCreateVFS failed"
        try:
            dll.usvfsAddSkipDirectory(".git")
            dll.usvfsAddSkipFileSuffix(".mohidden")
            dll.usvfsAddSkipFileSuffix("meta.ini")
            for src, fl in mods:
                assert dll.usvfsVirtualLinkDirectoryStatic(src, str(data_dir), fl)

            # Child 1: check initial CachedFileStat, junction visibility, Win32 INI parity,
            # then perform xEdit/BodySlide/Nemesis write mutations!
            child1 = f"""
import ctypes, ctypes.wintypes as wt, os
from pathlib import Path

data = Path({str(data_dir)!r})

# 1. Verify junction inside physical root is NOT hidden by PhysicalRootCache
jfile = data / 'JunctionDir' / 'linked_asset.txt'
assert jfile.exists(), 'Junction file hidden!'
assert jfile.read_text(encoding='utf-8') == 'from_junction'

# 2. Verify Unicode/emoji file exists and has exact CachedFileStat size
ufile = data / 'Meshes' / '日本語_über_🌸.nif'
assert ufile.stat().st_size == 18, f'Unexpected unicode stat size: {{ufile.stat().st_size}}'

# 3. Verify Win32 INI parity across ANSI, quotes, inline ;, dup section/key, nSize=1, BOMs, Unicode path
k32 = ctypes.windll.kernel32
def qA(path, sec, key, default, nsize=256):
    buf = ctypes.create_string_buffer(nsize)
    n = k32.GetPrivateProfileStringA(sec.encode('mbcs'), key.encode('mbcs'), default.encode('mbcs'), buf, nsize, path.encode('mbcs'))
    return n, buf.value.decode('mbcs')

def qW(path, sec, key, default, nsize=256):
    buf = ctypes.create_unicode_buffer(nsize)
    n = k32.GetPrivateProfileStringW(sec, key, default, buf, nsize, path)
    return n, buf.value

ini_ansi = str(data / 'SKSE' / 'Plugins' / 'test_ansi.ini')
assert qA(ini_ansi, 'General', 'sKey1', 'DEF') == (12, 'quoted value')
assert qA(ini_ansi, 'GENERAL', 'skey2', 'DEF') == (13, 'single quoted')
assert qA(ini_ansi, 'General', 'sKey3', 'DEF') == (23, 'keep ; inline semicolon')
assert qA(ini_ansi, 'General', 'sKeyInDupSection', 'DEF   ') == (3, 'DEF')
assert qA(ini_ansi, 'General', 'sKey1', 'DEF', 1) == (0, '')
assert qW(ini_ansi, 'General', 'sKey1', 'DEF') == (12, 'quoted value')
# Compare UTF-8 BOM, UTF-16 BOM, and Unicode-path INIs directly against native Win32 on physical files
ini_mod_dir = Path({str(root / "mods" / "Mod_INI" / "SKSE" / "Plugins")!r})
for fname in ('test_utf8bom.ini', 'test_utf16.ini', 'Ärger_ü.ini'):
    v_res = qW(str(data / 'SKSE' / 'Plugins' / fname), 'General', 'sKey', 'DEF')
    p_res = qW(str(ini_mod_dir / fname), 'General', 'sKey', 'DEF')
    assert v_res == p_res, f'Win32 INI parity mismatch on {{fname}}: virtual={{v_res}} vs physical={{p_res}}'
assert qW(str(data / 'SKSE' / 'Plugins' / 'test_utf16.ini'), 'General', 'sKey', 'DEF')[1] == 'utf16_val'
assert qW(str(data / 'SKSE' / 'Plugins' / 'Ärger_ü.ini'), 'General', 'sKey', 'DEF')[1] == 'unicode_path_val'

# 4. WritePrivateProfileStringW invalidation
assert k32.WritePrivateProfileStringW('General', 'sKey1', 'updated_ini_val', ini_ansi)
assert qW(ini_ansi, 'General', 'sKey1', 'DEF')[1] == 'updated_ini_val', 'FastIniCache stale after WritePrivateProfileStringW!'
assert qA(ini_ansi, 'General', 'sKey1', 'DEF')[1] == 'updated_ini_val', 'FastIniCache A stale!'

# 4b. INI looked up before it exists, then created: later reads must see the new file
for name, create in (
    ('created_api.ini', lambda p: k32.WritePrivateProfileStringW('General', 'sKey', 'created', str(p))),
    ('created_file.ini', lambda p: p.write_text('[General]\\nsKey=created\\n', encoding='ascii')),
):
    new_ini = data / 'SKSE' / 'Plugins' / name
    assert qW(str(new_ini), 'General', 'sKey', 'DEF')[1] == 'DEF'
    assert create(new_ini)
    assert qW(str(new_ini), 'General', 'sKey', 'DEF')[1] == 'created', f'{{name}} still missing for INI reads after it was created!'

# 5. In-place overwrite via CreateFileW (BodySlide/Nemesis pattern)
target_nif = data / 'Meshes' / 'Armor' / 'Shared.nif'
old_sz = target_nif.stat().st_size
new_payload = b'OVERWRITTEN_BY_BODYSLIDE_' * 50
target_nif.write_bytes(new_payload)
assert target_nif.stat().st_size == len(new_payload), f'Stale stat after write: {{target_nif.stat().st_size}} != {{len(new_payload)}}'
# Also verify directory enumeration (VirtualEntryReader) sees new size!
found_sizes = {{e.name.lower(): e.stat().st_size for e in os.scandir(data / 'Meshes' / 'Armor')}}
assert found_sizes['shared.nif'] == len(new_payload), f'Stale scandir stat: {{found_sizes}}'

# 6. Atomic tmp + MoveFileExW(MOVEFILE_REPLACE_EXISTING) (xEdit / DynDOLOD save pattern)
target_esp = data / 'mod_0.esp'
tmp_esp = data / 'mod_0.esp.tmp'
tmp_payload = b'XEDIT_SAVED_PLUGIN_DATA_' * 20
tmp_esp.write_bytes(tmp_payload)
MOVEFILE_REPLACE_EXISTING = 0x1
assert k32.MoveFileExW(str(tmp_esp), str(target_esp), MOVEFILE_REPLACE_EXISTING), f'MoveFileExW failed: {{k32.GetLastError()}}'
assert target_esp.stat().st_size == len(tmp_payload), f'Stale stat after MoveFileExW: {{target_esp.stat().st_size}}'
assert target_esp.read_bytes() == tmp_payload

# 7. CopyFileExW overwrite onto existing mapped file
target_esp2 = data / 'mod_1.esp'
src_copy = data / 'copy_src.bin'
copy_payload = b'COPIED_PAYLOAD_1234567890' * 15
src_copy.write_bytes(copy_payload)
assert k32.CopyFileExW(str(src_copy), str(target_esp2), None, None, None, 0), f'CopyFileExW failed: {{k32.GetLastError()}}'
assert target_esp2.stat().st_size == len(copy_payload), f'Stale stat after CopyFileExW: {{target_esp2.stat().st_size}}'

# 8. SetFileAttributesW on mapped file -> verify GetFileAttributesW sees READONLY bit
target_esp3 = data / 'mod_2.esp'
FILE_ATTRIBUTE_READONLY = 0x1
orig_attr = k32.GetFileAttributesW(str(target_esp3))
assert k32.SetFileAttributesW(str(target_esp3), orig_attr | FILE_ATTRIBUTE_READONLY)
new_attr = k32.GetFileAttributesW(str(target_esp3))
assert (new_attr & FILE_ATTRIBUTE_READONLY) != 0, f'Stale GetFileAttributesW after SetFileAttributesW: {{new_attr:#x}}'
k32.SetFileAttributesW(str(target_esp3), orig_attr)

# 9. DeleteFileW on mapped file
del_target = data / 'mod_4.esp'
assert del_target.exists()
assert k32.DeleteFileW(str(del_target))
assert not del_target.exists(), 'Deleted virtual file still visible!'

# 10. New file creation into Overwrite (FLAG_CREATETARGET)
new_out = data / 'Nemesis_Output' / 'behaviors.hkx'
new_out.parent.mkdir(parents=True, exist_ok=True)
new_out.write_bytes(b'HKX_BEHAVIOR_DATA')
assert new_out.exists() and new_out.stat().st_size == 17

# 11. Relative INI path + os.chdir() must NOT return stale cached entry from previous CWD
dir_a = Path({str(root / "rel_ini_a")!r})
dir_b = Path({str(root / "rel_ini_b")!r})
dir_a.mkdir(exist_ok=True); dir_b.mkdir(exist_ok=True)
(dir_a / 'rel.ini').write_text('[General]\\nsVal=FROM_A\\n', encoding='ascii')
(dir_b / 'rel.ini').write_text('[General]\\nsVal=FROM_B\\n', encoding='ascii')
orig_cwd = os.getcwd()
try:
    os.chdir(dir_a)
    assert qW('.\\\\rel.ini', 'General', 'sVal', 'DEF')[1] == 'FROM_A'
    os.chdir(dir_b)
    assert qW('.\\\\rel.ini', 'General', 'sVal', 'DEF')[1] == 'FROM_B', 'Relative INI path returned stale CWD entry!'
finally:
    os.chdir(orig_cwd)

# 12. \\?\\UNC\\... path must not be corrupted by fastCanonicalizePathW
unc_dir = Path({str(root / "UNC" / "local_decoy")!r})
unc_dir.mkdir(parents=True, exist_ok=True)
(unc_dir / 'decoy.txt').write_text('WRONG', encoding='ascii')
orig_cwd2 = os.getcwd()
try:
    os.chdir({str(root)!r})
    # If fastCanonicalizePathW stripped \\?\\ and prepended CWD onto UNC\\local_decoy\\decoy.txt,
    # GetFileAttributesW would falsely find decoy.txt!
    attr_unc = k32.GetFileAttributesW(r'\\\\?\\UNC\\local_decoy\\decoy.txt')
    assert (attr_unc & 0xFFFFFFFF) == 0xFFFFFFFF, f'UNC extended path was wrongly resolved against CWD! attr={{attr_unc:#x}}'
finally:
    os.chdir(orig_cwd2)

# 13. Direct physical-alias write to mapped mod file (BodySlide/Synthesis pattern)
# Must invalidate CachedFileStat for all hooked processes!
phys_mod_file = Path({str(root / "mods" / "Mod_INI" / "phys_alias_target.bin")!r})
virt_mod_file = data / 'phys_alias_target.bin'
assert virt_mod_file.stat().st_size == 16
phys_payload = b'DIRECT_PHYSICAL_MOD_WRITE_' * 30
phys_mod_file.write_bytes(phys_payload)
assert virt_mod_file.stat().st_size == len(phys_payload), f'Stale virtual stat after physical-alias write: {{virt_mod_file.stat().st_size}} != {{len(phys_payload)}}'
print('CHILD1_OK')
"""
            rc1, out1 = run_hooked_python(dll, child1, str(root))
            assert rc1 == 0 and "CHILD1_OK" in out1, f"Child 1 failed (rc={rc1}):\n{out1}"
            print("  PASS: Child 1 (in-process invalidation, INI parity, write tools, junctions)")

            # Child 2: SEPARATE hooked process verifying cross-process SHM invalidation!
            child2 = f"""
import ctypes, os
from pathlib import Path

data = Path({str(data_dir)!r})
k32 = ctypes.windll.kernel32
def qW(path, sec, key, default, nsize=256):
    buf = ctypes.create_unicode_buffer(nsize)
    k32.GetPrivateProfileStringW(sec, key, default, buf, nsize, path)
    return buf.value

assert qW(str(data / 'SKSE' / 'Plugins' / 'test_ansi.ini'), 'General', 'sKey1', 'DEF') == 'updated_ini_val'
assert (data / 'Meshes' / 'Armor' / 'Shared.nif').stat().st_size == len(b'OVERWRITTEN_BY_BODYSLIDE_' * 50)
found_sizes = {{e.name.lower(): e.stat().st_size for e in os.scandir(data / 'Meshes' / 'Armor')}}
assert found_sizes['shared.nif'] == len(b'OVERWRITTEN_BY_BODYSLIDE_' * 50)
assert (data / 'mod_0.esp').stat().st_size == len(b'XEDIT_SAVED_PLUGIN_DATA_' * 20)
assert (data / 'mod_1.esp').stat().st_size == len(b'COPIED_PAYLOAD_1234567890' * 15)
assert not (data / 'mod_4.esp').exists()
assert (data / 'Nemesis_Output' / 'behaviors.hkx').read_bytes() == b'HKX_BEHAVIOR_DATA'
assert (data / 'phys_alias_target.bin').stat().st_size == len(b'DIRECT_PHYSICAL_MOD_WRITE_' * 30), 'Cross-process stale stat after physical-alias write!'
print('CHILD2_OK')
"""
            rc2, out2 = run_hooked_python(dll, child2, str(root))
            assert rc2 == 0 and "CHILD2_OK" in out2, f"Child 2 failed (rc={rc2}):\n{out2}"
            print("  PASS: Child 2 (cross-process SHM CachedFileStat + epoch invalidation)")
        finally:
            dll.usvfsDisconnectVFS()
            dll.usvfsFreeParameters(params)


def test_pe_exports_and_crt(repo_root: Path):
    print("[3/5] Checking PE exports & Release CRT imports for x64 and x86...")
    import pefile

    debug_crts = {"msvcp140d.dll", "vcruntime140d.dll", "vcruntime140_1d.dll", "ucrtbased.dll"}
    for arch in ("x64", "x86"):
        dll_path = repo_root / "lib" / f"usvfs_{arch}.dll"
        assert dll_path.exists(), f"Missing {dll_path}"
        pe = pefile.PE(str(dll_path))
        imports = {e.dll.decode().lower() for e in pe.DIRECTORY_ENTRY_IMPORT}
        bad = imports & debug_crts
        assert not bad, f"{dll_path} imports debug CRT: {bad}"
        exports = {s.name.decode() for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        assert len(exports) >= 114, f"{dll_path} export count too low: {len(exports)}"
        # Optionally compare against stock USVFS binaries if USVFS_STOCK_DIR is set.
        stock_dir = os.environ.get("USVFS_STOCK_DIR")
        stock_dll = Path(stock_dir) / f"usvfs_{arch}.dll" if stock_dir else None
        if stock_dll and stock_dll.exists():
            pe_stock = pefile.PE(str(stock_dll))
            stock_exports = {s.name.decode() for s in pe_stock.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
            missing = stock_exports - exports
            assert not missing, f"{dll_path} missing stock exports: {missing}"
            print(f"  PASS: usvfs_{arch}.dll ({len(exports)} exports, 0 missing vs stock, 0 debug CRT)")
        else:
            print(f"  PASS: usvfs_{arch}.dll ({len(exports)} exports, 0 debug CRT)")


def main():
    repo_root = Path(__file__).resolve().parent.parent
    dll64 = str(repo_root / "lib" / "usvfs_x64.dll")
    test_dump_parity_and_clear_reclaim(dll64)
    test_write_tools_and_ini_and_junctions(dll64)
    test_pe_exports_and_crt(repo_root)
    print("ALL FASTUSVFS REGRESSION CHECKS PASSED.")


if __name__ == "__main__":
    main()
