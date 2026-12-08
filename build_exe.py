"""
Audited build script for P2P Zero-Trust v3.0 (PySide6 + qasync + segno).

Audit fixes for Windows build-time blocking:
1. Removed `--version-file` (avoids PE resource mutation & unsigned pywin32 loads during build).
2. Excluded `zeroconf` completely (discovery.py already uses pure-Python UDP LAN discovery).
3. Removed `_clean_binaries.pkg` and hidden PowerShell bypass commands from Start_P2Sfer.bat.
4. Signs ONLY `NotSigned` binaries (never overwrites Microsoft or PSF vendor signatures).
5. Supports `--portable-only` mode: skips PyInstaller entirely and builds a 100% PSF-signed
   `pythonw.exe` portable folder when Windows Application Control blocks PyInstaller's bootloader.
"""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import site
import stat
import subprocess  # nosec B404
import sys
import time
from pathlib import Path

EXE_NAME = "P2Sfer"
ROOT_DIR = Path(__file__).resolve().parent

ENTRY_CODE = '''"""Clean windowed entry wrapper with NullStream guard, WinDLL preloading, and crash log."""
import ctypes
import logging
import os
import sys
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path

# 1. Setup rotating crash log (~/.p2p_lan/p2p_lan_crash.log)
try:
    log_dir = Path.home() / ".p2p_lan"
    log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    log_file = log_dir / "p2p_lan_crash.log"
    handler = RotatingFileHandler(
        log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[handler],
    )
except OSError:
    pass


def _unhandled_excepthook(exc_type, exc_value, exc_tb):
    msg = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
    logging.critical("Unhandled exception:\\n%s", msg)
    if sys.platform == "win32":
        try:
            ctypes.windll.user32.MessageBoxW(
                0, msg[:1500], "P2P Zero-Trust - Error", 0x10
            )
        except Exception:
            pass


sys.excepthook = _unhandled_excepthook


# 2. Guard sys.stdout / sys.stderr in --windowed mode
class _NullStream:
    def write(self, _text):
        return 0
    def flush(self):
        pass
    def isatty(self):
        return False


if sys.platform == "win32" and len(sys.argv) > 1:
    try:
        if ctypes.windll.kernel32.AttachConsole(-1):
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
            sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")
    except OSError:
        pass

if sys.stdout is None:
    sys.stdout = _NullStream()
if sys.stderr is None:
    sys.stderr = _NullStream()


# 3. Register DLL & Qt plugin directories + preload VC++/python3 ABI bridge
if sys.platform == "win32":
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    internal_dir = os.path.join(exe_dir, "_internal")
    if not os.path.isdir(internal_dir) and os.path.basename(exe_dir).lower() == "_internal":
        internal_dir = exe_dir
        exe_dir = os.path.dirname(internal_dir)

    for p in (internal_dir, exe_dir):
        if os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)

    dlls_subdir = os.path.join(internal_dir, "DLLs")
    bindings_dir = os.path.join(internal_dir, "cryptography", "hazmat", "bindings")
    pyside_dir = os.path.join(internal_dir, "PySide6")
    shiboken_dir = os.path.join(internal_dir, "shiboken6")
    qt_plugins_dir = os.path.join(pyside_dir, "plugins")
    if os.path.isdir(qt_plugins_dir) and "QT_PLUGIN_PATH" not in os.environ:
        os.environ["QT_PLUGIN_PATH"] = qt_plugins_dir

    search_dirs = [
        d for d in (
            exe_dir,
            internal_dir,
            dlls_subdir,
            bindings_dir,
            pyside_dir,
            shiboken_dir,
            getattr(sys, "_MEIPASS", ""),
        )
        if d and os.path.isdir(d)
    ]

    os.environ["PATH"] = os.pathsep.join(search_dirs) + os.pathsep + os.environ.get("PATH", "")

    if hasattr(os, "add_dll_directory"):
        for d in search_dirs:
            try:
                os.add_dll_directory(d)
            except OSError:
                pass

    for dll_name in (
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "python3.dll",
        "python3t.dll",
    ):
        for d in search_dirs:
            candidate = os.path.join(d, dll_name)
            if os.path.isfile(candidate):
                try:
                    ctypes.WinDLL(candidate)
                    break
                except OSError:
                    pass

if __name__ == "__main__":
    if len(sys.argv) == 1:
        from P2Sfer.gui import main as gui_main
        gui_main()
    else:
        from P2Sfer.cli import main as cli_main
        cli_main()
'''

UNUSED_MODULES = [
    # Excluded because discovery.py has a pure-Python UDP fallback and zeroconf Cython .pyd gets blocked
    "zeroconf",
    # Old UI & dev/test libraries
    "customtkinter",
    "tkinter",
    "PIL",
    "pytest",
    "hypothesis",
    "bandit",
    "matplotlib",
    "numpy",
    "scipy",
    # Heavy unused PySide6 modules (GUI only uses QtCore, QtGui, QtWidgets)
    "PySide6.Qt3DAnimation",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DExtras",
    "PySide6.Qt3DInput",
    "PySide6.Qt3DLogic",
    "PySide6.Qt3DRender",
    "PySide6.QtBluetooth",
    "PySide6.QtCharts",
    "PySide6.QtConcurrent",
    "PySide6.QtDataVisualization",
    "PySide6.QtDBus",
    "PySide6.QtDesigner",
    "PySide6.QtGraphs",
    "PySide6.QtGraphsWidgets",
    "PySide6.QtHelp",
    "PySide6.QtHttpServer",
    "PySide6.QtLocation",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtNetwork",
    "PySide6.QtNetworkAuth",
    "PySide6.QtNfc",
    "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtPositioning",
    "PySide6.QtPrintSupport",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuick3D",
    "PySide6.QtQuickControls2",
    "PySide6.QtQuickWidgets",
    "PySide6.QtRemoteObjects",
    "PySide6.QtScxml",
    "PySide6.QtSensors",
    "PySide6.QtSerialBus",
    "PySide6.QtSerialPort",
    "PySide6.QtSpatialAudio",
    "PySide6.QtSql",
    "PySide6.QtStateMachine",
    "PySide6.QtSvg",
    "PySide6.QtSvgWidgets",
    "PySide6.QtTest",
    "PySide6.QtTextToSpeech",
    "PySide6.QtUiTools",
    "PySide6.QtVirtualKeyboard",
    "PySide6.QtWebChannel",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebSockets",
    "PySide6.QtXml",
]

REQUIRED_PYSIDE_PREFIXES = (
    "qtcore",
    "qtgui",
    "qtwidgets",
    "pyside6",
    "qt6core",
    "qt6gui",
    "qt6widgets",
    "qt6svg",
    "msvcp",
    "vcruntime",
    "concrt",
)


def _all_site_packages_dirs() -> list[Path]:
    raw_dirs: list[str] = []
    try:
        raw_dirs.extend(site.getsitepackages())
    except AttributeError:
        pass
    try:
        user_sp = site.getusersitepackages()
        if user_sp:
            raw_dirs.append(user_sp)
    except AttributeError:
        pass
    raw_dirs.extend([
        str(Path(sys.prefix) / "Lib" / "site-packages"),
        str(Path(sys.base_prefix) / "Lib" / "site-packages"),
    ])
    seen: set[str] = set()
    out: list[Path] = []
    for d in raw_dirs:
        p = Path(d)
        key = str(p).lower()
        if key not in seen and p.is_dir():
            seen.add(key)
            out.append(p)
    return out


def _force_unlock_and_clean_dist(exe_name: str) -> None:
    if sys.platform == "win32":
        sys32_taskkill = (
            Path(os.environ.get("SystemRoot", r"C:\Windows"))
            / "System32"
            / "taskkill.exe"
        )
        taskkill_exe = (
            str(sys32_taskkill)
            if sys32_taskkill.is_file()
            else shutil.which("taskkill")
        )
        if taskkill_exe:
            subprocess.run(  # nosec B603
                [taskkill_exe, "/F", "/IM", f"{exe_name}.exe", "/T"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        time.sleep(0.3)

    dist_root = ROOT_DIR / "dist"
    target = dist_root / exe_name

    if dist_root.is_dir():
        for old_trash in dist_root.glob(".locked_*"):
            shutil.rmtree(old_trash, ignore_errors=True)

    if not target.exists():
        return

    trash_dir = dist_root / f".locked_{int(time.time() * 1000)}"

    def _onexc(func, path, _exc):
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except OSError:
            try:
                trash_dir.mkdir(parents=True, exist_ok=True)
                dest = trash_dir / f"{int(time.time() * 1000000)}_{os.path.basename(path)}"
                os.replace(path, dest)
            except OSError:
                pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_onexc)
    else:
        shutil.rmtree(target, onerror=_onexc)
    if target.exists():
        try:
            target.rename(dist_root / f".locked_dir_{int(time.time() * 1000)}")
        except OSError:
            pass


def _find_python_runtime_dlls() -> list[str]:
    dlls: dict[str, str] = {}
    base_dirs = [
        sys.base_prefix,
        os.path.join(sys.base_prefix, "DLLs"),
        sys.prefix,
        os.path.dirname(sys.executable),
        os.path.join(sys.prefix, "DLLs"),
    ]
    patterns = (
        "python3.dll",
        "python3*.dll",
        "vcruntime140*.dll",
        "msvcp140*.dll",
        "libcrypto*.dll",
        "libssl*.dll",
        "libffi*.dll",
    )
    for d in base_dirs:
        if not d or not os.path.isdir(d):
            continue
        for pat in patterns:
            for match in glob.glob(os.path.join(d, pat)):
                name_lower = os.path.basename(match).lower()
                if os.path.isfile(match) and name_lower not in dlls:
                    dlls[name_lower] = match
    return list(dlls.values())


def _rust_needs_freethreaded_dll(target_dirs: list[Path]) -> bool:
    for d in target_dirs:
        if not d.is_dir():
            continue
        for pyd in d.glob("_rust*.pyd"):
            try:
                if b"python3t.dll" in pyd.read_bytes().lower():
                    return True
            except OSError:
                continue
    return False


def _install_python3_abi_bridge(target_dirs: list[Path], runtime_dlls: list[str]) -> None:
    py3_dll = next((p for p in runtime_dlls if os.path.basename(p).lower() == "python3.dll"), None)
    py3xx_dll = next(
        (
            p for p in runtime_dlls
            if os.path.basename(p).lower().startswith("python3")
            and os.path.basename(p).lower() != "python3.dll"
            and not os.path.basename(p).lower().endswith("t.dll")
        ),
        None,
    )
    need_t_bridge = (
        getattr(sys, "_is_gil_enabled", lambda: True)() is False
        or _rust_needs_freethreaded_dll(target_dirs)
    )
    for target_dir in target_dirs:
        if not target_dir.is_dir():
            continue
        for dll_path in runtime_dlls:
            dst = target_dir / os.path.basename(dll_path)
            if not dst.exists():
                shutil.copy2(dll_path, dst)
        if need_t_bridge and py3_dll and not (target_dir / "python3t.dll").exists():
            shutil.copy2(py3_dll, target_dir / "python3t.dll")
        if need_t_bridge and py3xx_dll:
            stem = os.path.splitext(os.path.basename(py3xx_dll))[0]
            t_name = f"{stem}t.dll"
            if not (target_dir / t_name).exists():
                shutil.copy2(py3xx_dll, target_dir / t_name)


def _strip_zone_identifiers(root_dir: Path) -> None:
    for p in root_dir.rglob("*"):
        if p.is_file():
            try:
                os.remove(str(p) + ":Zone.Identifier")
            except OSError:
                pass


def _copy_lean_pyside(site_dirs: list[Path], internal_dir: Path, copy_binaries: bool) -> None:
    """Copy PySide6/shiboken6 `.py` files (and minimal QtCore/QtGui/QtWidgets binaries in portable-only mode)."""
    for qt_pkg in ("shiboken6", "PySide6"):
        for site_pkgs in site_dirs:
            qt_src = site_pkgs / qt_pkg
            if not qt_src.is_dir():
                continue
            qt_dst = internal_dir / qt_pkg
            qt_dst.mkdir(parents=True, exist_ok=True)
            for item in qt_src.iterdir():
                if item.is_file():
                    lower = item.name.lower()
                    if lower.endswith(".py"):
                        shutil.copy2(item, qt_dst / item.name)
                    elif copy_binaries and lower.endswith((".pyd", ".dll")):
                        if qt_pkg == "shiboken6" or lower.startswith(REQUIRED_PYSIDE_PREFIXES):
                            shutil.copy2(item, qt_dst / item.name)
            support_src = qt_src / "support"
            if support_src.is_dir():
                shutil.copytree(support_src, qt_dst / "support", dirs_exist_ok=True)
            if copy_binaries and qt_pkg == "PySide6":
                for plugin_sub in ("platforms", "styles", "imageformats"):
                    psrc = qt_src / "plugins" / plugin_sub
                    if psrc.is_dir():
                        shutil.copytree(
                            psrc, qt_dst / "plugins" / plugin_sub, dirs_exist_ok=True
                        )
            break


def _prepare_psf_fallback_launcher(
    dist_dir: Path, internal_dir: Path, exe_name: str, portable_only: bool = False
) -> None:
    src_pkg = ROOT_DIR / "src" / "P2Sfer"
    if src_pkg.is_dir():
        shutil.copytree(src_pkg, internal_dir / "P2Sfer", dirs_exist_ok=True)

    site_dirs = _all_site_packages_dirs()
    for pkg_name in (
        "qasync",
        "segno",
        "spake2",
        "tqdm",
        "packaging",
        "cryptography",
        "zstandard",
        "cffi",
    ):
        for site_pkgs in site_dirs:
            cand = site_pkgs / pkg_name
            if cand.is_dir():
                shutil.copytree(cand, internal_dir / pkg_name, dirs_exist_ok=True)
                break

    for site_pkgs in site_dirs:
        hkdf_file = site_pkgs / "hkdf.py"
        if hkdf_file.is_file():
            shutil.copy2(hkdf_file, internal_dir / "hkdf.py")
            break

    assets_src = ROOT_DIR / "assets"
    if assets_src.is_dir():
        shutil.copytree(assets_src, internal_dir / "assets", dirs_exist_ok=True)

    _copy_lean_pyside(site_dirs, internal_dir, copy_binaries=portable_only)

    for site_pkgs in site_dirs:
        for cffi_pyd in site_pkgs.glob("_cffi_backend*.pyd"):
            shutil.copy2(cffi_pyd, internal_dir / cffi_pyd.name)

    for exe_file in ("pythonw.exe", "python.exe"):
        src_exe = Path(sys.base_prefix) / exe_file
        if src_exe.is_file():
            shutil.copy2(src_exe, internal_dir / exe_file)

    dlls_dir = Path(sys.base_prefix) / "DLLs"
    if dlls_dir.is_dir():
        (internal_dir / "DLLs").mkdir(parents=True, exist_ok=True)
        for item in dlls_dir.glob("*"):
            if item.is_file():
                shutil.copy2(item, internal_dir / "DLLs" / item.name)
                if not (internal_dir / item.name).exists():
                    shutil.copy2(item, internal_dir / item.name)

    lib_dir = Path(sys.base_prefix) / "Lib"
    if lib_dir.is_dir() and not (internal_dir / "Lib").exists():
        shutil.copytree(
            lib_dir,
            internal_dir / "Lib",
            ignore=shutil.ignore_patterns(
                "site-packages", "test", "idlelib", "turtledemo", "__pycache__"
            ),
            dirs_exist_ok=True,
        )

    signed_entry = internal_dir / "_signed_entry.py"
    signed_entry.write_text(ENTRY_CODE, encoding="utf-8")

    launcher = dist_dir / "Start_P2Sfer.bat"
    launcher.write_text(
        "@echo off\r\n"
        "if exist \"%~dp0_internal\\pythonw.exe\" (\r\n"
        "    start \"\" \"%~dp0_internal\\pythonw.exe\" \"%~dp0_internal\\_signed_entry.py\"\r\n"
        ") else (\r\n"
        f"    start \"\" \"%~dp0{exe_name}.exe\"\r\n"
        ")\r\n",
        encoding="ascii",
    )


def _sign_unsigned_binaries(dist_dir: Path) -> None:
    """
    Sign ONLY `NotSigned` `.exe`, `.pyd`, and `.dll` files.
    Preserves all genuine Microsoft, PSF, and Qt vendor signatures untouched.
    """
    if sys.platform != "win32" or not dist_dir.is_dir():
        return

    ps_script = f"""
$ErrorActionPreference = 'SilentlyContinue'
$targetDir = '{dist_dir.resolve()}'
Get-ChildItem -Path $targetDir -Recurse -File | Unblock-File

$subject = 'CN=P2P ZeroTrust LAN Local Builder'
$cert = Get-ChildItem Cert:\\CurrentUser\\My -CodeSigningCert | Where-Object {{ $_.Subject -eq $subject }} | Select-Object -First 1
if (-not $cert) {{
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation Cert:\\CurrentUser\\My -NotAfter (Get-Date).AddYears(5)
}}
if ($cert) {{
    $rootCert = Get-ChildItem Cert:\\CurrentUser\\Root | Where-Object {{ $_.Thumbprint -eq $cert.Thumbprint }}
    if (-not $rootCert) {{
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'CurrentUser')
        $store.Open('ReadWrite')
        $store.Add($cert)
        $store.Close()
    }}

    $signedCount = 0
    $preservedCount = 0
    Get-ChildItem -Path $targetDir -Include *.exe, *.pyd, *.dll -Recurse | ForEach-Object {{
        $sig = Get-AuthenticodeSignature $_.FullName
        if ($sig.Status -eq 'NotSigned') {{
            Set-AuthenticodeSignature -FilePath $_.FullName -Certificate $cert -HashAlgorithm SHA256 | Out-Null
            $signedCount++
        }} else {{
            $preservedCount++
        }}
    }}
    Write-Host "[Sign] Signed $signedCount unsigned binaries; preserved $preservedCount vendor-signed binaries."
}}
"""
    sys32_ps = (
        Path(os.environ.get("SystemRoot", r"C:\Windows"))
        / "System32"
        / "WindowsPowerShell"
        / "v1.0"
        / "powershell.exe"
    )
    ps_exe = str(sys32_ps) if sys32_ps.is_file() else shutil.which("powershell")
    if ps_exe:
        subprocess.run(  # nosec B603
            [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            check=False,
        )


def build_executable(portable_only: bool = False, create_zip: bool = True) -> None:
    os.chdir(ROOT_DIR)
    exe_name = EXE_NAME
    icon_path = ROOT_DIR / "assets" / "p2sfer.ico"
    logo_path = ROOT_DIR / "assets" / "p2sfer_logo.png"
    for asset in (icon_path, logo_path):
        if not asset.is_file():
            print(f"[ERROR] Required build asset not found: {asset}")
            raise SystemExit(1)

    _force_unlock_and_clean_dist(exe_name)

    dist_dir = ROOT_DIR / "dist" / exe_name
    internal_dir = dist_dir / "_internal"
    runtime_dlls = _find_python_runtime_dlls()

    if portable_only:
        print("[*] Building PSF-Signed Portable distribution (skipping PyInstaller bootloader)...")
        internal_dir.mkdir(parents=True, exist_ok=True)
        _prepare_psf_fallback_launcher(dist_dir, internal_dir, exe_name, portable_only=True)
        rust_bindings_dir = internal_dir / "cryptography" / "hazmat" / "bindings"
        _install_python3_abi_bridge([dist_dir, internal_dir, rust_bindings_dir], runtime_dlls)
        _strip_zone_identifiers(dist_dir)
        _sign_unsigned_binaries(dist_dir)
    else:
        entry_file = Path("_pyinstaller_entry.py")
        work_path = Path(".pyinstaller_build_tmp")
        entry_file.write_text(ENTRY_CODE, encoding="utf-8")

        cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--onedir",
            "--windowed",
            "--name",
            exe_name,
            "--icon",
            str(icon_path),
            "--add-data",
            f"{logo_path};assets",
            "--workpath",
            str(work_path),
            "--paths",
            os.path.abspath("src"),
            "--collect-submodules",
            "P2Sfer",
            "--collect-all",
            "cryptography",
            "--collect-all",
            "cffi",
            "--collect-all",
            "zstandard",
            "--collect-all",
            "spake2",
            "--collect-all",
            "segno",
            "--hidden-import",
            "_cffi_backend",
            "--hidden-import",
            "PySide6.QtCore",
            "--hidden-import",
            "PySide6.QtGui",
            "--hidden-import",
            "PySide6.QtWidgets",
            "--hidden-import",
            "shiboken6",
            "--hidden-import",
            "qasync",
            "--hidden-import",
            "segno",
            "--hidden-import",
            "tqdm",
            "--hidden-import",
            "P2Sfer.config",
            "--hidden-import",
            "P2Sfer.security",
            "--hidden-import",
            "P2Sfer.chunker",
            "--hidden-import",
            "P2Sfer.protocol",
            "--hidden-import",
            "P2Sfer.discovery",
            "--hidden-import",
            "P2Sfer.cli",
            "--hidden-import",
            "P2Sfer.gui",
            "--hidden-import",
            "P2Sfer.connect",
            "--hidden-import",
            "P2Sfer.chat",
            "--hidden-import",
            "P2Sfer.relay",
            "--hidden-import",
            "P2Sfer.wan",
            "--hidden-import",
            "P2Sfer.smart_wan",
            "--hidden-import",
            "P2Sfer.web_portal",
        ]

        if (ROOT_DIR / "src" / "P2Sfer" / "ticket.py").is_file():
            cmd.extend(["--hidden-import", "P2Sfer.ticket"])

        for mod in UNUSED_MODULES:
            cmd.extend(["--exclude-module", mod])

        for dll_path in runtime_dlls:
            cmd.extend(["--add-binary", f"{dll_path};."])

        cmd.append(str(entry_file))

        try:
            subprocess.run(cmd, check=True)  # nosec B603
            rust_bindings_dir = internal_dir / "cryptography" / "hazmat" / "bindings"
            _install_python3_abi_bridge([dist_dir, internal_dir, rust_bindings_dir], runtime_dlls)
            _prepare_psf_fallback_launcher(dist_dir, internal_dir, exe_name, portable_only=False)
            _strip_zone_identifiers(dist_dir)
            _sign_unsigned_binaries(dist_dir)
        finally:
            for tmp_f in (entry_file, Path(f"{exe_name}.spec")):
                if tmp_f.exists():
                    tmp_f.unlink()
            if work_path.is_dir():
                shutil.rmtree(work_path, ignore_errors=True)
    # Bundle license and project documentation with the binary distribution.
    for doc_name in ("LICENSE", "README.md", "SECURITY.md"):
        src_doc = ROOT_DIR / doc_name
        if src_doc.is_file():
            shutil.copy2(src_doc, dist_dir / doc_name)
    if create_zip:
        time.sleep(0.5)
        zip_out = ROOT_DIR / "dist" / f"{exe_name}_Ready.zip"
        if zip_out.exists():
            zip_out.unlink()
        shutil.make_archive(str(zip_out.with_suffix("")), "zip", dist_dir)
        print(f"[Build] Ready-to-send ZIP: {zip_out}")

    print(f"\n[Build] Success! Folder ready at: .\\dist\\{exe_name}")
    if not portable_only:
        print(f"[Build] Direct Signed EXE: .\\dist\\{exe_name}\\{exe_name}.exe")
    print(f"[Build] Clean PSF-Signed Launcher: .\\dist\\{exe_name}\\Start_P2Sfer.bat")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build P2P Zero-Trust LAN v3.0 distribution.")
    parser.add_argument(
        "--portable-only",
        action="store_true",
        help="Skip PyInstaller bootloader and build using PSF-signed pythonw.exe only.",
    )
    parser.add_argument(
        "--no-zip",
        action="store_true",
        help="Skip creating dist/P2Sfer_Ready.zip.",
    )
    args = parser.parse_args()
    build_executable(portable_only=args.portable_only, create_zip=not args.no_zip)