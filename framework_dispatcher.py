"""
framework_dispatcher.py — Framework Router
============================================
Reads process DLLs and command line to detect Electron vs Win32 vs CLI.
Routes to the correct crasher:
  - ElectronCrasher  (electron_crasher.py)
  - Crasher          (crasher.py)
  - CLICrasher       (cli_crasher.py)   ← NEW

Updated: March 2026 — added universal CLI delivery mode
"""

import os
import sys
import psutil

_here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _here)

from crasher          import Crasher
from electron_crasher import ElectronCrasher
from cli_crasher      import CLICrasher

try:
    import win32gui
    import win32process
    _WIN32_OK = True
except ImportError:
    _WIN32_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# DETECTION HELPERS
# ══════════════════════════════════════════════════════════════════════════════

ELECTRON_DLLS = {
    'electron.exe', 'libnode.dll', 'libchrome.dll',
    'node.dll', 'v8.dll', 'ffmpeg.dll',
}

ELECTRON_CMD_MARKERS = [
    '--type=renderer', '--enable-blink',
    'app.asar', 'electron',
]


def detect_framework(window_title: str) -> str:
    """
    Auto-detect whether a target is Electron, native Win32, or CLI.
    Returns: 'electron' | 'native' | 'cli'
    """
    if not _WIN32_OK:
        return 'native'

    import win32gui
    import win32process

    hwnd = _find_hwnd(window_title)
    if not hwnd:
        return 'native'

    try:
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        proc   = psutil.Process(pid)

        # Check loaded DLLs for Electron markers
        try:
            dlls = [os.path.basename(m.path).lower() for m in proc.memory_maps()]
            if any(dll in ELECTRON_DLLS for dll in dlls):
                return 'electron'
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass

        # Check command line for Electron markers
        try:
            cmdline = ' '.join(proc.cmdline()).lower()
            if any(m in cmdline for m in ELECTRON_CMD_MARKERS):
                return 'electron'
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass

    except Exception:
        pass

    return 'native'


def framework_label(framework: str) -> str:
    return {
        'electron': 'Electron/CDP',
        'native':   'Win32/Native',
        'cli':      'CLI/Universal',
        'auto':     'Auto-detect',
    }.get(framework, framework.title())


def _find_hwnd(title: str) -> int:
    """Find a window handle by partial title match."""
    if not _WIN32_OK:
        return 0
    import win32gui
    found = []
    title_lower = title.lower()

    def cb(hwnd, _):
        try:
            t = win32gui.GetWindowText(hwnd).lower()
            if title_lower in t and win32gui.IsWindowVisible(hwnd):
                found.append(hwnd)
        except Exception:
            pass

    win32gui.EnumWindows(cb, None)
    return found[0] if found else 0


# ══════════════════════════════════════════════════════════════════════════════
# MAIN ROUTER
# ══════════════════════════════════════════════════════════════════════════════

def build_crasher(
    window_title:   str,
    framework:      str  = 'auto',
    session_id:     str  = 'session',
    cdp_port:       int  = None,
    bypass_limits:  bool = False,
    verbose:        bool = True,
    # CLI options — only used when framework='cli'
    cli_mode:       str  = 'auto',
    cli_cmd:        str  = None,
    cli_argv_flag:  str  = '--eval',
    cli_file_flag:  str  = None,
    cli_file_ext:   str  = '.txt',
    host:           str  = '127.0.0.1',
    port:           int  = 9999,
    cli_proto:      str  = 'raw',
    **kwargs,
):
    """
    Build and connect the appropriate crasher for the target.

    framework='cli'      → CLICrasher  (argv / stdin / file / socket)
    framework='electron' → ElectronCrasher
    framework='native'   → Crasher
    framework='auto'     → detect from process DLLs, then route
    """

    # ── CLI mode — takes priority, no window needed ───────────────────────────
    if framework == 'cli':
        crasher = CLICrasher(
            target_name   = window_title,
            session_id    = session_id,
            cli_mode      = cli_mode,
            cli_cmd       = cli_cmd or window_title,
            cli_argv_flag = cli_argv_flag,
            cli_file_flag = cli_file_flag,
            cli_file_ext  = cli_file_ext,
            host          = host,
            port          = port,
            cli_proto     = cli_proto,
            bypass_limits = bypass_limits,
            verbose       = verbose,
        )
        if crasher.connect():
            return crasher
        return None

    # ── Auto-detect ───────────────────────────────────────────────────────────
    resolved = framework
    if framework == 'auto':
        resolved = detect_framework(window_title)
        if verbose:
            print(f"[DSP] Auto-detected framework: {framework_label(resolved)}")

    # ── Electron ──────────────────────────────────────────────────────────────
    if resolved == 'electron':
        crasher = ElectronCrasher(
            window_title  = window_title,
            session_id    = session_id,
            cdp_port      = cdp_port,
            bypass_limits = bypass_limits,
            verbose       = verbose,
        )
        if crasher.connect():
            return crasher
        if verbose:
            print("[DSP] Electron connect failed — falling back to native")

    # ── Native Win32 (default / fallback) ────────────────────────────────────
    crasher = Crasher(
        window_title  = window_title,
        session_id    = session_id,
        bypass_limits = bypass_limits,
        verbose       = verbose,
    )
    if crasher.connect():
        return crasher

    return None
