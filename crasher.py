"""
crasher.py — Payload Delivery Engine
======================================
Delivers payloads to all input fields of a running thick-client application.
Supports: Win32, MFC, WPF, WinForms, Qt, wxWidgets, GTK, Scintilla

Scintilla fields use WriteProcessMemory for correct cross-process delivery.
All other fields use EM_REPLACESEL / WM_SETTEXT / UIA ValuePattern.

Commit methods tried in sequence: Enter → Tab → Blur

Usage:
  python crasher.py "Notepad++" --data "AAAA"
  python crasher.py "MyApp"     --excel payloads.xlsx
  python crasher.py "MyApp"     --excel payloads.xlsx --bypass-limits --session-id abc123
"""

import sys
import os
import re
import time
import json
import ctypes
import ctypes.wintypes
import argparse
from datetime import datetime
from typing import List, Dict, Optional, Tuple

import pandas as pd

try:
    from pywinauto import Application
except ImportError:
    sys.exit("ERROR: pywinauto not installed.\nInstall: pip install pywinauto")

try:
    import win32gui
    import win32con
    import win32process
    import win32api
    import psutil
except ImportError:
    sys.exit("ERROR: pywin32/psutil not installed.\nInstall: pip install pywin32 psutil")


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

FRAMEWORK_DLLS = {
    'wpf':       ['presentationframework', 'presentationcore', 'windowsbase'],
    'winforms':  ['system.windows.forms', 'winforms'],
    'qt5':       ['qt5core', 'qt5widgets', 'qt5gui'],
    'qt6':       ['qt6core', 'qt6widgets', 'qt6gui'],
    'qt4':       ['qtcore4', 'qtgui4'],
    'mfc':       ['mfc140', 'mfc120', 'mfc110', 'mfc100', 'mfc90'],
    'wxwidgets': ['wxbase', 'wxmsw'],
    'gtk':       ['libgtk', 'libgdk', 'libglib'],
    'scintilla': ['scintilla', 'scilexer'],
}

TEXTBOX_PATTERNS = {
    'win32':     ['Edit', 'RichEdit', 'RichEdit20A', 'RichEdit20W', 'RichEdit50W', 'RICHEDIT_CLASS'],
    'scintilla': ['Scintilla', 'ScintillaWindow'],
    'qt':        ['QLineEdit', 'QTextEdit', 'QPlainTextEdit'],
    'wxwidgets': ['wxTextCtrl', 'wxWindowNR'],
    'gtk':       ['GtkEntry', 'GtkTextView'],
    'wpf':       ['TextBox', 'RichTextBox', 'PasswordBox'],
    'winforms':  ['WindowsForms10.EDIT', 'WindowsForms10.RichEdit'],
}

# Known browser process names — never match these
BROWSER_PROCESS_NAMES = {
    'msedge.exe', 'chrome.exe', 'firefox.exe', 'iexplore.exe',
    'opera.exe', 'brave.exe', 'vivaldi.exe', 'waterfox.exe',
}

# Win32 Edit messages
EM_SETSEL       = 0x00B1
EM_REPLACESEL   = 0x00C2
EM_LIMITTEXT    = 0x00C5
EM_EXLIMITTEXT  = 0x0435

# Scintilla messages
SCI_SETTEXT     = 2181
SCI_REPLACESEL  = 2170
SCI_CLEARALL    = 2004
SCI_SETSEL      = 2160

# Timing
FOCUS_DELAY  = 0.15
COMMIT_DELAY = 0.1
RETRY_DELAY  = 0.3
MAX_RETRIES  = 2

# Clipboard threshold
CLIPBOARD_THRESHOLD = 64 * 1024   # 64 KB

# SendMessageTimeout
SMTO_ABORTIFHUNG = 0x0002
HANG_TIMEOUT_MS  = 500

# MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE
MEM_COMMIT_RESERVE = 0x3000
PAGE_READWRITE     = 0x04
MEM_RELEASE        = 0x8000

# Maximum chars to send to a Scintilla control in one shot.
# Beyond this Scintilla's synchronous UI-thread processing can lock
# the window permanently (undo stack + gap-buffer realloc).
# Set to None to disable the guard entirely.
SCINTILLA_MAX_CHARS = None   # 2 MB — adjust as needed


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def expand_escapes(s: str) -> str:
    """Expand \\xHH, \\uHHHH, \\UHHHHHHHH escape sequences."""
    if not isinstance(s, str):
        return s
    def repl(m):
        return chr(int(m.group(1), 16))
    s = re.sub(r'\\x([0-9a-fA-F]{2})', repl, s)
    s = re.sub(r'\\u([0-9a-fA-F]{4})', repl, s)
    s = re.sub(r'\\U([0-9a-fA-F]{8})', repl, s)
    return s


def is_window_hung(hwnd: int) -> bool:
    """True if window message pump is not responding."""
    result = ctypes.c_ulong(0)
    ret = ctypes.windll.user32.SendMessageTimeoutW(
        ctypes.wintypes.HWND(hwnd),
        0, 0, 0,
        SMTO_ABORTIFHUNG,
        HANG_TIMEOUT_MS,
        ctypes.byref(result)
    )
    return ret == 0


def process_alive(pid: int) -> bool:
    """True if the process is running and not zombie."""
    try:
        p = psutil.Process(pid)
        return p.is_running() and p.status() != psutil.STATUS_ZOMBIE
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False
    except Exception:
        return True


def get_process_name(hwnd: int) -> str:
    """Return the executable name (lowercase) for the process owning hwnd."""
    try:
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        return psutil.Process(pid).name().lower()
    except Exception:
        return ''


def write_process_memory_str(pid: int, text: str) -> Optional[int]:
    """
    Allocates memory in the target process and writes a null-terminated
    byte string into it. Returns the remote pointer, or None on failure.
    Caller must free with VirtualFreeEx.
    """
    try:
        encoded = text.encode('utf-8') + b'\x00'
        size    = len(encoded)

        h_process = ctypes.windll.kernel32.OpenProcess(
            0x001F0FFF,   # PROCESS_ALL_ACCESS
            False,
            pid
        )
        if not h_process:
            return None

        remote_ptr = ctypes.windll.kernel32.VirtualAllocEx(
            h_process,
            None,
            size,
            MEM_COMMIT_RESERVE,
            PAGE_READWRITE
        )
        if not remote_ptr:
            ctypes.windll.kernel32.CloseHandle(h_process)
            return None

        written = ctypes.c_size_t(0)
        buf     = ctypes.create_string_buffer(encoded)
        ok      = ctypes.windll.kernel32.WriteProcessMemory(
            h_process,
            remote_ptr,
            buf,
            size,
            ctypes.byref(written)
        )

        ctypes.windll.kernel32.CloseHandle(h_process)
        return remote_ptr if ok else None

    except Exception:
        return None


def free_process_memory(pid: int, remote_ptr: int):
    """Free memory previously allocated in target process."""
    try:
        h_process = ctypes.windll.kernel32.OpenProcess(0x001F0FFF, False, pid)
        if h_process:
            ctypes.windll.kernel32.VirtualFreeEx(h_process, remote_ptr, 0, MEM_RELEASE)
            ctypes.windll.kernel32.CloseHandle(h_process)
    except Exception:
        pass


def ts() -> str:
    return datetime.now().isoformat()


# ══════════════════════════════════════════════════════════════════════════════
# CRASHER
# ══════════════════════════════════════════════════════════════════════════════

class Crasher:
    def __init__(
        self,
        window_title: str,
        bypass_limits: bool = False,
        session_id: str = None,
        verbose: bool = True,
        exact_match: bool = False,
    ):
        self.window_title  = window_title
        self.bypass_limits = bypass_limits
        self.session_id    = session_id or datetime.now().strftime('%Y%m%d_%H%M%S')
        self.verbose       = verbose
        self.exact_match   = exact_match  # require exact title match, not substring

        self.hwnd      = None
        self.pid       = None
        self.app       = None
        self.window    = None
        self.framework = None
        self.backend   = None

        # Delivery log — every attempt recorded
        self.delivery_log: List[Dict] = []

    # ── logging ──────────────────────────────────────────────────────────────

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO':    '[ ] ',
            'OK':      '[OK] ',
            'WARN':    '[!] ',
            'ERROR':   '[X] ',
            'DELIVER': '[>>] ',
        }.get(level, '[ ] ')
        print(f"{prefix}{msg}", flush=True)

    # ── window + framework ────────────────────────────────────────────────────

    def find_window(self) -> bool:
        """
        Find target window by title.

        Match priority:
          1. Exact title match (case-insensitive)
          2. Substring match — but ONLY if the owning process is NOT a browser

        This prevents accidentally latching onto a browser tab whose title
        contains the target app name (e.g. an Edge tab titled
        "Fuzzer ... Notepad++ ...").
        """
        self.log(f"Looking for window: '{self.window_title}'")

        exact_matches    = []
        substring_matches = []

        def cb(hwnd, _):
            try:
                if not win32gui.IsWindowVisible(hwnd):
                    return
                title = win32gui.GetWindowText(hwnd)
                if not title:
                    return
                proc_name = get_process_name(hwnd)

                if self.window_title.lower() == title.lower():
                    exact_matches.append((hwnd, title, proc_name))
                elif self.window_title.lower() in title.lower():
                    if proc_name not in BROWSER_PROCESS_NAMES:
                        substring_matches.append((hwnd, title, proc_name))
                    else:
                        self.log(
                            f"  Skipping browser window: '{title}' "
                            f"({proc_name})", 'WARN'
                        )
            except Exception:
                pass

        win32gui.EnumWindows(cb, None)

        candidates = exact_matches or substring_matches

        if not candidates:
            self.log(f"Window '{self.window_title}' not found", 'ERROR')
            return False

        # Prefer exact match; among equals, take the one in focus (first in Z-order)
        self.hwnd, full, proc_name = candidates[0]
        self.log(f"Found: '{full}' (hwnd={hex(self.hwnd)}) [{proc_name}]", 'OK')

        if len(candidates) > 1:
            self.log(
                f"  {len(candidates)-1} other matching window(s) ignored — "
                f"using foremost match", 'WARN'
            )

        return True

    def detect_framework(self) -> str:
        try:
            _, self.pid = win32process.GetWindowThreadProcessId(self.hwnd)
            p = psutil.Process(self.pid)
            self.log(f"Process: {p.name()} (PID={self.pid})")
            detected = []
            try:
                dlls = [m.path.lower() for m in p.memory_maps()]
                for fw, sigs in FRAMEWORK_DLLS.items():
                    for s in sigs:
                        if any(s in d for d in dlls):
                            detected.append(fw)
                            self.log(f"Framework DLL matched: {fw.upper()} via '{s}'", 'OK')
                            break
            except (psutil.AccessDenied, AttributeError):
                self.log("DLL scan denied — defaulting to win32", 'WARN')
            for fw in ['qt6','qt5','qt4','scintilla','wpf','mfc','wxwidgets','gtk','winforms']:
                if fw in detected:
                    return fw
            return 'win32'
        except Exception as e:
            self.log(f"Framework detection failed: {e}", 'ERROR')
            return 'unknown'

    def choose_backend(self) -> str:
        uia_count = win32_count = 0
        try:
            a = Application(backend='uia').connect(handle=self.hwnd, timeout=3)
            uia_count = len(a.window(handle=self.hwnd).descendants())
        except Exception:
            pass
        try:
            a = Application(backend='win32').connect(handle=self.hwnd, timeout=3)
            win32_count = len(a.window(handle=self.hwnd).descendants())
        except Exception:
            pass
        self.log(f"Control count — UIA: {uia_count}, Win32: {win32_count}")
        if self.framework == 'wpf':
            return 'uia'
        if self.framework in ('qt5', 'qt6'):
            return 'uia' if uia_count >= win32_count else 'win32'
        if self.framework in ('mfc', 'wxwidgets', 'win32', 'scintilla'):
            return 'win32' if win32_count >= uia_count else 'uia'
        return 'uia' if uia_count > win32_count else 'win32'

    def connect(self) -> bool:
        if not self.find_window():
            return False
        self.framework = self.detect_framework()
        self.backend   = self.choose_backend()
        self.log(f"Framework={self.framework.upper()}  Backend={self.backend.upper()}")
        try:
            self.app    = Application(backend=self.backend).connect(handle=self.hwnd, timeout=10)
            self.window = self.app.window(handle=self.hwnd)
            self.log("Connected", 'OK')
            return True
        except Exception as e:
            self.log(f"Connect failed: {e}", 'ERROR')
            return False

    # ── control discovery ─────────────────────────────────────────────────────

    def _is_input(self, control) -> Tuple[bool, str]:
        try:
            cname = control.class_name()
            lower = cname.lower()
            excluded = ['button','static','textblock','label','qlabel',
                        'wxstatictext','gtklabel','toolbar','statusbar','menu']
            if any(ex in lower for ex in excluded):
                return False, cname
            for patterns in TEXTBOX_PATTERNS.values():
                for p in patterns:
                    if p.lower() in lower:
                        return True, cname
            return False, cname
        except Exception:
            return False, 'Unknown'

    def find_all_inputs(self) -> List[Dict]:
        self.log("Scanning for input controls...")
        inputs = []
        try:
            for c in self.window.descendants():
                try:
                    is_input, cls = self._is_input(c)
                    if not is_input:
                        continue
                    try:
                        if not c.is_enabled():
                            continue
                    except Exception:
                        pass
                    try:
                        rect = c.rectangle()
                        if rect.width() <= 0 or rect.height() <= 0:
                            continue
                    except Exception:
                        pass
                    try:
                        aid = c.automation_id() or f"input_{len(inputs)+1}"
                    except Exception:
                        aid = f"input_{len(inputs)+1}"

                    # Read field limit
                    field_limit = 0
                    try:
                        field_limit = win32api.SendMessage(c.handle, 0x00D5, 0, 0)  # EM_GETLIMITTEXT
                    except Exception:
                        pass

                    inputs.append({
                        'index':       len(inputs) + 1,
                        'control':     c,
                        'class':       cls,
                        'class_lower': cls.lower(),
                        'id':          aid,
                        'field_limit': field_limit,
                    })
                    self.log(f"  [{len(inputs)}] {cls} | id={aid} | limit={field_limit}")
                except Exception:
                    continue
        except Exception as e:
            self.log(f"Scan failed: {e}", 'ERROR')
        self.log(f"Found {len(inputs)} input controls", 'OK')
        return inputs

    # ── write methods ─────────────────────────────────────────────────────────

    def _lift_limit(self, control, cls_lower: str):
        if not self.bypass_limits:
            return
        try:
            h   = control.handle
            BIG = 0x7FFFFFF0
            if 'richedit' in cls_lower:
                win32gui.SendMessage(h, EM_EXLIMITTEXT, 0, BIG)
            elif 'edit' in cls_lower:
                win32gui.SendMessage(h, EM_LIMITTEXT, BIG, 0)
        except Exception:
            pass

    def _write_scintilla(self, control, data: str) -> Tuple[bool, str]:
        """
        Correct cross-process Scintilla write using WriteProcessMemory.
        Allocates payload in target process memory, passes pointer to SCI_REPLACESEL.

        Enforces SCINTILLA_MAX_CHARS to prevent permanently locking the UI thread.
        Scintilla processes SCI_REPLACESEL synchronously — very large payloads cause
        unbounded gap-buffer realloc + undo-stack growth on the message pump thread,
        leaving the window permanently unresponsive even after the fuzzer exits.
        """
        try:
            h = control.handle
            if not h or not self.pid:
                return False, 'no_handle'

            # ── Payload size guard ────────────────────────────────────────────
            if SCINTILLA_MAX_CHARS is not None and len(data) > SCINTILLA_MAX_CHARS:
                self.log(
                    f"  Scintilla payload truncated: {len(data):,} → "
                    f"{SCINTILLA_MAX_CHARS:,} chars (SCINTILLA_MAX_CHARS guard)",
                    'WARN'
                )
                data = data[:SCINTILLA_MAX_CHARS]

            remote_ptr = write_process_memory_str(self.pid, data)
            if remote_ptr is None:
                return False, 'wpm_alloc_failed'

            try:
                # Select all existing content first
                win32gui.SendMessage(h, SCI_SETSEL, 0, -1)
                # Replace selection with payload via remote pointer
                win32gui.SendMessage(h, SCI_REPLACESEL, 0, remote_ptr)
                time.sleep(FOCUS_DELAY)
                return True, 'scintilla_wpm'
            finally:
                free_process_memory(self.pid, remote_ptr)

        except Exception as e:
            return False, f'scintilla_error:{e}'

    def _write_win32_edit(self, control, data: str, cls_lower: str) -> Tuple[bool, str]:
        """EM_SETSEL + EM_REPLACESEL — goes through edit control replace path."""
        try:
            h = control.handle
            if not h:
                return False, 'no_handle'
            self._lift_limit(control, cls_lower)
            win32gui.SendMessage(h, EM_SETSEL, 0, -1)
            win32gui.SendMessage(h, EM_REPLACESEL, True, data)
            time.sleep(FOCUS_DELAY)
            return True, 'win32_edit'
        except Exception as e:
            return False, f'win32_edit_error:{e}'

    def _write_settext(self, control, data: str) -> Tuple[bool, str]:
        """WM_SETTEXT — direct property set, bypasses maxlength."""
        try:
            h = control.handle
            if not h:
                return False, 'no_handle'
            win32gui.SendMessage(h, win32con.WM_SETTEXT, 0, data)
            time.sleep(FOCUS_DELAY)
            return True, 'wm_settext'
        except Exception as e:
            return False, f'settext_error:{e}'

    def _write_uia(self, control, data: str) -> Tuple[bool, str]:
        """UIA ValuePattern — best for WPF, Qt via UIA."""
        try:
            control.set_focus()
            time.sleep(FOCUS_DELAY)
            control.set_value(str(data))
            time.sleep(FOCUS_DELAY)
            return True, 'uia_value'
        except Exception as e:
            return False, f'uia_error:{e}'

    def _write_clipboard(self, control, data: str) -> Tuple[bool, str]:
        """Clipboard paste — used for payloads > 64KB."""
        import win32clipboard as wcb
        try:
            control.set_focus()
            time.sleep(FOCUS_DELAY)
            wcb.OpenClipboard()
            try:
                wcb.EmptyClipboard()
                wcb.SetClipboardText(str(data))
            finally:
                wcb.CloseClipboard()
            control.type_keys('^a{DELETE}^v', pause=0.05)
            time.sleep(FOCUS_DELAY)
            return True, 'clipboard_paste'
        except Exception as e:
            return False, f'clipboard_error:{e}'
        finally:
            # Always clear clipboard after paste
            try:
                wcb.OpenClipboard()
                wcb.EmptyClipboard()
                wcb.CloseClipboard()
            except Exception:
                pass

    # ── commit methods ────────────────────────────────────────────────────────

    def _commit(self, control, method: str = 'none'):
        """
        Fire a single commit method.
        method: 'enter' | 'tab' | 'blur' | 'none'
        """
        key_map = {
            'enter': '{ENTER}',
            'tab':   '{TAB}',
            'blur':  '{TAB}+{TAB}',
        }
        if method == 'none' or method not in key_map:
            return
        try:
            control.set_focus()
            time.sleep(COMMIT_DELAY)
            control.type_keys(key_map[method], pause=0.05)
            time.sleep(COMMIT_DELAY)
            self.log(f"  Commit: {method}")
        except Exception:
            pass

    # ── bring window to front ─────────────────────────────────────────────────

    def _bring_to_front(self):
        try:
            win32gui.ShowWindow(self.hwnd, win32con.SW_RESTORE)
            win32gui.SetForegroundWindow(self.hwnd)
            time.sleep(FOCUS_DELAY)
        except Exception:
            pass

    # ── single field delivery ─────────────────────────────────────────────────

    def deliver_to_field(
        self,
        field: Dict,
        payload: str,
        payload_id: str,
        commit_method: str = 'none',
    ) -> Dict:
        """
        Deliver payload to a single field.
        Returns a delivery record with method used, success, and timing.
        """
        cls  = field['class_lower']
        ctrl = field['control']
        fid  = field['id']

        record = {
            'payload_id':    payload_id,
            'field_id':      fid,
            'field_index':   field.get('index'),
            'field_name':    field.get('name') or fid,
            'field_class':   field['class'],
            'field_limit':   field['field_limit'],
            'payload_size':  len(payload),
            'commit_method': commit_method,
            'method':        None,
            'success':       False,
            'error':         None,
            'duration_ms':   0,
            'timestamp':     ts(),
            'process_alive': True,
        }

        self.log(f"  Delivering to [{fid}] ({field['class']}) — {len(payload)} chars", 'DELIVER')

        # Check process is alive before attempting
        if not process_alive(self.pid):
            record['success']       = False
            record['error']         = 'process_dead_before_delivery'
            record['process_alive'] = False
            return record

        self._bring_to_front()

        # Choose write method based on control type and payload size
        t0 = time.time()
        ok, method = False, 'none'

        try:
            if len(payload) >= CLIPBOARD_THRESHOLD:
                ok, method = self._write_clipboard(ctrl, payload)

            elif 'scintilla' in cls:
                ok, method = self._write_scintilla(ctrl, payload)

            elif any(x in cls for x in ('richedit', 'edit')) and 'scintilla' not in cls:
                ok, method = self._write_win32_edit(ctrl, payload, cls)
                if not ok:
                    ok, method = self._write_settext(ctrl, payload)

            elif self.backend == 'uia' or self.framework in ('wpf', 'winforms', 'qt5', 'qt6'):
                ok, method = self._write_uia(ctrl, payload)
                if not ok:
                    ok, method = self._write_settext(ctrl, payload)

            else:
                ok, method = self._write_settext(ctrl, payload)
                if not ok:
                    ok, method = self._write_uia(ctrl, payload)

        except Exception as e:
            ok, method = False, f'exception:{e}'

        record['duration_ms'] = int((time.time() - t0) * 1000)
        record['method']      = method
        record['success']     = ok

        if ok:
            self.log(f"  Written via {method} in {record['duration_ms']}ms", 'OK')
            # Commit — trigger processing
            self._commit(ctrl, commit_method)
        else:
            record['error'] = method
            self.log(f"  Write failed: {method}", 'ERROR')

        # Record process state immediately after delivery + commit
        record['process_alive'] = process_alive(self.pid)
        if not record['process_alive']:
            self.log(f"  Process died after delivery to [{fid}]", 'WARN')

        return record

    # ── full payload run ──────────────────────────────────────────────────────

    def run_payload(self, payload: str, payload_id: str, payload_type: str = '', commit_method: str = 'none') -> Dict:
        """
        Deliver one payload to ALL input fields.
        Returns a run record with per-field delivery results.
        """
        fields  = self.find_all_inputs()
        run_rec = {
            'session_id':   self.session_id,
            'payload_id':   payload_id,
            'payload_type': payload_type,
            'payload_size': len(payload),
            'commit_method': commit_method,
            'payload_preview': repr(payload[:80]),
            'timestamp':    ts(),
            'fields_found': len(fields),
            'deliveries':   [],
            'any_crashed':  False,
        }

        if not fields:
            self.log("No input fields found — skipping payload", 'WARN')
            return run_rec

        self.log(f"Payload [{payload_id}] ({payload_type}) — {len(payload)} chars → {len(fields)} fields")

        for field in fields:
            # Stop delivering if process already dead
            if not process_alive(self.pid):
                self.log("Process died — stopping delivery for this payload", 'WARN')
                run_rec['any_crashed'] = True
                break

            delivery = self.deliver_to_field(field, payload, payload_id, commit_method)
            run_rec['deliveries'].append(delivery)

            if not delivery['process_alive']:
                run_rec['any_crashed'] = True
                self.log(f"Crash detected after field [{field['id']}]", 'WARN')
                break

            time.sleep(0.2)

        self.delivery_log.append(run_rec)
        return run_rec

    # ── Excel runner ──────────────────────────────────────────────────────────

    def run_excel(self, path: str, expand: bool = True, commit_method: str = 'none'):
        """Run all payloads from Excel file."""
        if not os.path.exists(path):
            self.log(f"Excel file not found: {path}", 'ERROR')
            return

        try:
            df = pd.read_excel(path)
        except Exception as e:
            self.log(f"Failed to read Excel: {e}", 'ERROR')
            return

        # Auto-detect columns
        payload_col = id_col = type_col = None
        for col in df.columns:
            lc = col.lower()
            if payload_col is None and ('payload' in lc or 'data' in lc):
                payload_col = col
            if id_col is None and ('id' in lc or 'case' in lc):
                id_col = col
            if type_col is None and ('type' in lc or 'desc' in lc):
                type_col = col
        if not payload_col:
            payload_col = df.columns[0]

        self.log(f"Excel: {len(df)} payloads from '{path}'")
        self.log(f"Columns — payload='{payload_col}' id='{id_col}' type='{type_col}'")

        for ridx, row in df.iterrows():
            # Check process still alive before each payload
            if not process_alive(self.pid):
                self.log("Process dead — waiting 3s for possible restart...", 'WARN')
                time.sleep(3)
                # Try to reconnect
                if not self.find_window() or not process_alive(self.pid):
                    self.log("Process not back — stopping Excel run", 'ERROR')
                    break
                try:
                    self.app    = Application(backend=self.backend).connect(handle=self.hwnd, timeout=5)
                    self.window = self.app.window(handle=self.hwnd)
                    self.log("Reconnected after restart", 'OK')
                except Exception:
                    self.log("Reconnect failed — stopping", 'ERROR')
                    break

            payload = str(row[payload_col]) if pd.notna(row[payload_col]) else ''
            if expand:
                payload = expand_escapes(payload)
            pid_str = str(row[id_col]) if id_col and pd.notna(row[id_col]) else f"Row_{ridx+1}"
            ptype   = str(row[type_col]) if type_col and pd.notna(row[type_col]) else 'Unknown'

            self.run_payload(payload, pid_str, ptype, commit_method)
            time.sleep(0.5)

    # ── Multiply mode ─────────────────────────────────────────────────────────

    def run_multiply(
        self,
        base_payload: str,
        payload_id: str,
        payload_type: str = '',
        commit_method: str = 'none',
        multipliers: List[int] = None,
    ):
        """
        Binary-search style amplification.
        Deliver base_payload at increasing multiples (1x, 2x, 4x, 8x, 16x, 32x).
        Stop as soon as the process crashes. Log the crash-threshold multiplier.
        """
        if multipliers is None:
            multipliers = [1, 2, 4, 8, 16, 32, 64]

        self.log(f"--multiply mode: '{payload_id}' base={len(base_payload)} chars | "
                 f"steps={multipliers} | commit={commit_method}")

        crash_at = None
        for mult in multipliers:
            amplified = base_payload * mult
            amp_id    = f"{payload_id}_x{mult}"

            self.log(f"Round x{mult}: {len(amplified)} chars ({len(amplified)//1024}KB)")

            if not process_alive(self.pid):
                self.log("Process already dead before this round — stopping", 'WARN')
                break

            rec = self.run_payload(amplified, amp_id, payload_type, commit_method)

            if rec['any_crashed'] or not process_alive(self.pid):
                crash_at = mult
                self.log(f"CRASH at x{mult} ({len(amplified)} chars = {len(amplified)//1024}KB)", 'WARN')
                break

            time.sleep(1.0)   # Give app time to recover between rounds

        if crash_at:
            self.log(f"Crash threshold found: x{crash_at} "
                     f"({len(base_payload) * crash_at} chars = "
                     f"{len(base_payload) * crash_at // 1024}KB)", 'OK')
        else:
            self.log(f"No crash at any multiplier up to x{multipliers[-1]} — "
                     f"app survived {len(base_payload)*multipliers[-1]//1024}KB", 'OK')

        return crash_at

    # ── save delivery log ─────────────────────────────────────────────────────

    def save_log(self, path: str = None):
        if not path:
            path = f"crash_session_{self.session_id}.json"
        out = {
            'session_id':  self.session_id,
            'app':         self.window_title,
            'framework':   self.framework,
            'backend':     self.backend,
            'pid':         self.pid,
            'timestamp':   ts(),
            'total_runs':  len(self.delivery_log),
            'runs':        self.delivery_log,
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(out, f, indent=2)
        self.log(f"Delivery log saved: {path}", 'OK')
        return path


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description='crasher.py — Payload Delivery Engine for Thick-Client Apps',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python crasher.py \"Notepad++\" --data \"AAAA\"\n"
            "  python crasher.py \"MyApp\"     --excel payloads.xlsx --commit enter\n"
            "  python crasher.py \"MyApp\"     --excel payloads.xlsx --commit tab\n"
            "  python crasher.py \"MyApp\"     --data \"AAA\" --multiply\n"
            "  python crasher.py \"MyApp\"     --data \"AAA\" --multiply --steps 1 2 4 8 16 32 64\n"
            "  python crasher.py \"MyApp\"     --excel payloads.xlsx --session-id abc123\n"
        ),
    )
    parser.add_argument('window_title',      help='Target window title (partial match)')
    parser.add_argument('--data',            default=None, help='Single payload string')
    parser.add_argument('--excel',           default=None, help='Excel file with payloads')
    parser.add_argument('--commit',
                        choices=['enter', 'tab', 'blur', 'none'],
                        default='none',
                        help='Commit key after delivery (default: none)')
    parser.add_argument('--multiply',        action='store_true',
                        help='Amplify --data payload at 1x,2x,4x... until crash')
    parser.add_argument('--steps',           nargs='+', type=int,
                        default=[1, 2, 4, 8, 16, 32, 64],
                        help='Multiplier steps for --multiply (default: 1 2 4 8 16 32 64)')
    parser.add_argument('--bypass-limits',   action='store_true', help='Lift Win32 EM text limits')
    parser.add_argument('--session-id',      default=None, help='Session ID (shared with monitor.py)')
    parser.add_argument('--no-expand',       action='store_true', help='Do not expand escape sequences')
    parser.add_argument('--exact-match',     action='store_true',
                        help='Require exact window title match (no substring matching)')
    parser.add_argument('--quiet',           action='store_true', help='Suppress output')

    args = parser.parse_args()

    session_id = args.session_id or datetime.now().strftime('%Y%m%d_%H%M%S')

    crasher = Crasher(
        window_title  = args.window_title,
        bypass_limits = args.bypass_limits,
        session_id    = session_id,
        verbose       = not args.quiet,
        exact_match   = args.exact_match,
    )

    if not crasher.connect():
        sys.exit(1)

    # Write session info file so monitor.py can pick up the PID + session_id
    session_file = f"session_{session_id}.json"
    with open(session_file, 'w') as f:
        json.dump({
            'session_id': session_id,
            'pid':        crasher.pid,
            'app':        args.window_title,
            'started':    ts(),
        }, f, indent=2)
    print(f"[ ] Session file: {session_file}  (pass --session-id {session_id} to monitor.py)")

    if args.excel:
        crasher.run_excel(
            args.excel,
            expand        = not args.no_expand,
            commit_method = args.commit,
        )

    elif args.data:
        payload = args.data if args.no_expand else expand_escapes(args.data)
        if args.multiply:
            crasher.run_multiply(
                base_payload  = payload,
                payload_id    = 'cli_payload',
                payload_type  = 'manual_multiply',
                commit_method = args.commit,
                multipliers   = args.steps,
            )
        else:
            crasher.run_payload(payload, 'cli_payload', 'manual', args.commit)

    else:
        # Discovery only
        inputs = crasher.find_all_inputs()
        if inputs:
            print(f"\nTIP: Run with a payload:")
            print(f'  python crasher.py "{args.window_title}" --data "YourPayload" --commit enter')
            print(f'  python crasher.py "{args.window_title}" --excel payloads.xlsx --commit enter')
            print(f'  python crasher.py "{args.window_title}" --data "AAA" --multiply --commit enter')
        sys.exit(0)

    crasher.save_log()


if __name__ == '__main__':
    main()