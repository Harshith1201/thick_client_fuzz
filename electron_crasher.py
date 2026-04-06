"""
electron_crasher.py — Electron / Chromium Payload Delivery Engine
==================================================================
Modular drop-in for fuzzer.py when the target is an Electron app.
Implements the same public interface as crasher.Crasher so fuzzer.py
can call it transparently:

    crasher.connect()
    crasher.find_all_inputs()
    crasher.run_payload(payload, pid_str, ptype, commit_method)
    crasher.run_excel(path, expand, commit_method)
    crasher.save_log()
    crasher.delivery_log        (list of run records)
    crasher.pid                 (int)
    crasher.framework           (str)

Electron attack surface (in priority order):
  1. Chrome DevTools Protocol (CDP) — full DOM access via WebSocket
     Requires app launched with --remote-debugging-port=N, OR
     we inject it by finding and re-launching the process with the flag.
  2. UIA Accessibility tree     — works when app enables accessibility
  3. SendInput / coordinate clicks — brute-force fallback

Payload types relevant to Electron:
  - Oversized strings       → renderer process OOM / crash
  - XSS / HTML injection    → if app renders innerHTML without sanitisation
  - Prototype pollution     → __proto__, constructor.prototype chains
  - IPC injection           → payloads that reach ipcRenderer/ipcMain
  - Path traversal          → inputs that feed fs / shell APIs
  - null bytes / surrogates → parser edge cases in V8

Usage (standalone):
  python electron_crasher.py "MyElectronApp" --data "AAAA"
  python electron_crasher.py "MyElectronApp" --excel payloads.xlsx --commit enter
  python electron_crasher.py "MyElectronApp" --excel payloads.xlsx --cdp-port 9222
  python electron_crasher.py "MyElectronApp" --data "A" --multiply

Called by fuzzer.py automatically when --framework electron is passed
or when Electron is auto-detected.
"""

import sys
import os
import re
import time
import json
import ctypes
import ctypes.wintypes
import socket
import threading
import argparse
import subprocess
from datetime import datetime
from typing import List, Dict, Optional, Tuple

# ── optional pandas ───────────────────────────────────────────────────────────
try:
    import pandas as pd
    _PANDAS_OK = True
except ImportError:
    _PANDAS_OK = False

# ── required: psutil + pywin32 ────────────────────────────────────────────────
try:
    import psutil
except ImportError:
    sys.exit("ERROR: pip install psutil")

try:
    import win32gui
    import win32con
    import win32process
    import win32api
except ImportError:
    sys.exit("ERROR: pip install pywin32")

# ── required: pywinauto (UIA fallback) ───────────────────────────────────────
try:
    from pywinauto import Application
    _PYWINAUTO_OK = True
except ImportError:
    _PYWINAUTO_OK = False

# ── CDP websocket client ──────────────────────────────────────────────────────
try:
    import websocket          # pip install websocket-client
    _WS_OK = True
except ImportError:
    _WS_OK = False

# ── HTTP for CDP discovery ────────────────────────────────────────────────────
try:
    import urllib.request as _urllib
    _HTTP_OK = True
except ImportError:
    _HTTP_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

# DLL fragments that identify an Electron / Chromium process
ELECTRON_DLL_SIGNATURES = [
    'libegl', 'libglesv2', 'd3dcompiler_47',
    'vk_swiftshader', 'chrome.dll', 'mojo_core',
    'electron.exe',
]

# CDP default scan range
CDP_SCAN_PORTS = list(range(9220, 9240)) + [9222, 9229, 9333]

# Timing
FOCUS_DELAY  = 0.2
COMMIT_DELAY = 0.15
SETTLE_DELAY = 0.3

# CDP JS expression timeouts (ms)
CDP_TIMEOUT_MS = 5000

# Clipboard threshold for very large payloads
CLIPBOARD_THRESHOLD = 64 * 1024   # 64 KB

# SendMessageTimeout
SMTO_ABORTIFHUNG = 0x0002
HANG_TIMEOUT_MS  = 500

# Input selectors tried in order for DOM discovery
INPUT_SELECTORS = [
    "input:not([type='hidden']):not([disabled])",
    "textarea:not([disabled])",
    "[contenteditable='true']",
    "[role='textbox']",
    "[role='searchbox']",
    "[role='combobox']",
]

# Monaco / VS Code specific selectors
# Confirmed via CDP inspection: main editor is textarea.ime-text-area (VS Code 1.80+)
# Write method MUST be CDP Input.insertText — .value assignment is silently ignored
MONACO_SELECTORS = [
    "textarea.ime-text-area",              # VS Code 1.80+ main editor (confirmed active)
    ".monaco-editor .inputarea",           # older VS Code main editor textarea
    ".monaco-inputbox input",              # Monaco input boxes (confirmed present)
    ".quick-input-widget input",           # command palette / quick open
    ".search-widget input",               # find / replace inputs
    "[aria-label='Find'] input",           # find bar aria fallback
    ".terminal-wrapper textarea",          # integrated terminal
    ".scm-editor textarea",               # source control commit box
]


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def ts() -> str:
    return datetime.now().isoformat()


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


def process_alive(pid: int) -> bool:
    """True if process is running and not zombie."""
    try:
        p = psutil.Process(pid)
        return p.is_running() and p.status() != psutil.STATUS_ZOMBIE
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False
    except Exception:
        return True


def is_electron_process(pid: int) -> bool:
    """
    Return True if the process looks like Electron/Chromium.
    Checks: process name contains 'electron', OR loaded DLLs
    contain known Chromium signatures.
    """
    try:
        p = psutil.Process(pid)
        name = p.name().lower()
        if 'electron' in name:
            return True
        try:
            dlls = [m.path.lower() for m in p.memory_maps()]
            for sig in ELECTRON_DLL_SIGNATURES:
                if any(sig in d for d in dlls):
                    return True
        except (psutil.AccessDenied, AttributeError):
            # Can't read DLLs — check cmdline for Electron clues
            try:
                cmd = ' '.join(p.cmdline()).lower()
                if any(k in cmd for k in ('electron', '--remote-debugging', 'app.asar')):
                    return True
            except Exception:
                pass
    except Exception:
        pass
    return False


def find_cdp_port_from_cmdline(pid: int) -> Optional[int]:
    """Extract --remote-debugging-port=N from the process command line."""
    try:
        p = psutil.Process(pid)
        cmd = p.cmdline()
        for arg in cmd:
            m = re.search(r'--remote-debugging-port[=\s](\d+)', arg)
            if m:
                return int(m.group(1))
    except Exception:
        pass
    return None


def scan_cdp_ports(host: str = '127.0.0.1') -> List[int]:
    """Scan common CDP ports and return those that respond."""
    open_ports = []
    for port in CDP_SCAN_PORTS:
        try:
            with socket.create_connection((host, port), timeout=0.3):
                open_ports.append(port)
        except (OSError, ConnectionRefusedError):
            pass
    return open_ports


# ══════════════════════════════════════════════════════════════════════════════
# CDP CLIENT
# ══════════════════════════════════════════════════════════════════════════════

class CDPClient:
    """
    Minimal synchronous Chrome DevTools Protocol client.
    Connects to ws://host:port/json, lists targets, and opens a session
    to the first page target.

    Public methods:
        connect()            → bool
        evaluate(expr)       → result dict or None
        click_element(sel)   → bool
        set_value(sel, val)  → bool
        dispatch_key(key)    → bool
        get_inputs()         → list of {selector, index, tagName, type, id, name}
        close()
    """

    def __init__(self, host: str = '127.0.0.1', port: int = 9222, verbose: bool = True):
        self.host    = host
        self.port    = port
        self.verbose = verbose
        self._ws     = None
        self._msg_id = 0
        self._lock   = threading.Lock()
        self._connected = False

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {'INFO': '[CDP] ', 'OK': '[CDP+] ', 'ERR': '[CDP!] '}.get(level, '[CDP] ')
        print(f"{prefix}{msg}", flush=True)

    def _next_id(self) -> int:
        with self._lock:
            self._msg_id += 1
            return self._msg_id

    def _get_ws_url(self) -> Optional[str]:
        """Fetch /json from the CDP HTTP endpoint and return a page ws URL."""
        if not _HTTP_OK:
            return None
        try:
            url = f"http://{self.host}:{self.port}/json"
            req = _urllib.Request(url, headers={'Host': f'{self.host}:{self.port}'})
            resp = _urllib.urlopen(req, timeout=3)
            data = json.loads(resp.read().decode())
            # Prefer 'page' type targets
            for t in data:
                if t.get('type') == 'page' and t.get('webSocketDebuggerUrl'):
                    return t['webSocketDebuggerUrl']
            # Fallback: any target with a ws URL
            for t in data:
                if t.get('webSocketDebuggerUrl'):
                    return t['webSocketDebuggerUrl']
        except Exception as e:
            self.log(f"HTTP discovery failed: {e}", 'ERR')
        return None

    def connect(self) -> bool:
        if not _WS_OK:
            self.log("websocket-client not installed. pip install websocket-client", 'ERR')
            return False

        ws_url = self._get_ws_url()
        if not ws_url:
            self.log(f"No CDP targets found at {self.host}:{self.port}", 'ERR')
            return False

        try:
            self._ws = websocket.create_connection(
                ws_url,
                timeout=120,  # large payloads need time
                origin=f"http://{self.host}:{self.port}",
                headers={'Host': f'{self.host}:{self.port}'}
            )
            self._connected = True
            self.log(f"Connected to {ws_url}", 'OK')
            return True
        except Exception as e:
            self.log(f"WebSocket connect failed: {e}", 'ERR')
            return False

    def close(self):
        if self._ws:
            try:
                self._ws.close()
            except Exception:
                pass
        self._connected = False

    def _send(self, method: str, params: dict = None) -> Optional[dict]:
        """Send a CDP command and wait for its response."""
        if not self._connected or not self._ws:
            return None
        msg_id  = self._next_id()
        payload = json.dumps({'id': msg_id, 'method': method, 'params': params or {}})
        try:
            self._ws.send(payload)
            # Read until we get the matching response id
            deadline = time.time() + 120  # 120s for large chunk delivery
            while time.time() < deadline:
                raw = self._ws.recv()
                if not raw:
                    continue
                resp = json.loads(raw)
                if resp.get('id') == msg_id:
                    return resp
        except Exception as e:
            self.log(f"CDP send error ({method}): {e}", 'ERR')
            self._try_reconnect()
        return None

    def _try_reconnect(self, attempts: int = 5, delay: float = 2.0) -> bool:
        """After a renderer crash the CDP WebSocket dies.
        Wait for Electron to respawn the renderer and reconnect."""
        self.log("CDP socket dead — waiting for renderer to respawn...", 'ERR')
        for i in range(attempts):
            time.sleep(delay)
            try:
                ws_url = self._get_ws_url()
                if not ws_url:
                    self.log(f"  Reconnect {i+1}/{attempts} — no target yet", 'ERR')
                    continue
                self._ws = websocket.create_connection(
                    ws_url, timeout=120,
                    origin=f"http://{self._host}:{self._port}",
                    headers={'Host': f"{self._host}:{self._port}"},
                )
                self.log(f"CDP reconnected on attempt {i+1}", 'ERR')
                return True
            except Exception as e2:
                self.log(f"  Reconnect {i+1}/{attempts} failed: {e2}", 'ERR')
        self.log("CDP reconnect failed — renderer did not respawn", 'ERR')
        return False

    def evaluate(self, expression: str, await_promise: bool = False) -> Optional[dict]:
        """
        Run JS in the page context.
        Returns the CDP Runtime.evaluate result dict, or None on error.
        """
        resp = self._send('Runtime.evaluate', {
            'expression':    expression,
            'awaitPromise':  await_promise,
            'returnByValue': True,
            'timeout':       CDP_TIMEOUT_MS,
        })
        if not resp:
            return None
        if 'error' in resp:
            self.log(f"evaluate error: {resp['error']}", 'ERR')
            return None
        return resp.get('result', {})

    def get_inputs(self) -> List[Dict]:
        """
        Discover all visible/hidden input elements in the page DOM.
        Tries standard selectors first, then Monaco-specific selectors.
        Monaco's .inputarea is position:absolute with opacity:0 — invisible
        to getBoundingClientRect size checks, so we skip the size filter for it.
        """
        # Standard selectors — require visible bounding rect
        js_standard = """
        (function() {
            var selectors = %s;
            var results   = [];
            var idx       = 0;
            selectors.forEach(function(sel) {
                try {
                    var els = document.querySelectorAll(sel);
                    els.forEach(function(el) {
                        var r = el.getBoundingClientRect();
                        if (r.width === 0 && r.height === 0) return;
                        results.push({
                            index:     idx++,
                            selector:  sel,
                            tagName:   el.tagName,
                            type:      el.getAttribute('type') || '',
                            id:        el.id || '',
                            name:      el.getAttribute('name') || '',
                            className: el.className || '',
                            placeholder: el.getAttribute('placeholder') || '',
                            monaco:    false,
                            rect: {top: r.top, left: r.left, width: r.width, height: r.height}
                        });
                    });
                } catch(e) {}
            });
            return results;
        })();
        """ % json.dumps(INPUT_SELECTORS)

        # Monaco selectors — skip size check (inputarea is opacity:0 / tiny)
        js_monaco = """
        (function() {
            var selectors = %s;
            var results   = [];
            var idx       = 0;
            selectors.forEach(function(sel) {
                try {
                    var els = document.querySelectorAll(sel);
                    els.forEach(function(el) {
                        results.push({
                            index:     idx++,
                            selector:  sel,
                            tagName:   el.tagName,
                            type:      el.getAttribute('type') || '',
                            id:        el.id || '',
                            name:      el.getAttribute('name') || '',
                            className: el.className || '',
                            placeholder: el.getAttribute('placeholder') || '',
                            monaco:    true,
                            rect: {}
                        });
                    });
                } catch(e) {}
            });
            return results;
        })();
        """ % json.dumps(MONACO_SELECTORS)

        fields = []
        for js, label in [(js_standard, 'standard'), (js_monaco, 'monaco')]:
            result = self.evaluate(js)
            found = []
            if result and isinstance(result.get('value'), list):
                found = result['value']
            elif result and isinstance(result.get('result', {}).get('value'), list):
                found = result['result']['value']
            if found:
                self.log(f"  {label} selectors: {len(found)} input(s) found")
            fields.extend(found)

        # Re-index sequentially
        for i, f in enumerate(fields):
            f['index'] = i

        return fields

    def _cdp_key(self, key: str, code: str, vk: int, modifiers: int = 0):
        """Send a keyDown + keyUp pair via CDP Input.dispatchKeyEvent."""
        self._send('Input.dispatchKeyEvent', {
            'type': 'keyDown', 'key': key, 'code': code,
            'windowsVirtualKeyCode': vk, 'modifiers': modifiers,
        })
        self._send('Input.dispatchKeyEvent', {
            'type': 'keyUp', 'key': key, 'code': code,
            'windowsVirtualKeyCode': vk, 'modifiers': modifiers,
        })

    def click_editor(self) -> bool:
        """
        Click the centre of the Monaco editor pane to give it OS-level focus.
        JS el.focus() alone is not enough — Monaco requires a real mouse event
        to activate its cursor and enable Input.insertText routing.
        """
        result = self.evaluate("""
        (function() {
            var el = document.querySelector('.editor-container')
                  || document.querySelector('.part.editor')
                  || document.querySelector('.monaco-editor');
            if (!el) return null;
            var r = el.getBoundingClientRect();
            return {x: Math.round(r.left + r.width/2),
                    y: Math.round(r.top  + r.height/2)};
        })()
        """)
        if not result or not isinstance(result.get('value'), dict):
            return False
        coords = result['value']
        x, y = coords.get('x', 400), coords.get('y', 300)
        self._send('Input.dispatchMouseEvent', {'type': 'mousePressed',
            'x': x, 'y': y, 'button': 'left', 'clickCount': 1})
        self._send('Input.dispatchMouseEvent', {'type': 'mouseReleased',
            'x': x, 'y': y, 'button': 'left', 'clickCount': 1})
        return True

    def set_monaco_value(self, selector: str, value: str) -> bool:
        """
        Write payload into a Monaco / VS Code editor and save to disk.

        Root cause of previous failures:
          - JS el.focus() does NOT give Monaco OS-level focus
          - Input.insertText only routes to Monaco if it has real mouse-click focus
          - .value assignment is silently ignored by Monaco entirely
          - Without Ctrl+S the content stays in memory, never touches the file

        Correct sequence (confirmed via cdp_inspect.py):
          1. Click the editor pane centre → real OS focus
          2. Ctrl+A → select all existing content
          3. Input.insertText → inject payload (chunked for large payloads)
          4. Ctrl+S → save to disk (caller can override with commit method)
        """
        import time as _time

        # Step 1: click the editor to get real OS-level focus
        clicked = self.click_editor()
        if not clicked:
            # fallback: JS focus on textarea
            self.evaluate("""
                var el = document.querySelector('textarea.ime-text-area')
                      || document.querySelector('textarea');
                if (el) el.focus();
            """)
        _time.sleep(0.15)

        # Step 2: Ctrl+A — select all existing editor content
        self._cdp_key('a', 'KeyA', 65, modifiers=2)  # 2 = Ctrl
        _time.sleep(0.05)

        # Step 3: Input.insertText — only path Monaco listens to
        # Chunk at 512KB to stay well within CDP 32MB message limit
        CHUNK = 64 * 1024   # 64KB per chunk — avoids CDP send timeouts
        chunks = [value[i:i+CHUNK] for i in range(0, len(value), CHUNK)]
        for chunk in chunks:
            resp = self._send('Input.insertText', {'text': chunk})
            if not resp or 'error' in resp:
                self.log(f"Input.insertText chunk failed: {resp}", 'ERR')
                return False
        _time.sleep(0.05)

        # Step 4: Ctrl+S — save to disk
        # This is what actually writes a.py — without it the payload
        # lives only in the editor buffer and never touches the file
        self._cdp_key('s', 'KeyS', 83, modifiers=2)  # 2 = Ctrl
        _time.sleep(0.1)

        return True

    def set_value(self, index: int, selector: str, value: str) -> bool:
        """
        Set the value of an input field and fire input + change events.
        Uses the element index within the selector's NodeList.
        """
        # Escape the value for safe embedding in JS string
        escaped = json.dumps(value)   # produces a valid JS string literal

        js = """
        (function() {
            var sel  = %s;
            var idx  = %d;
            var val  = %s;
            var el   = document.querySelectorAll(sel)[idx];
            if (!el) return false;
            try {
                // Handle React controlled inputs via nativeInputValueSetter
                var nativeSetter = Object.getOwnPropertyDescriptor(
                    el.tagName === 'TEXTAREA'
                        ? window.HTMLTextAreaElement.prototype
                        : window.HTMLInputElement.prototype,
                    'value'
                );
                if (nativeSetter && nativeSetter.set) {
                    nativeSetter.set.call(el, val);
                } else {
                    el.value = val;
                }
            } catch(e) {
                el.value = val;
            }
            el.dispatchEvent(new Event('input',  {bubbles: true}));
            el.dispatchEvent(new Event('change', {bubbles: true}));
            return true;
        })();
        """ % (json.dumps(selector), index, escaped)

        result = self.evaluate(js)
        return bool(result and result.get('value') is True)

    def set_contenteditable(self, index: int, value: str) -> bool:
        """Set textContent of a contenteditable element."""
        escaped = json.dumps(value)
        js = """
        (function() {
            var els = document.querySelectorAll("[contenteditable='true']");
            var el  = els[%d];
            if (!el) return false;
            el.textContent = %s;
            el.dispatchEvent(new InputEvent('input',  {bubbles: true}));
            el.dispatchEvent(new Event('change',       {bubbles: true}));
            return true;
        })();
        """ % (index, escaped)
        result = self.evaluate(js)
        return bool(result and result.get('value') is True)

    def focus_element(self, index: int, selector: str) -> bool:
        """Focus an element by selector + index."""
        js = """
        (function() {
            var el = document.querySelectorAll(%s)[%d];
            if (el) { el.focus(); return true; }
            return false;
        })();
        """ % (json.dumps(selector), index)
        result = self.evaluate(js)
        return bool(result and result.get('value') is True)

    def dispatch_key(self, key: str = 'Enter') -> bool:
        """
        Dispatch a KeyboardEvent on the currently focused element.
        key: 'Enter', 'Tab', etc.
        """
        key_codes = {'Enter': 13, 'Tab': 9, 'Escape': 27}
        code      = key_codes.get(key, 0)
        js = """
        (function() {
            var el = document.activeElement;
            if (!el) return false;
            ['keydown','keypress','keyup'].forEach(function(t) {
                el.dispatchEvent(new KeyboardEvent(t, {
                    key: %s, keyCode: %d, which: %d, bubbles: true
                }));
            });
            return true;
        })();
        """ % (json.dumps(key), code, code)
        result = self.evaluate(js)
        return bool(result and result.get('value') is True)

    def submit_form(self, index: int, selector: str) -> bool:
        """Find and submit the closest form ancestor of an input."""
        js = """
        (function() {
            var el   = document.querySelectorAll(%s)[%d];
            if (!el) return false;
            var form = el.closest('form');
            if (form) { form.submit(); return true; }
            return false;
        })();
        """ % (json.dumps(selector), index)
        result = self.evaluate(js)
        return bool(result and result.get('value') is True)

    def click_submit_button(self) -> bool:
        """Click the first visible submit button on the page."""
        js = """
        (function() {
            var btns = [
                ...document.querySelectorAll('button[type="submit"], input[type="submit"]'),
                ...document.querySelectorAll('button')
            ];
            for (var b of btns) {
                var r = b.getBoundingClientRect();
                if (r.width > 0 && r.height > 0) { b.click(); return true; }
            }
            return false;
        })();
        """
        result = self.evaluate(js)
        return bool(result and result.get('value') is True)


# ══════════════════════════════════════════════════════════════════════════════
# ELECTRON CRASHER
# ══════════════════════════════════════════════════════════════════════════════

class ElectronCrasher:
    """
    Electron-aware payload delivery engine.
    Public interface mirrors crasher.Crasher so fuzzer.py can call it
    without modification.

    Delivery strategy selection (auto):
      CDP available  → DOM injection via Chrome DevTools Protocol
      CDP unavailable → UIA accessibility tree (pywinauto uia backend)
      UIA unavailable → SendInput / coordinate clicks (brute force)
    """

    def __init__(
        self,
        window_title:  str,
        cdp_port:      int  = None,   # None = auto-scan
        cdp_host:      str  = '127.0.0.1',
        bypass_limits: bool = False,
        session_id:    str  = None,
        verbose:       bool = True,
        exact_match:   bool = False,
    ):
        self.window_title  = window_title
        self.cdp_port      = cdp_port
        self.cdp_host      = cdp_host
        self.bypass_limits = bypass_limits
        self.session_id    = session_id or datetime.now().strftime('%Y%m%d_%H%M%S')
        self.verbose       = verbose
        self.exact_match   = exact_match

        # Runtime state
        self.hwnd:      Optional[int]       = None
        self.pid:       Optional[int]       = None
        self.framework: str                 = 'electron'
        self.backend:   str                 = 'cdp'    # cdp | uia | sendinput
        self.cdp:       Optional[CDPClient] = None
        self.app        = None    # pywinauto Application (UIA fallback)
        self.window     = None    # pywinauto window (UIA fallback)

        # Pinned fields — set via load_fields() to override auto-discovery
        self.pinned_fields: Optional[List[Dict]] = None

        # Delivery log — mirrors crasher.Crasher
        self.delivery_log: List[Dict] = []

    # ── logging ──────────────────────────────────────────────────────────────

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO':    '[ELC] ',
            'OK':      '[ELC+] ',
            'WARN':    '[ELC!] ',
            'ERROR':   '[ELC✗] ',
            'DELIVER': '[ELC>>]',
        }.get(level, '[ELC] ')
        print(f"{prefix}{msg}", flush=True)

    # ── window discovery ──────────────────────────────────────────────────────

    def find_window(self) -> bool:
        """Find the target Electron window by title."""
        self.log(f"Looking for window: '{self.window_title}'")
        exact = []
        partial = []

        def cb(hwnd, _):
            try:
                if not win32gui.IsWindowVisible(hwnd):
                    return
                title = win32gui.GetWindowText(hwnd)
                if not title:
                    return
                if self.window_title.lower() == title.lower():
                    exact.append(hwnd)
                elif self.window_title.lower() in title.lower():
                    partial.append(hwnd)
            except Exception:
                pass

        win32gui.EnumWindows(cb, None)
        candidates = exact or ([] if self.exact_match else partial)

        if not candidates:
            self.log(f"Window '{self.window_title}' not found", 'ERROR')
            return False

        self.hwnd = candidates[0]
        try:
            _, self.pid = win32process.GetWindowThreadProcessId(self.hwnd)
        except Exception as e:
            self.log(f"Could not get PID: {e}", 'ERROR')
            return False

        title = win32gui.GetWindowText(self.hwnd)
        self.log(f"Found: '{title}' hwnd={hex(self.hwnd)} pid={self.pid}", 'OK')
        return True

    # ── CDP setup ─────────────────────────────────────────────────────────────

    def _setup_cdp(self) -> bool:
        """
        Attempt to establish a CDP connection.
        1. Check cmdline for --remote-debugging-port
        2. Scan common ports
        3. Try to relaunch with debug flag (best-effort)
        """
        if not _WS_OK:
            self.log("websocket-client not available — CDP disabled", 'WARN')
            return False

        # 1. Port from cmdline
        port = self.cdp_port or find_cdp_port_from_cmdline(self.pid)

        # 2. Scan
        if not port:
            self.log("Scanning for open CDP ports...", 'INFO')
            found = scan_cdp_ports(self.cdp_host)
            if found:
                port = found[0]
                self.log(f"CDP port found: {port}", 'OK')
            else:
                self.log(
                    "No CDP port found. Launch app with: "
                    "--remote-debugging-port=9222 "
                    "or pass --cdp-port N",
                    'WARN'
                )
                return False

        self.cdp = CDPClient(host=self.cdp_host, port=port, verbose=self.verbose)
        if self.cdp.connect():
            self.backend = 'cdp'
            return True

        self.cdp = None
        return False

    def _setup_uia(self) -> bool:
        """Fallback: connect via pywinauto UIA backend."""
        if not _PYWINAUTO_OK:
            self.log("pywinauto not available — UIA disabled", 'WARN')
            return False
        try:
            self.app    = Application(backend='uia').connect(handle=self.hwnd, timeout=5)
            self.window = self.app.window(handle=self.hwnd)
            self.backend = 'uia'
            self.log("Connected via UIA backend", 'OK')
            return True
        except Exception as e:
            self.log(f"UIA connect failed: {e}", 'WARN')
            return False

    # ── public connect ────────────────────────────────────────────────────────

    def connect(self) -> bool:
        """
        Full connection sequence:
          find window → try CDP → try UIA → fall back to SendInput.
        Returns True if any delivery path is available.
        """
        if not self.find_window():
            return False

        if not is_electron_process(self.pid):
            self.log(
                "Warning: target may not be an Electron app. Continuing anyway.",
                'WARN'
            )

        # Try CDP first
        if self._setup_cdp():
            self.log(f"Delivery path: CDP (best)", 'OK')
            return True

        # Try UIA
        if self._setup_uia():
            self.log("Delivery path: UIA (good, CDP unavailable)", 'OK')
            return True

        # Fallback — SendInput only (limited)
        self.backend = 'sendinput'
        self.log(
            "Delivery path: SendInput (limited — no DOM access). "
            "Recommend launching app with --remote-debugging-port=9222",
            'WARN'
        )
        return True

    # ── input discovery ───────────────────────────────────────────────────────

    def load_fields(self, path: str) -> bool:
        """
        Load manually-picked fields from field_picker.py output.
        When pinned_fields is set, find_all_inputs() returns these
        instead of running auto-discovery.
        """
        try:
            import json as _json
            with open(path, 'r', encoding='utf-8') as f:
                data = _json.load(f)
            fields = data.get('fields', [])
            if not fields:
                self.log(f"No fields found in {path}", 'WARN')
                return False
            self.pinned_fields = fields
            self.log(f"Loaded {len(fields)} pinned field(s) from {path}", 'OK')
            for i, f in enumerate(fields):
                self.log(f"  [{i+1}] {f.get('tagName','?')} selector={f.get('selector','?')} monaco={f.get('monaco',False)}")
            return True
        except Exception as e:
            self.log(f"Failed to load fields from {path}: {e}", 'ERROR')
            return False

    def find_all_inputs(self) -> List[Dict]:
        """
        Discover input fields using the best available method.
        Returns list of field dicts compatible with deliver_to_field().

        Priority:
          1. pinned_fields (from field_picker.py) — exact fields chosen by user
          2. CDP auto-discovery
          3. UIA auto-discovery
          4. SendInput synthetic field
        """
        if self.pinned_fields is not None:
            self.log(f"Using {len(self.pinned_fields)} pinned field(s) from field_picker", 'OK')
            return list(self.pinned_fields)

        if self.backend == 'cdp':
            fields = self._find_inputs_cdp()
            # If CDP finds nothing, prompt for interactive pick
            if not fields:
                self.log("CDP found 0 fields — run field_picker.py to manually select fields", 'WARN')
                self.log("  python field_picker.py --port 9222 --save fields.json", 'WARN')
                self.log("  Then re-run with: --fields fields.json", 'WARN')
            return fields
        elif self.backend == 'uia':
            return self._find_inputs_uia()
        else:
            return self._find_inputs_sendinput()

    def _find_inputs_cdp(self) -> List[Dict]:
        self.log("Discovering inputs via CDP DOM query...")
        raw = self.cdp.get_inputs()
        if not raw:
            self.log("No inputs found in DOM", 'WARN')
            return []

        # Monaco class names that should use CDP Input.insertText write path
        MONACO_CLASSES = {'ime-text-area', 'inputarea'}

        fields = []
        for item in raw:
            idx      = item.get('index', len(fields))
            selector = item.get('selector', 'input')
            tag      = item.get('tagName', 'INPUT').upper()
            itype    = item.get('type', '')
            fid      = item.get('id') or item.get('name') or f"input_{idx+1}"
            ce       = tag == 'DIV' or '[contenteditable' in selector
            raw_cls  = item.get('className', '') or ''

            # Tag as monaco if selector or class name matches known Monaco patterns
            is_monaco = (
                item.get('monaco', False) or
                any(m in selector for m in ('ime-text-area', 'inputarea', 'monaco-editor')) or
                any(m in raw_cls  for m in MONACO_CLASSES)
            )

            fields.append({
                'index':           idx,
                'selector':        selector,
                'class':           f"{tag}[{itype}]" if itype else tag,
                'class_lower':     tag.lower(),
                'id':              fid,
                'field_limit':     0,
                'contenteditable': ce,
                'monaco':          is_monaco,
                'backend':         'cdp',
                'raw':             item,
            })
            flag = " [MONACO]" if is_monaco else ""
            self.log(f"  [{idx+1}] {tag} type={itype} id={fid}{flag}")

        self.log(f"Found {len(fields)} input(s) via CDP", 'OK')
        return fields

    def _find_inputs_uia(self) -> List[Dict]:
        self.log("Discovering inputs via UIA tree...")
        fields = []
        if not self.window:
            return fields
        try:
            for c in self.window.descendants():
                try:
                    cls = c.class_name().lower()
                    if not any(k in cls for k in ('edit', 'text', 'input', 'combo')):
                        continue
                    if not c.is_enabled():
                        continue
                    r = c.rectangle()
                    if r.width() <= 0 or r.height() <= 0:
                        continue
                    aid = c.automation_id() or f"uia_input_{len(fields)+1}"
                    fields.append({
                        'index':       len(fields),
                        'selector':    None,
                        'class':       c.class_name(),
                        'class_lower': cls,
                        'id':          aid,
                        'field_limit': 0,
                        'contenteditable': False,
                        'backend':     'uia',
                        'control':     c,
                    })
                    self.log(f"  [{len(fields)}] {c.class_name()} id={aid}")
                except Exception:
                    continue
        except Exception as e:
            self.log(f"UIA scan failed: {e}", 'ERROR')

        self.log(f"Found {len(fields)} input(s) via UIA", 'OK')
        return fields

    def _find_inputs_sendinput(self) -> List[Dict]:
        """
        SendInput mode: no DOM access.
        Return a single synthetic 'focused element' field.
        The caller will bring the window to front and trust the user
        has focused the right element, or we Tab through fields.
        """
        self.log(
            "SendInput mode: returning synthetic focused-element field. "
            "Tab-commit recommended (--commit tab).",
            'WARN'
        )
        return [{
            'index':           0,
            'selector':        None,
            'class':           'FocusedElement',
            'class_lower':     'focusedelement',
            'id':              'focused_element',
            'field_limit':     0,
            'contenteditable': False,
            'backend':         'sendinput',
            'control':         None,
        }]

    # ── payload write methods ─────────────────────────────────────────────────

    def _write_cdp(self, field: Dict, payload: str) -> Tuple[bool, str]:
        """
        Inject payload into a DOM input via CDP.

        Routing:
          Monaco textarea  → set_monaco_value (click + Ctrl+A + Input.insertText + Ctrl+S)
          contenteditable  → click + Ctrl+A + Input.insertText
          standard input   → set_value (JS nativeInputValueSetter + input event)
        """
        selector = field['selector']
        index    = field['index']
        ce       = field.get('contenteditable', False)
        monaco   = field.get('monaco', False)

        try:
            if monaco:
                # Force VS Code window to foreground BEFORE CDP injection.
                # Input.insertText routes to the OS-foreground window — if CMD
                # has focus the text goes nowhere. SetForegroundWindow fixes this.
                try:
                    win32gui.ShowWindow(self.hwnd, win32con.SW_RESTORE)
                    win32gui.SetForegroundWindow(self.hwnd)
                    time.sleep(0.2)
                except Exception:
                    pass
                # Monaco path — handles click-focus, select-all, insert, save internally
                ok = self.cdp.set_monaco_value(selector, payload)
                return (True, 'cdp_monaco') if ok else (False, 'cdp_monaco_failed')

            elif ce:
                # contenteditable DIV — click to focus, Ctrl+A, Input.insertText
                click_js = """
                (function() {
                    var els = document.querySelectorAll("[contenteditable='true']");
                    var el  = els[%d];
                    if (!el) return null;
                    el.focus();
                    var r = el.getBoundingClientRect();
                    return {x: Math.round(r.left + r.width/2),
                            y: Math.round(r.top  + r.height/2)};
                })()
                """ % index
                res    = self.cdp.evaluate(click_js)
                coords = res.get('value') if res else None
                if isinstance(coords, dict):
                    self.cdp._send('Input.dispatchMouseEvent', {
                        'type': 'mousePressed', 'button': 'left',
                        'x': coords['x'], 'y': coords['y'], 'clickCount': 1
                    })
                    self.cdp._send('Input.dispatchMouseEvent', {
                        'type': 'mouseReleased', 'button': 'left',
                        'x': coords['x'], 'y': coords['y'], 'clickCount': 1
                    })
                time.sleep(FOCUS_DELAY)
                self.cdp._cdp_key('a', 'KeyA', 65, modifiers=2)
                time.sleep(0.05)
                CHUNK = 64 * 1024  # 64KB — avoids CDP send timeouts
                for chunk in [payload[i:i+CHUNK] for i in range(0, len(payload), CHUNK)]:
                    resp = self.cdp._send('Input.insertText', {'text': chunk})
                    if not resp or 'error' in resp:
                        return False, 'cdp_ce_inserttext_failed'
                return True, 'cdp_ce_inserttext'

            else:
                # Standard input — JS nativeInputValueSetter
                self.cdp.focus_element(index, selector)
                time.sleep(FOCUS_DELAY)
                ok = self.cdp.set_value(index, selector, payload)
                return (ok, 'cdp_dom') if ok else (False, 'cdp_dom_failed')

        except Exception as e:
            return False, f'cdp_error:{e}'


    def _write_uia(self, field: Dict, payload: str) -> Tuple[bool, str]:
        """Write via pywinauto UIA ValuePattern."""
        ctrl = field.get('control')
        if not ctrl:
            return False, 'no_control'
        try:
            ctrl.set_focus()
            time.sleep(FOCUS_DELAY)
            ctrl.set_value(str(payload))
            time.sleep(FOCUS_DELAY)
            return True, 'uia_value'
        except Exception as e:
            return False, f'uia_error:{e}'

    def _write_sendinput(self, field: Dict, payload: str) -> Tuple[bool, str]:
        """
        Bring window to front and use clipboard paste + type_keys.
        Works on the currently focused element.
        """
        try:
            win32gui.ShowWindow(self.hwnd, win32con.SW_RESTORE)
            win32gui.SetForegroundWindow(self.hwnd)
            time.sleep(FOCUS_DELAY)

            # Use clipboard for large payloads
            import win32clipboard as wcb
            wcb.OpenClipboard()
            try:
                wcb.EmptyClipboard()
                wcb.SetClipboardText(str(payload))
            finally:
                wcb.CloseClipboard()

            # Ctrl+A to select all, Ctrl+V to paste
            import win32com.client
            shell = win32com.client.Dispatch("WScript.Shell")
            shell.AppActivate(self.window_title)
            time.sleep(FOCUS_DELAY)
            shell.SendKeys("^a")
            time.sleep(0.05)
            shell.SendKeys("^v")
            time.sleep(FOCUS_DELAY)

            try:
                wcb.OpenClipboard()
                wcb.EmptyClipboard()
                wcb.CloseClipboard()
            except Exception:
                pass

            return True, 'sendinput_clipboard'
        except Exception as e:
            return False, f'sendinput_error:{e}'

    # ── commit ────────────────────────────────────────────────────────────────

    def _commit(self, field: Dict, method: str):
        """
        Fire commit action after payload delivery.
        Monaco fields: Ctrl+S is already sent inside set_monaco_value.
        Enter on a Monaco field would create a newline, not submit — skip it.
        contenteditable DIV fields use Ctrl+S or blur only.
        """
        if method == 'none':
            return

        is_monaco = field.get('monaco', False)
        is_ce     = field.get('contenteditable', False)

        if self.backend == 'cdp' and self.cdp:
            if is_monaco:
                # Save already issued in set_monaco_value via Ctrl+S.
                # Enter would just add a newline to the editor — skip.
                self.log(f"  Commit: skipped for Monaco field (Ctrl+S already sent)")
                return
            elif is_ce:
                # contenteditable: blur to trigger any change handlers
                self.cdp.evaluate(
                    "if(document.activeElement) document.activeElement.blur();"
                )
                time.sleep(COMMIT_DELAY)
            elif method == 'enter':
                self.cdp.dispatch_key('Enter')
                time.sleep(COMMIT_DELAY)
            elif method == 'tab':
                self.cdp.dispatch_key('Tab')
                time.sleep(COMMIT_DELAY)
            elif method == 'submit':
                sel = field.get('selector', 'input')
                idx = field.get('index', 0)
                if not self.cdp.submit_form(idx, sel):
                    self.cdp.click_submit_button()
                time.sleep(COMMIT_DELAY)
            elif method == 'blur':
                self.cdp.evaluate(
                    "if(document.activeElement) document.activeElement.blur();"
                )
                time.sleep(COMMIT_DELAY)
            self.log(f"  Commit: {method} (CDP)")

        elif self.backend == 'uia':
            ctrl = field.get('control')
            key_map = {'enter': '{ENTER}', 'tab': '{TAB}', 'blur': '{TAB}+{TAB}'}
            k = key_map.get(method)
            if k and ctrl:
                try:
                    ctrl.set_focus()
                    time.sleep(COMMIT_DELAY)
                    ctrl.type_keys(k, pause=0.05)
                    time.sleep(COMMIT_DELAY)
                    self.log(f"  Commit: {method} (UIA)")
                except Exception:
                    pass

        else:
            # SendInput fallback
            try:
                import win32com.client
                shell = win32com.client.Dispatch("WScript.Shell")
                key_map = {'enter': '~', 'tab': '{TAB}', 'blur': '{TAB}'}
                k = key_map.get(method, '')
                if k:
                    shell.SendKeys(k)
                    time.sleep(COMMIT_DELAY)
                    self.log(f"  Commit: {method} (SendInput)")
            except Exception:
                pass

    # ── single field delivery ─────────────────────────────────────────────────

    def deliver_to_field(
        self,
        field:         Dict,
        payload:       str,
        payload_id:    str,
        commit_method: str = 'none',
    ) -> Dict:
        """
        Deliver payload to one field.
        Returns a delivery record (same schema as crasher.Crasher).
        """
        fid = field['id']
        record = {
            'payload_id':    payload_id,
            'field_id':      fid,
            'field_index':   field.get('index'),
            'field_name':    field.get('raw', {}).get('name') or fid,
            'field_class':   field['class'],
            'field_limit':   field['field_limit'],
            'field_selector': field.get('selector'),
            'payload_size':  len(payload),
            'commit_method': commit_method,
            'method':        None,
            'success':       False,
            'error':         None,
            'duration_ms':   0,
            'timestamp':     ts(),
            'process_alive': True,
            'backend':       self.backend,
        }

        self.log(
            f"  Delivering to [{fid}] ({field['class']}) "
            f"— {len(payload):,} chars via {self.backend}",
            'DELIVER'
        )

        if not process_alive(self.pid):
            record['success']       = False
            record['error']         = 'process_dead_before_delivery'
            record['process_alive'] = False
            return record

        t0 = time.time()

        if self.backend == 'cdp':
            ok, method = self._write_cdp(field, payload)
        elif self.backend == 'uia':
            ok, method = self._write_uia(field, payload)
        else:
            ok, method = self._write_sendinput(field, payload)

        record['duration_ms'] = int((time.time() - t0) * 1000)
        record['method']      = method
        record['success']     = ok

        if ok:
            self.log(f"  Written via {method} in {record['duration_ms']}ms", 'OK')
            self._commit(field, commit_method)
        else:
            record['error'] = method
            self.log(f"  Write failed: {method}", 'ERROR')

        time.sleep(SETTLE_DELAY)
        record['process_alive'] = process_alive(self.pid)
        if not record['process_alive']:
            self.log(f"  Renderer/process died after [{fid}]", 'WARN')

        return record

    # ── full payload run ──────────────────────────────────────────────────────

    def run_payload(
        self,
        payload:       str,
        payload_id:    str,
        payload_type:  str = '',
        commit_method: str = 'none',
    ) -> Dict:
        """
        Deliver one payload to ALL discovered inputs.
        Returns run record (same schema as crasher.Crasher).
        """
        fields  = self.find_all_inputs()
        run_rec = {
            'session_id':      self.session_id,
            'payload_id':      payload_id,
            'payload_type':    payload_type,
            'payload_size':    len(payload),
            'commit_method':   commit_method,
            'payload_preview': repr(payload[:80]),
            'timestamp':       ts(),
            'fields_found':    len(fields),
            'deliveries':      [],
            'any_crashed':     False,
            'backend':         self.backend,
        }

        if not fields:
            self.log("No input fields found — skipping payload", 'WARN')
            return run_rec

        self.log(
            f"Payload [{payload_id}] ({payload_type}) "
            f"— {len(payload):,} chars → {len(fields)} field(s)"
        )

        for field in fields:
            if not process_alive(self.pid):
                self.log("Process died — stopping delivery", 'WARN')
                run_rec['any_crashed'] = True
                break

            delivery = self.deliver_to_field(field, payload, payload_id, commit_method)
            run_rec['deliveries'].append(delivery)

            if not delivery['process_alive']:
                run_rec['any_crashed'] = True
                self.log(f"Crash after field [{field['id']}]", 'WARN')
                break

            time.sleep(0.2)

        self.delivery_log.append(run_rec)
        return run_rec

    # ── Excel runner ──────────────────────────────────────────────────────────

    def run_excel(
        self,
        path:          str,
        expand:        bool = True,
        commit_method: str  = 'none',
    ):
        """Load payloads from Excel and deliver each one (legacy mode)."""
        if not _PANDAS_OK:
            self.log("pandas not installed. pip install pandas openpyxl", 'ERROR')
            return
        if not os.path.exists(path):
            self.log(f"Excel file not found: {path}", 'ERROR')
            return

        try:
            df = pd.read_excel(path)
        except Exception as e:
            self.log(f"Failed to read Excel: {e}", 'ERROR')
            return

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

        for ridx, row in df.iterrows():
            if not process_alive(self.pid):
                self.log("Process dead — stopping Excel run", 'WARN')
                break

            payload = str(row[payload_col]) if pd.notna(row[payload_col]) else ''
            if expand:
                payload = expand_escapes(payload)
            pid_str = str(row[id_col]) if id_col and pd.notna(row[id_col]) else f"Row_{ridx+1}"
            ptype   = str(row[type_col]) if type_col and pd.notna(row[type_col]) else 'Unknown'

            self.run_payload(payload, pid_str, ptype, commit_method)
            time.sleep(0.5)

    # ── multiply mode ─────────────────────────────────────────────────────────

    def run_multiply(
        self,
        base_payload:  str,
        payload_id:    str,
        payload_type:  str  = '',
        commit_method: str  = 'none',
        multipliers:   List[int] = None,
    ):
        """Binary-search amplification — identical interface to crasher.Crasher."""
        if multipliers is None:
            multipliers = [1, 2, 4, 8, 16, 32, 64]

        self.log(
            f"--multiply: '{payload_id}' base={len(base_payload)} chars "
            f"steps={multipliers} commit={commit_method}"
        )

        crash_at = None
        for mult in multipliers:
            amplified = base_payload * mult
            amp_id    = f"{payload_id}_x{mult}"
            self.log(f"Round x{mult}: {len(amplified):,} chars ({len(amplified)//1024}KB)")

            if not process_alive(self.pid):
                self.log("Process already dead — stopping", 'WARN')
                break

            rec = self.run_payload(amplified, amp_id, payload_type, commit_method)

            if rec['any_crashed'] or not process_alive(self.pid):
                crash_at = mult
                self.log(
                    f"CRASH at x{mult} "
                    f"({len(amplified):,} chars = {len(amplified)//1024}KB)",
                    'WARN'
                )
                break

            time.sleep(1.0)

        if crash_at:
            self.log(
                f"Crash threshold: x{crash_at} "
                f"({len(base_payload) * crash_at:,} chars = "
                f"{len(base_payload) * crash_at // 1024}KB)",
                'OK'
            )
        else:
            self.log(
                f"No crash up to x{multipliers[-1]} "
                f"({len(base_payload)*multipliers[-1]//1024}KB)",
                'OK'
            )

        return crash_at

    # ── save log ──────────────────────────────────────────────────────────────

    def save_log(self, path: str = None):
        if not path:
            path = f"crash_session_{self.session_id}.json"
        out = {
            'session_id':  self.session_id,
            'app':         self.window_title,
            'framework':   'electron',
            'backend':     self.backend,
            'pid':         self.pid,
            'timestamp':   ts(),
            'total_runs':  len(self.delivery_log),
            'runs':        self.delivery_log,
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(out, f, indent=2, ensure_ascii=False)
        self.log(f"Delivery log saved: {path}", 'OK')
        return path

    def __del__(self):
        if self.cdp:
            try:
                self.cdp.close()
            except Exception:
                pass


# ══════════════════════════════════════════════════════════════════════════════
# AUTO-DETECT HELPER  (called by fuzzer.py dispatcher)
# ══════════════════════════════════════════════════════════════════════════════

def detect_and_build(
    window_title:  str,
    session_id:    str,
    cdp_port:      int  = None,
    bypass_limits: bool = False,
    verbose:       bool = True,
) -> Optional['ElectronCrasher']:
    """
    Called by fuzzer.py's framework dispatcher.
    Finds the window, checks if it's Electron, and returns a ready
    ElectronCrasher — or None if the target isn't Electron.
    """
    # Find window to get PID
    pid = None
    def cb(hwnd, _):
        nonlocal pid
        try:
            if win32gui.IsWindowVisible(hwnd):
                t = win32gui.GetWindowText(hwnd)
                if t and window_title.lower() in t.lower():
                    _, p = win32process.GetWindowThreadProcessId(hwnd)
                    pid = p
        except Exception:
            pass
    win32gui.EnumWindows(cb, None)

    if not pid:
        return None

    if not is_electron_process(pid):
        return None

    ec = ElectronCrasher(
        window_title  = window_title,
        cdp_port      = cdp_port,
        bypass_limits = bypass_limits,
        session_id    = session_id,
        verbose       = verbose,
    )
    return ec if ec.connect() else None


# ══════════════════════════════════════════════════════════════════════════════
# CLI (standalone mode)
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description='electron_crasher.py — Electron Payload Delivery Engine',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python electron_crasher.py \"MyApp\" --data \"AAAA\"\n"
            "  python electron_crasher.py \"MyApp\" --excel payloads.xlsx --commit enter\n"
            "  python electron_crasher.py \"MyApp\" --cdp-port 9222 --data \"<script>alert(1)</script>\"\n"
            "  python electron_crasher.py \"MyApp\" --data \"A\" --multiply\n"
            "\nLaunch your Electron app with remote debugging enabled:\n"
            "  your-app.exe --remote-debugging-port=9222\n"
        ),
    )

    parser.add_argument('window_title',   help='Target window title (partial match)')
    parser.add_argument('--data',         default=None, help='Single payload string')
    parser.add_argument('--excel',        default=None, help='Excel file with payloads')
    parser.add_argument('--cdp-port',     type=int, default=None,
                        help='CDP remote debugging port (default: auto-scan)')
    parser.add_argument('--commit',
                        choices=['enter', 'tab', 'blur', 'submit', 'none'],
                        default='none',
                        help='Commit action after delivery (default: none)')
    parser.add_argument('--multiply',     action='store_true',
                        help='Amplify --data at 1x,2x,4x... until crash')
    parser.add_argument('--steps',        nargs='+', type=int,
                        default=[1, 2, 4, 8, 16, 32, 64],
                        help='Multiplier steps for --multiply')
    parser.add_argument('--bypass-limits', action='store_true',
                        help='Lift Win32 EM limits (for UIA/SendInput fallback)')
    parser.add_argument('--session-id',   default=None, help='Session ID')
    parser.add_argument('--fields',        default=None,
                        help='JSON file from field_picker.py — skip auto-discovery')
    parser.add_argument('--no-expand',    action='store_true',
                        help='Do not expand \\xHH escape sequences')
    parser.add_argument('--exact-match',  action='store_true',
                        help='Require exact window title match')
    parser.add_argument('--quiet',        action='store_true', help='Suppress output')

    args = parser.parse_args()
    session_id = args.session_id or datetime.now().strftime('%Y%m%d_%H%M%S')

    crasher = ElectronCrasher(
        window_title  = args.window_title,
        cdp_port      = args.cdp_port,
        bypass_limits = args.bypass_limits,
        session_id    = session_id,
        verbose       = not args.quiet,
        exact_match   = args.exact_match,
    )

    if not crasher.connect():
        sys.exit(1)

    if args.fields:
        if not crasher.load_fields(args.fields):
            print(f"[!] Could not load fields from {args.fields}")
            sys.exit(1)

    # Write session file (compatible with monitor.py)
    session_file = f"session_{session_id}.json"
    with open(session_file, 'w') as f:
        json.dump({
            'session_id': session_id,
            'pid':        crasher.pid,
            'app':        args.window_title,
            'started':    ts(),
            'framework':  'electron',
            'backend':    crasher.backend,
        }, f, indent=2)
    print(f"[ ] Session file: {session_file}  (pass --session-id {session_id} to monitor.py)")

    if args.excel:
        crasher.run_excel(args.excel, expand=not args.no_expand, commit_method=args.commit)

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
        inputs = crasher.find_all_inputs()
        if inputs:
            print(f"\nTIP: Run with a payload:")
            print(f'  python electron_crasher.py "{args.window_title}" --data "YourPayload" --commit enter')
            print(f'  python electron_crasher.py "{args.window_title}" --excel payloads.xlsx --commit enter')
        sys.exit(0)

    crasher.save_log()


if __name__ == '__main__':
    main()
