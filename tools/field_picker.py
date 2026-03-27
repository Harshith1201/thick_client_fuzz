"""
field_picker.py — Interactive Field Picker (Click-to-Target Fallback)
======================================================================
When automatic DOM/UIA field detection finds nothing, this tool lets you:
  1. Click any input field in a running Electron app
  2. The script detects which element has focus via CDP
  3. Saves the field descriptor for use by the fuzzer

Usage:
  python field_picker.py --port 9222
  python field_picker.py --port 9222 --save fields.json
  python field_picker.py --port 9222 --count 3   (pick 3 fields)

Then pass to fuzzer:
  python fuzzer.py "App" --framework electron --cdp-port 9222
                   --fields fields.json --payloads payloads.py
"""

import sys
import os
import json
import time
import argparse
from datetime import datetime
from typing import Optional, List, Dict

try:
    import websocket
except ImportError:
    sys.exit("pip install websocket-client")

try:
    import urllib.request as _urllib
except ImportError:
    pass

try:
    import win32gui
    import win32con
    import win32api
    _WIN32_OK = True
except ImportError:
    _WIN32_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# CDP HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def get_ws_url(host: str, port: int) -> Optional[str]:
    try:
        req  = _urllib.Request(
            f"http://{host}:{port}/json",
            headers={'Host': f"{host}:{port}"}
        )
        data = json.loads(_urllib.urlopen(req, timeout=5).read().decode())
        for t in data:
            if t.get('type') == 'page' and t.get('webSocketDebuggerUrl'):
                return t['webSocketDebuggerUrl']
        for t in data:
            if t.get('webSocketDebuggerUrl'):
                return t['webSocketDebuggerUrl']
    except Exception:
        pass
    return None


class CDPSession:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self._ws  = None
        self._mid = 0

    def connect(self) -> bool:
        ws_url = get_ws_url(self.host, self.port)
        if not ws_url:
            return False
        try:
            self._ws = websocket.create_connection(
                ws_url, timeout=10,
                origin=f"http://{self.host}:{self.port}",
                headers={'Host': f"{self.host}:{self.port}"}
            )
            return True
        except Exception as e:
            print(f"[!] CDP connect failed: {e}")
            return False

    def evaluate(self, js: str):
        self._mid += 1
        mid = self._mid
        self._ws.send(json.dumps({
            'id': mid, 'method': 'Runtime.evaluate',
            'params': {'expression': js, 'returnByValue': True, 'awaitPromise': False}
        }))
        deadline = time.time() + 10
        while time.time() < deadline:
            raw  = self._ws.recv()
            resp = json.loads(raw)
            if resp.get('id') == mid:
                return resp.get('result', {}).get('result', {}).get('value')
        return None

    def close(self):
        if self._ws:
            try:
                self._ws.close()
            except Exception:
                pass


# ══════════════════════════════════════════════════════════════════════════════
# FIELD PICKER
# ══════════════════════════════════════════════════════════════════════════════

# JS to capture the currently focused element's descriptor
CAPTURE_FOCUS_JS = """
(function() {
    var el = document.activeElement;
    if (!el || el === document.body) return null;

    var r = el.getBoundingClientRect();

    // Build the most specific selector we can
    var selector = el.tagName.toLowerCase();
    if (el.id)        selector = '#' + el.id;
    else if (el.name) selector = el.tagName.toLowerCase() + '[name="' + el.name + '"]';
    else if (el.className) {
        var cls = el.className.trim().split(/\\s+/).slice(0,2).join('.');
        selector = el.tagName.toLowerCase() + '.' + cls;
    }

    // Determine write strategy
    var tag     = el.tagName.toUpperCase();
    var itype   = el.getAttribute('type') || '';
    var isMon   = el.className && (
        el.className.indexOf('ime-text-area') !== -1 ||
        el.className.indexOf('inputarea') !== -1
    );
    var isCE    = el.getAttribute('contenteditable') === 'true';

    return {
        selector:        selector,
        tagName:         tag,
        type:            itype,
        id:              el.id || '',
        name:            el.getAttribute('name') || '',
        className:       (el.className || '').substring(0, 80),
        placeholder:     el.getAttribute('placeholder') || '',
        monaco:          isMon,
        contenteditable: isCE,
        rect: {
            top:    Math.round(r.top),
            left:   Math.round(r.left),
            width:  Math.round(r.width),
            height: Math.round(r.height)
        },
        captured_at: new Date().toISOString()
    };
})();
"""

# JS to set up a click listener that captures the next clicked element
CLICK_LISTENER_JS = """
(function() {
    if (window.__picker_listening__) return 'already_listening';
    window.__picker_result__ = null;
    window.__picker_listening__ = true;

    function handler(e) {
        var el = e.target;
        // Walk up to find the actual input
        while (el && el !== document.body) {
            var tag = el.tagName.toUpperCase();
            var ce  = el.getAttribute && el.getAttribute('contenteditable') === 'true';
            if (tag === 'INPUT' || tag === 'TEXTAREA' || ce ||
                el.getAttribute('role') === 'textbox') {
                break;
            }
            el = el.parentElement;
        }
        if (!el || el === document.body) {
            el = e.target;  // use clicked element anyway
        }

        var r = el.getBoundingClientRect();
        var selector = el.tagName.toLowerCase();
        if (el.id) selector = '#' + el.id;
        else if (el.className) {
            var cls = (el.className || '').trim().split(/\\s+/).slice(0,3).join('.');
            selector = el.tagName.toLowerCase() + '.' + cls;
        }

        window.__picker_result__ = {
            selector:        selector,
            tagName:         el.tagName.toUpperCase(),
            type:            el.getAttribute('type') || '',
            id:              el.id || '',
            name:            el.getAttribute('name') || '',
            className:       (el.className || '').substring(0, 80),
            placeholder:     el.getAttribute('placeholder') || '',
            monaco:          (el.className||'').indexOf('ime-text-area') !== -1 ||
                             (el.className||'').indexOf('inputarea') !== -1,
            contenteditable: el.getAttribute('contenteditable') === 'true',
            rect: {
                top: Math.round(r.top), left: Math.round(r.left),
                width: Math.round(r.width), height: Math.round(r.height)
            },
            captured_at: new Date().toISOString()
        };

        document.removeEventListener('click', handler, true);
        window.__picker_listening__ = false;
    }

    document.addEventListener('click', handler, true);
    return 'listening';
})();
"""

POLL_CLICK_JS = """
(function() {
    var r = window.__picker_result__;
    if (r) { window.__picker_result__ = null; return r; }
    return null;
})();
"""


def pick_fields_interactively(
    cdp:   CDPSession,
    count: int = 1,
    hwnd:  int = None,
) -> List[Dict]:
    """
    Prompt the user to click fields in the target app.
    Returns list of field descriptors.
    """
    fields = []

    for i in range(count):
        print(f"\n{'─'*50}")
        print(f"  FIELD {i+1} of {count}")
        print(f"{'─'*50}")
        print(f"  Click on the input field you want to fuzz in the app.")
        print(f"  Press Enter here once you've clicked it...")

        # Bring target window to front
        if hwnd and _WIN32_OK:
            try:
                win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
                win32gui.SetForegroundWindow(hwnd)
            except Exception:
                pass

        # Install click listener
        cdp.evaluate(CLICK_LISTENER_JS)

        # Wait for user to click in the app, then press Enter
        input("  [Waiting — click the field in the app, then press Enter here] ")

        # First try: check if click listener caught something
        result = cdp.evaluate(POLL_CLICK_JS)

        # Second try: fall back to activeElement
        if not result:
            result = cdp.evaluate(CAPTURE_FOCUS_JS)

        if result and isinstance(result, dict):
            tag  = result.get('tagName', '?')
            sel  = result.get('selector', '?')
            pid_ = result.get('placeholder', '')
            iid  = result.get('id', '')
            cls  = result.get('className', '')[:40]

            print(f"\n  ✓ Captured field:")
            print(f"    Tag      : {tag}")
            print(f"    Selector : {sel}")
            print(f"    ID       : {iid}")
            print(f"    Class    : {cls}")
            print(f"    Monaco   : {result.get('monaco', False)}")
            print(f"    CE       : {result.get('contenteditable', False)}")

            # Add index
            result['index'] = i
            result['field_limit'] = 0
            result['backend'] = 'cdp'
            result['class'] = f"{tag}[{result.get('type','')}]" if result.get('type') else tag
            result['class_lower'] = tag.lower()
            result['id'] = iid or result.get('name') or f"picked_field_{i+1}"

            fields.append(result)

            confirm = input(f"\n  Use this field? [Y/n]: ").strip().lower()
            if confirm == 'n':
                print("  Skipped.")
                fields.pop()
                i -= 1  # retry this slot
        else:
            print("  Could not detect field — make sure you clicked inside the app.")
            retry = input("  Retry? [Y/n]: ").strip().lower()
            if retry != 'n':
                count += 1  # give one more attempt

    return fields


def save_fields(fields: List[Dict], path: str):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump({'fields': fields, 'saved_at': datetime.now().isoformat()}, f, indent=2)
    print(f"\n[+] {len(fields)} field(s) saved to: {path}")


def load_fields(path: str) -> List[Dict]:
    with open(path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    return data.get('fields', [])


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description='field_picker.py — Interactive field selector for Electron fuzzing',
        epilog=(
            "Examples:\n"
            "  python field_picker.py --port 9222\n"
            "  python field_picker.py --port 9222 --count 3 --save fields.json\n"
        )
    )
    parser.add_argument('--port',  type=int, default=9222)
    parser.add_argument('--host',  default='127.0.0.1')
    parser.add_argument('--count', type=int, default=1, help='Number of fields to pick')
    parser.add_argument('--save',  default='fields.json', help='Output file for field descriptors')
    args = parser.parse_args()

    print("="*55)
    print("  ELECTRON FIELD PICKER")
    print("  Interactive click-to-target field selector")
    print("="*55)

    cdp = CDPSession(args.host, args.port)
    if not cdp.connect():
        print(f"[!] Could not connect to CDP at {args.host}:{args.port}")
        print(f"    Make sure the app is running with --remote-debugging-port={args.port}")
        sys.exit(1)

    print(f"[+] Connected to CDP at {args.host}:{args.port}")
    print(f"[+] Will pick {args.count} field(s)")
    print()

    # Find hwnd for the target window
    hwnd = None
    if _WIN32_OK:
        import win32gui, win32process
        def cb(h, _):
            nonlocal hwnd
            try:
                if win32gui.IsWindowVisible(h) and win32gui.GetWindowText(h):
                    hwnd = h
            except Exception:
                pass
        win32gui.EnumWindows(cb, None)

    fields = pick_fields_interactively(cdp, count=args.count, hwnd=hwnd)
    cdp.close()

    if fields:
        save_fields(fields, args.save)
        print(f"\n[+] Done. Pass to fuzzer with:")
        print(f"    python fuzzer.py \"App\" --framework electron \\")
        print(f"        --cdp-port {args.port} --fields {args.save} --payloads payloads.py")
    else:
        print("[!] No fields captured.")


if __name__ == '__main__':
    main()
