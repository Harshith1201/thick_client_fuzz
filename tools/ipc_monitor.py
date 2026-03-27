"""
ipc_monitor.py — Electron IPC Interceptor + Renderer Crash Detector
====================================================================
Hooks into a running Electron app via CDP to:
  1. Intercept all ipcRenderer.send / invoke calls in real time
  2. Log which IPC channels receive fuzzer payloads
  3. Detect renderer process crashes (child process deaths)
  4. Detect nodeIntegration / contextIsolation state
  5. Report which channels are highest-value attack targets

Run alongside fuzzer.py:
  Terminal 1: python fuzzer.py "App" --framework electron --cdp-port 9222
  Terminal 2: python ipc_monitor.py --port 9222 --session-id <id>

Or used programmatically by fuzzer.py when --framework electron is active.
"""

import sys
import os
import json
import time
import threading
import argparse
from datetime import datetime
from typing import Optional, List, Dict

try:
    import psutil
except ImportError:
    sys.exit("pip install psutil")

try:
    import websocket
except ImportError:
    sys.exit("pip install websocket-client")

try:
    import urllib.request as _urllib
except ImportError:
    sys.exit("urllib not available")


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

POLL_INTERVAL    = 0.5   # seconds between renderer child-process checks
CDP_TIMEOUT      = 10    # seconds for CDP operations

# JS hook injected into the renderer to intercept IPC calls
IPC_HOOK_JS = """
(function() {
    if (window.__ipc_hooked__) return 'already_hooked';

    // Try to get ipcRenderer — works when nodeIntegration=true
    var ipcRenderer = null;
    try {
        ipcRenderer = window.require('electron').ipcRenderer;
    } catch(e) {
        // contextIsolation=true or nodeIntegration=false
        return 'no_node_integration: ' + e.message;
    }

    if (!ipcRenderer) return 'ipc_unavailable';

    // Storage for intercepted calls
    window.__ipc_calls__ = [];
    window.__ipc_hooked__ = true;

    // Hook .send
    var orig_send = ipcRenderer.send.bind(ipcRenderer);
    ipcRenderer.send = function(channel) {
        var args = Array.prototype.slice.call(arguments, 1);
        var entry = {
            type:      'send',
            channel:   channel,
            args:      JSON.stringify(args).substring(0, 500),
            timestamp: new Date().toISOString()
        };
        window.__ipc_calls__.push(entry);
        if (window.__ipc_calls__.length > 200) window.__ipc_calls__.shift();
        return orig_send.apply(null, arguments);
    };

    // Hook .invoke
    if (ipcRenderer.invoke) {
        var orig_invoke = ipcRenderer.invoke.bind(ipcRenderer);
        ipcRenderer.invoke = function(channel) {
            var args = Array.prototype.slice.call(arguments, 1);
            var entry = {
                type:      'invoke',
                channel:   channel,
                args:      JSON.stringify(args).substring(0, 500),
                timestamp: new Date().toISOString()
            };
            window.__ipc_calls__.push(entry);
            if (window.__ipc_calls__.length > 200) window.__ipc_calls__.shift();
            return orig_invoke.apply(null, arguments);
        };
    }

    // Hook .sendSync
    if (ipcRenderer.sendSync) {
        var orig_sync = ipcRenderer.sendSync.bind(ipcRenderer);
        ipcRenderer.sendSync = function(channel) {
            var args = Array.prototype.slice.call(arguments, 1);
            window.__ipc_calls__.push({
                type: 'sendSync', channel: channel,
                args: JSON.stringify(args).substring(0, 500),
                timestamp: new Date().toISOString()
            });
            return orig_sync.apply(null, arguments);
        };
    }

    return 'hooked_ok';
})();
"""

# JS to drain the IPC call buffer
IPC_DRAIN_JS = """
(function() {
    if (!window.__ipc_calls__) return [];
    var calls = window.__ipc_calls__.splice(0);
    return calls;
})();
"""

# JS to detect Electron security posture
SECURITY_CHECK_JS = """
(function() {
    var result = {
        nodeIntegration:  false,
        contextIsolation: true,
        hasRequire:       false,
        hasProcess:       false,
        hasBuffer:        false,
        electronVersion:  null,
        ipcAvailable:     false,
    };
    try { result.hasRequire  = typeof window.require === 'function'; } catch(e) {}
    try { result.hasProcess  = typeof process !== 'undefined'; } catch(e) {}
    try { result.hasBuffer   = typeof Buffer !== 'undefined'; } catch(e) {}
    try {
        if (window.require) {
            var e = window.require('electron');
            result.ipcAvailable    = !!e.ipcRenderer;
            result.nodeIntegration = true;
            result.contextIsolation = false;
        }
    } catch(err) {}
    try {
        if (process && process.versions) {
            result.electronVersion = process.versions.electron || null;
        }
    } catch(e) {}
    return result;
})();
"""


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


def get_all_targets(host: str, port: int) -> List[Dict]:
    try:
        req  = _urllib.Request(
            f"http://{host}:{port}/json",
            headers={'Host': f"{host}:{port}"}
        )
        return json.loads(_urllib.urlopen(req, timeout=5).read().decode())
    except Exception:
        return []


# ══════════════════════════════════════════════════════════════════════════════
# IPC MONITOR
# ══════════════════════════════════════════════════════════════════════════════

class IPCMonitor:
    """
    Hooks ipcRenderer in the target Electron app and polls for intercepted calls.
    Also monitors child processes for renderer crashes.
    """

    def __init__(
        self,
        host:       str  = '127.0.0.1',
        port:       int  = 9222,
        pid:        int  = None,
        session_id: str  = None,
        verbose:    bool = True,
    ):
        self.host       = host
        self.port       = port
        self.pid        = pid
        self.session_id = session_id or datetime.now().strftime('%Y%m%d_%H%M%S')
        self.verbose    = verbose

        self._ws:            Optional[websocket.WebSocket] = None
        self._stop_flag      = threading.Event()
        self._msg_id         = 0
        self._lock           = threading.Lock()

        # Results
        self.ipc_calls:       List[Dict] = []
        self.renderer_crashes: List[Dict] = []
        self.security_posture: Dict       = {}

        # Stats
        self.stats = {
            'hook_status':        'not_attempted',
            'ipc_calls_total':    0,
            'renderer_crashes':   0,
            'channels_seen':      set(),
            'session_start':      datetime.now().isoformat(),
        }

        # Child process tracking for renderer crash detection
        self._known_children: set = set()

    # ── logging ───────────────────────────────────────────────────────────────

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO':  '[IPC] ',
            'OK':    '[IPC+]',
            'WARN':  '[IPC!]',
            'ERROR': '[IPC✗]',
            'CRASH': '[IPC!!!]',
            'CALL':  '[IPC>>]',
        }.get(level, '[IPC] ')
        print(f"{prefix} {msg}", flush=True)

    # ── CDP connection ────────────────────────────────────────────────────────

    def connect(self) -> bool:
        ws_url = get_ws_url(self.host, self.port)
        if not ws_url:
            self.log(f"No CDP target at {self.host}:{self.port}", 'ERROR')
            return False
        try:
            self._ws = websocket.create_connection(
                ws_url, timeout=CDP_TIMEOUT,
                origin=f"http://{self.host}:{self.port}",
                headers={'Host': f"{self.host}:{self.port}"}
            )
            self.log(f"CDP connected: {ws_url[:60]}", 'OK')
            return True
        except Exception as e:
            self.log(f"CDP connect failed: {e}", 'ERROR')
            return False

    def _next_id(self) -> int:
        with self._lock:
            self._msg_id += 1
            return self._msg_id

    def _send(self, method: str, params: dict = None) -> Optional[dict]:
        if not self._ws:
            return None
        mid     = self._next_id()
        payload = json.dumps({'id': mid, 'method': method, 'params': params or {}})
        try:
            self._ws.send(payload)
            deadline = time.time() + CDP_TIMEOUT
            while time.time() < deadline:
                raw  = self._ws.recv()
                resp = json.loads(raw)
                if resp.get('id') == mid:
                    return resp
        except Exception as e:
            self.log(f"CDP send error ({method}): {e}", 'ERROR')
        return None

    def _evaluate(self, js: str) -> Optional[any]:
        resp = self._send('Runtime.evaluate', {
            'expression': js, 'returnByValue': True, 'awaitPromise': False,
        })
        if not resp:
            return None
        result = resp.get('result', {}).get('result', {})
        return result.get('value')

    # ── security posture check ────────────────────────────────────────────────

    def check_security(self) -> Dict:
        self.log("Checking Electron security posture...")
        result = self._evaluate(SECURITY_CHECK_JS)
        if isinstance(result, dict):
            self.security_posture = result
            ni  = result.get('nodeIntegration', False)
            ci  = result.get('contextIsolation', True)
            ipc = result.get('ipcAvailable', False)
            ver = result.get('electronVersion', '?')
            self.log(f"Electron v{ver} | nodeIntegration={ni} | contextIsolation={ci} | ipc={ipc}",
                     'OK' if ni else 'WARN')
            if ni and not ci:
                self.log("HIGH VALUE TARGET: nodeIntegration=true, contextIsolation=false", 'WARN')
                self.log("IPC injection and prototype pollution payloads will reach Node.js", 'WARN')
        else:
            self.log(f"Security check returned: {result}", 'WARN')
        return self.security_posture

    # ── IPC hook ──────────────────────────────────────────────────────────────

    def install_hook(self) -> bool:
        self.log("Installing IPC hook...")
        result = self._evaluate(IPC_HOOK_JS)
        self.stats['hook_status'] = str(result)
        if result == 'hooked_ok':
            self.log("IPC hook installed — intercepting ipcRenderer calls", 'OK')
            return True
        elif result == 'already_hooked':
            self.log("IPC hook already installed", 'OK')
            return True
        else:
            self.log(
                f"IPC hook result: {result}. "
                f"App likely uses contextIsolation=true (secure). "
                f"IPC interception not available — falling back to renderer crash detection only.",
                'WARN'
            )
            return False

    def drain_ipc_calls(self) -> List[Dict]:
        """Pull buffered IPC calls from the renderer."""
        result = self._evaluate(IPC_DRAIN_JS)
        if not isinstance(result, list):
            return []
        for call in result:
            call['session_id'] = self.session_id
            self.ipc_calls.append(call)
            self.stats['ipc_calls_total'] += 1
            ch = call.get('channel', '?')
            self.stats['channels_seen'].add(ch)
            self.log(
                f"channel={ch} type={call.get('type','?')} "
                f"args={call.get('args','')[:100]}",
                'CALL'
            )
        return result

    # ── renderer crash detection ──────────────────────────────────────────────

    def _snapshot_children(self) -> set:
        """Get current set of child PIDs for the main Electron process."""
        if not self.pid:
            return set()
        try:
            parent = psutil.Process(self.pid)
            return {c.pid for c in parent.children(recursive=True)}
        except Exception:
            return set()

    def _check_renderer_crashes(self):
        """
        Compare current child processes to known set.
        A disappeared child = renderer/GPU process crash.
        Also checks CDP target list — a page target disappearing = renderer crash.
        """
        current = self._snapshot_children()

        # PIDs that existed before but are gone now
        died = self._known_children - current
        for pid in died:
            event = {
                'type':       'renderer_crash',
                'pid':        pid,
                'timestamp':  datetime.now().isoformat(),
                'session_id': self.session_id,
            }
            self.renderer_crashes.append(event)
            self.stats['renderer_crashes'] += 1
            self.log(f"RENDERER CRASH DETECTED — child pid={pid} died", 'CRASH')

        self._known_children = current

    def _check_cdp_targets(self):
        """Check if any CDP page target has disappeared — indicates renderer crash."""
        targets = get_all_targets(self.host, self.port)
        page_targets = {t['id'] for t in targets if t.get('type') == 'page'}
        if not hasattr(self, '_known_page_targets'):
            self._known_page_targets = page_targets
            return
        lost = self._known_page_targets - page_targets
        for tid in lost:
            event = {
                'type':       'cdp_target_crash',
                'target_id':  tid,
                'timestamp':  datetime.now().isoformat(),
                'session_id': self.session_id,
            }
            self.renderer_crashes.append(event)
            self.stats['renderer_crashes'] += 1
            self.log(f"CDP TARGET DISAPPEARED — renderer crash likely (target={tid[:16]})", 'CRASH')
        self._known_page_targets = page_targets

    # ── main loop ─────────────────────────────────────────────────────────────

    def _loop(self):
        # Snapshot initial child processes
        self._known_children = self._snapshot_children()
        self.log(f"Tracking {len(self._known_children)} child processes")

        while not self._stop_flag.is_set():
            try:
                self.drain_ipc_calls()
            except Exception:
                pass
            try:
                self._check_renderer_crashes()
            except Exception:
                pass
            try:
                self._check_cdp_targets()
            except Exception:
                pass
            time.sleep(POLL_INTERVAL)

    def start(self):
        if not self.connect():
            self.log("Could not connect — IPC monitoring disabled", 'ERROR')
            return False
        self.check_security()
        self.install_hook()
        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self.log("IPC monitor running", 'OK')
        return True

    def stop(self):
        self._stop_flag.set()
        if hasattr(self, '_thread'):
            self._thread.join(timeout=5)
        if self._ws:
            try:
                self._ws.close()
            except Exception:
                pass
        self.log("IPC monitor stopped")

    # ── report ────────────────────────────────────────────────────────────────

    def get_high_value_channels(self) -> List[str]:
        """
        Return IPC channels that received fuzzer payloads.
        These are the highest-value targets for the next run.
        """
        return sorted(self.stats['channels_seen'])

    def save_report(self, path: str = None) -> str:
        if not path:
            path = f"ipc_monitor_{self.session_id}.json"
        stats_out = dict(self.stats)
        stats_out['channels_seen'] = list(stats_out['channels_seen'])
        out = {
            'session_id':       self.session_id,
            'security_posture': self.security_posture,
            'stats':            stats_out,
            'ipc_calls':        self.ipc_calls,
            'renderer_crashes': self.renderer_crashes,
            'high_value_channels': self.get_high_value_channels(),
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(out, f, indent=2, ensure_ascii=False)
        self.log(f"IPC report saved: {path}", 'OK')
        return path

    def print_summary(self):
        print("\n" + "="*60)
        print("IPC MONITOR SUMMARY")
        print("="*60)
        sp = self.security_posture
        print(f"  nodeIntegration  : {sp.get('nodeIntegration', '?')}")
        print(f"  contextIsolation : {sp.get('contextIsolation', '?')}")
        print(f"  Electron version : {sp.get('electronVersion', '?')}")
        print(f"  Hook status      : {self.stats['hook_status']}")
        print(f"  IPC calls seen   : {self.stats['ipc_calls_total']}")
        print(f"  Renderer crashes : {self.stats['renderer_crashes']}")
        if self.stats['channels_seen']:
            print(f"\n  IPC Channels receiving input:")
            for ch in sorted(self.stats['channels_seen']):
                count = sum(1 for c in self.ipc_calls if c.get('channel') == ch)
                print(f"    {ch}  ({count} calls)")
        if self.renderer_crashes:
            print(f"\n  RENDERER CRASHES:")
            for c in self.renderer_crashes:
                print(f"    {c['timestamp']} — {c['type']}")
        print("="*60)


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description='ipc_monitor.py — Electron IPC Monitor')
    parser.add_argument('--port',       type=int, default=9222)
    parser.add_argument('--host',       default='127.0.0.1')
    parser.add_argument('--pid',        type=int, default=None)
    parser.add_argument('--session-id', default=None)
    parser.add_argument('--duration',   type=float, default=None)
    parser.add_argument('--quiet',      action='store_true')
    args = parser.parse_args()

    monitor = IPCMonitor(
        host       = args.host,
        port       = args.port,
        pid        = args.pid,
        session_id = args.session_id,
        verbose    = not args.quiet,
    )

    if not monitor.start():
        sys.exit(1)

    try:
        if args.duration:
            time.sleep(args.duration)
        else:
            print("[IPC] Monitoring — press Ctrl+C to stop")
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        print("\n[IPC] Stopping...")

    monitor.stop()
    monitor.print_summary()
    monitor.save_report()


if __name__ == '__main__':
    main()
