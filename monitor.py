"""
monitor.py — Independent Process Monitor
==========================================
Watches a target process independently while crasher.py delivers payloads.
Tracks: process alive/dead, window responsiveness, CPU spikes.
Correlates crashes with active payload via shared session ID.

Run BEFORE or alongside crasher.py:
  python monitor.py --session-id 20240101_120000
  python monitor.py --pid 15612
  python monitor.py --window "Notepad++"

Output: monitor_session_{session_id}.json
"""

import sys
import os
import time
import json
import ctypes
import ctypes.wintypes
import argparse
import threading
from datetime import datetime
from typing import Optional, Dict, List

try:
    import psutil
except ImportError:
    sys.exit("ERROR: psutil not installed.\nInstall: pip install psutil")

try:
    import win32gui
    import win32process
except ImportError:
    sys.exit("ERROR: pywin32 not installed.\nInstall: pip install pywin32")


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

SMTO_ABORTIFHUNG  = 0x0002
HANG_TIMEOUT_MS   = 500
POLL_INTERVAL     = 0.25    # seconds between health checks
CPU_SPIKE_THRESH  = 50.0    # CPU% considered a spike
CPU_WINDOW        = 4       # samples to average for spike detection
CPU_NEAR_THRESH   = 35.0    # CPU% considered near-spike (stability signal)
CPU_SUSTAINED_MIN = 40.0    # Sustained high CPU threshold
CPU_SUSTAINED_SAMPLES = 3   # consecutive samples for sustained-high event


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def sanitize_for_json(obj):
    """Recursively replace surrogate/unencodable characters to prevent UnicodeEncodeError."""
    if isinstance(obj, str):
        return obj.encode('utf-8', errors='replace').decode('utf-8', errors='replace')
    elif isinstance(obj, dict):
        return {k: sanitize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [sanitize_for_json(i) for i in obj]
    return obj


def ts() -> str:
    return datetime.now().isoformat()


def is_window_hung(hwnd: int) -> bool:
    """True if window is not responding to SendMessageTimeout."""
    result = ctypes.c_ulong(0)
    ret = ctypes.windll.user32.SendMessageTimeoutW(
        ctypes.wintypes.HWND(hwnd),
        0, 0, 0,
        SMTO_ABORTIFHUNG,
        HANG_TIMEOUT_MS,
        ctypes.byref(result)
    )
    return ret == 0


def find_hwnd_for_pid(pid: int) -> Optional[int]:
    """Find the main visible window handle for a given PID."""
    result = []
    def cb(hwnd, _):
        try:
            if win32gui.IsWindowVisible(hwnd):
                _, wpid = win32process.GetWindowThreadProcessId(hwnd)
                if wpid == pid and win32gui.GetWindowText(hwnd):
                    result.append(hwnd)
        except Exception:
            pass
    win32gui.EnumWindows(cb, None)
    return result[0] if result else None


def find_pid_by_window(title: str) -> Optional[int]:
    """Find PID of a visible window matching title."""
    result = []
    def cb(hwnd, _):
        try:
            if win32gui.IsWindowVisible(hwnd):
                t = win32gui.GetWindowText(hwnd)
                if t and title.lower() in t.lower():
                    _, pid = win32process.GetWindowThreadProcessId(hwnd)
                    result.append((pid, t))
        except Exception:
            pass
    win32gui.EnumWindows(cb, None)
    return result[0][0] if result else None


def load_session_file(session_id: str) -> Optional[Dict]:
    """Load session file written by crasher.py."""
    path = f"session_{session_id}.json"
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            pass
    return None


def load_crash_log(session_id: str) -> List[Dict]:
    """
    Read crasher.py's delivery log in real time to know
    which payload was active at any moment.
    """
    path = f"crash_session_{session_id}.json"
    if not os.path.exists(path):
        return []
    try:
        with open(path) as f:
            data = json.load(f)
        return data.get('runs', [])
    except Exception:
        return []


# ══════════════════════════════════════════════════════════════════════════════
# MONITOR
# ══════════════════════════════════════════════════════════════════════════════

class ProcessMonitor:
    def __init__(
        self,
        pid: int,
        session_id: str,
        app_name: str = '',
        poll_interval: float = POLL_INTERVAL,
        verbose: bool = True,
    ):
        self.pid            = pid
        self.session_id     = session_id
        self.app_name       = app_name
        self.poll_interval  = poll_interval
        self.verbose        = verbose

        self.hwnd: Optional[int] = None
        self._stop_flag          = threading.Event()
        self._proc: Optional[psutil.Process] = None   # cached — preserves cpu_percent baseline

        # Rolling CPU samples for spike detection
        self._cpu_samples: List[float] = []

        # Event log
        self.events: List[Dict] = []

        # State tracking
        self._was_alive    = True
        self._was_hung     = False
        self._hang_started_at: Optional[float] = None
        self._sustained_high_active = False
        self._last_near_spike_poll = -999999
        self._active_payload_id: Optional[str] = None

        # Summary stats
        self.stats = {
            'total_polls':        0,
            'crashes_detected':   0,
            'hangs_detected':     0,
            'cpu_spikes':         0,
            'cpu_near_spikes':    0,
            'cpu_sustained_high': 0,
            'max_cpu':            0.0,
            'avg_cpu':            0.0,
            'monitoring_start':   ts(),
            'monitoring_end':     None,
        }

        self._cpu_total = 0.0
        self._cpu_count = 0

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO':  '[MON] ',
            'EVENT': '[EVT] ',
            'CRASH': '[!!!] ',
            'HANG':  '[HNG] ',
            'SPIKE': '[CPU] ',
            'OK':    '[ OK] ',
        }.get(level, '[MON] ')
        print(f"{prefix}{msg}", flush=True)

    def _record_event(self, kind: str, detail: Dict):
        """Record a monitoring event with timestamp and active payload context."""
        event = {
            'kind':             kind,
            'timestamp':        ts(),
            'active_payload_id': self._active_payload_id,
            **detail,
        }
        self.events.append(event)
        return event

    def _get_active_payload(self) -> Optional[str]:
        """
        Read the crasher's live delivery log to find which payload
        is currently being delivered.
        """
        try:
            runs = load_crash_log(self.session_id)
            if runs:
                # Last run in the log is the current/most recent payload
                last = runs[-1]
                return last.get('payload_id')
        except Exception:
            pass
        return None

    def _poll(self):
        """Single poll cycle — check alive, hung, CPU."""
        self.stats['total_polls'] += 1
        self._active_payload_id = self._get_active_payload()

        # ── 1. Process alive check ─────────────────────────────────────────
        try:
            if self._proc is None:
                self._proc = psutil.Process(self.pid)
            proc   = self._proc
            alive  = proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            alive  = False
            self._proc = None
        except Exception:
            alive  = True

        if self._was_alive and not alive:
            # Crash transition
            self.stats['crashes_detected'] += 1
            event = self._record_event('CRASH', {
                'pid': self.pid,
                'message': 'Process terminated',
            })
            self.log(
                f"CRASH DETECTED — PID {self.pid} died | "
                f"payload={self._active_payload_id}",
                'CRASH'
            )
            self._was_alive = False
            return   # No more checks needed this cycle

        if not alive:
            return   # Already known dead

        # ── 2. Window responsiveness check ────────────────────────────────
        if not self.hwnd:
            self.hwnd = find_hwnd_for_pid(self.pid)

        hung = False
        if self.hwnd:
            hung = is_window_hung(self.hwnd)

        if hung and not self._was_hung:
            self.stats['hangs_detected'] += 1
            self._hang_started_at = time.time()
            self._record_event('HANG', {
                'hwnd':    self.hwnd,
                'message': 'Window not responding to SendMessageTimeout',
            })
            self.log(
                f"HANG DETECTED — window not responding | "
                f"payload={self._active_payload_id}",
                'HANG'
            )
        elif not hung and self._was_hung:
            hang_duration_ms = None
            if self._hang_started_at:
                hang_duration_ms = int((time.time() - self._hang_started_at) * 1000)
            self._record_event('HANG_RESOLVED', {
                'hwnd':    self.hwnd,
                'message': 'Window resumed responding',
                'hang_duration_ms': hang_duration_ms,
            })
            self.log("Window resumed responding", 'OK')
            self._hang_started_at = None

        self._was_hung = hung

        # ── 3. CPU spike detection ─────────────────────────────────────────
        try:
            cpu = proc.cpu_percent(interval=None)
            self._cpu_samples.append(cpu)
            if len(self._cpu_samples) > CPU_WINDOW:
                self._cpu_samples.pop(0)

            # Update running stats
            self._cpu_total += cpu
            self._cpu_count += 1
            self.stats['avg_cpu'] = round(self._cpu_total / self._cpu_count, 2)
            if cpu > self.stats['max_cpu']:
                self.stats['max_cpu'] = round(cpu, 2)

            # Spike = rolling average exceeds threshold
            if len(self._cpu_samples) >= CPU_WINDOW:
                avg = sum(self._cpu_samples) / len(self._cpu_samples)
                if avg >= CPU_SPIKE_THRESH:
                    self.stats['cpu_spikes'] += 1
                    self._sustained_high_active = False
                    self._record_event('CPU_SPIKE', {
                        'cpu_avg':    round(avg, 2),
                        'cpu_sample': round(cpu, 2),
                        'threshold':  CPU_SPIKE_THRESH,
                    })
                    self.log(
                        f"CPU SPIKE — avg={avg:.1f}% (threshold={CPU_SPIKE_THRESH}%) | "
                        f"payload={self._active_payload_id}",
                        'SPIKE'
                    )
                    # Reset samples after spike to avoid repeated events
                    self._cpu_samples.clear()
                else:
                    polls_since_near = self.stats['total_polls'] - self._last_near_spike_poll
                    if avg >= CPU_NEAR_THRESH and polls_since_near >= CPU_WINDOW:
                        self.stats['cpu_near_spikes'] += 1
                        self._last_near_spike_poll = self.stats['total_polls']
                        self._record_event('CPU_NEAR_SPIKE', {
                            'cpu_avg':    round(avg, 2),
                            'cpu_sample': round(cpu, 2),
                            'threshold':  CPU_NEAR_THRESH,
                        })

                    if len(self._cpu_samples) >= CPU_SUSTAINED_SAMPLES:
                        tail = self._cpu_samples[-CPU_SUSTAINED_SAMPLES:]
                        sustained = all(x >= CPU_SUSTAINED_MIN for x in tail)
                        if sustained and not self._sustained_high_active:
                            self._sustained_high_active = True
                            self.stats['cpu_sustained_high'] += 1
                            self._record_event('CPU_SUSTAINED_HIGH', {
                                'samples': [round(x, 2) for x in tail],
                                'threshold': CPU_SUSTAINED_MIN,
                                'sample_count': CPU_SUSTAINED_SAMPLES,
                            })
                        elif not sustained:
                            self._sustained_high_active = False

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    def start(self):
        """Start monitoring loop in a background thread."""
        self.log(f"Starting monitor — PID={self.pid} session={self.session_id}")
        self.log(f"Poll interval: {self.poll_interval}s | CPU spike threshold: {CPU_SPIKE_THRESH}%")

        # Prime the CPU counter — first call always returns 0.0, this establishes baseline
        try:
            self._proc = psutil.Process(self.pid)
            self._proc.cpu_percent(interval=0.0)
        except Exception:
            pass

        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self.log("Monitor running", 'OK')

    def stop(self):
        """Signal the monitoring loop to stop and wait for it."""
        self._stop_flag.set()
        if hasattr(self, '_thread'):
            self._thread.join(timeout=5)
        self.stats['monitoring_end'] = ts()
        self.log("Monitor stopped")

    def _loop(self):
        while not self._stop_flag.is_set():
            try:
                self._poll()
            except Exception as e:
                self.log(f"Poll error: {e}", 'INFO')
            time.sleep(self.poll_interval)

    def wait_for_crash(self, timeout: float = None) -> bool:
        """
        Block until a crash is detected or timeout expires.
        Returns True if crash was detected.
        """
        start = time.time()
        while True:
            if self.stats['crashes_detected'] > 0:
                return True
            if timeout and (time.time() - start) > timeout:
                return False
            time.sleep(0.1)

    def save_report(self, path: str = None):
        if not path:
            path = f"monitor_session_{self.session_id}.json"
        out = {
            'session_id':  self.session_id,
            'app':         self.app_name,
            'pid':         self.pid,
            'stats':       self.stats,
            'events':      self.events,
            'total_events': len(self.events),
            'crash_events': [e for e in self.events if e['kind'] == 'CRASH'],
            'hang_events':  [e for e in self.events if e['kind'] == 'HANG'],
            'spike_events': [e for e in self.events if e['kind'] == 'CPU_SPIKE'],
            'near_spike_events': [e for e in self.events if e['kind'] == 'CPU_NEAR_SPIKE'],
            'sustained_cpu_events': [e for e in self.events if e['kind'] == 'CPU_SUSTAINED_HIGH'],
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(sanitize_for_json(out), f, indent=2)
        self.log(f"Report saved: {path}", 'OK')
        return path

    def print_summary(self):
        print("\n" + "=" * 60)
        print("MONITOR SUMMARY")
        print("=" * 60)
        print(f"  PID monitored   : {self.pid}")
        print(f"  Session         : {self.session_id}")
        print(f"  Total polls     : {self.stats['total_polls']}")
        print(f"  Crashes detected: {self.stats['crashes_detected']}")
        print(f"  Hangs detected  : {self.stats['hangs_detected']}")
        print(f"  CPU spikes      : {self.stats['cpu_spikes']}")
        print(f"  CPU near-spikes : {self.stats['cpu_near_spikes']}")
        print(f"  CPU sustained   : {self.stats['cpu_sustained_high']}")
        print(f"  Max CPU         : {self.stats['max_cpu']}%")
        print(f"  Avg CPU         : {self.stats['avg_cpu']}%")

        crashes = [e for e in self.events if e['kind'] == 'CRASH']
        if crashes:
            print(f"\n  Crashes:")
            for c in crashes:
                print(f"    {c['timestamp']} — payload={c.get('active_payload_id', '?')}")

        hangs = [e for e in self.events if e['kind'] == 'HANG']
        if hangs:
            print(f"\n  Hangs:")
            for h in hangs:
                print(f"    {h['timestamp']} — payload={h.get('active_payload_id', '?')}")

        spikes = [e for e in self.events if e['kind'] == 'CPU_SPIKE']
        if spikes:
            print(f"\n  CPU Spikes:")
            for s in spikes:
                print(f"    {s['timestamp']} — {s.get('cpu_avg', 0):.1f}% avg — payload={s.get('active_payload_id', '?')}")

        print("=" * 60)


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    global CPU_SPIKE_THRESH
    parser = argparse.ArgumentParser(
        description='monitor.py — Independent Process Monitor',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Run alongside crasher.py:\n"
            "  Terminal 1: python crasher.py \"MyApp\" --excel payloads.xlsx --session-id abc123\n"
            "  Terminal 2: python monitor.py --session-id abc123\n\n"
            "Or monitor by PID directly:\n"
            "  python monitor.py --pid 15612\n\n"
            "Or monitor by window title:\n"
            "  python monitor.py --window \"Notepad++\"\n"
        ),
    )

    group = parser.add_mutually_exclusive_group()
    group.add_argument('--session-id', default=None,
                       help='Session ID from crasher.py (reads session_{id}.json for PID)')
    group.add_argument('--pid',        type=int, default=None,
                       help='PID of target process to monitor directly')
    group.add_argument('--window',     default=None,
                       help='Window title to find PID from')

    parser.add_argument('--poll',      type=float, default=POLL_INTERVAL,
                        help=f'Poll interval in seconds (default: {POLL_INTERVAL})')
    parser.add_argument('--cpu-spike', type=float, default=CPU_SPIKE_THRESH,
                        help=f'CPU%% spike threshold (default: {CPU_SPIKE_THRESH})')
    parser.add_argument('--duration',  type=float, default=None,
                        help='Stop monitoring after N seconds (default: run until Ctrl+C)')
    parser.add_argument('--quiet',     action='store_true',
                        help='Suppress verbose output')

    args = parser.parse_args()

    # Resolve PID
    pid        = None
    session_id = None
    app_name   = ''

    if args.session_id:
        session_id = args.session_id
        info = load_session_file(session_id)
        if info:
            pid      = info.get('pid')
            app_name = info.get('app', '')
            print(f"[MON] Loaded session {session_id} — PID={pid} app='{app_name}'")
        else:
            # Session file may not exist yet — wait briefly
            print(f"[MON] Waiting for session file session_{session_id}.json ...")
            for _ in range(20):   # wait up to 10s
                time.sleep(0.5)
                info = load_session_file(session_id)
                if info:
                    pid      = info.get('pid')
                    app_name = info.get('app', '')
                    print(f"[MON] Session loaded — PID={pid}")
                    break
            if not pid:
                sys.exit(f"[MON] Session file not found for ID: {session_id}")

    elif args.pid:
        pid        = args.pid
        session_id = datetime.now().strftime('%Y%m%d_%H%M%S')
        app_name   = f"pid_{pid}"

    elif args.window:
        pid = find_pid_by_window(args.window)
        if not pid:
            sys.exit(f"[MON] Window '{args.window}' not found")
        session_id = datetime.now().strftime('%Y%m%d_%H%M%S')
        app_name   = args.window
        print(f"[MON] Found '{args.window}' — PID={pid}")

    else:
        parser.print_help()
        sys.exit(1)

    if not pid:
        sys.exit("[MON] Could not determine PID — aborting")

    # Override globals if supplied
    CPU_SPIKE_THRESH = args.cpu_spike

    monitor = ProcessMonitor(
        pid           = pid,
        session_id    = session_id,
        app_name      = app_name,
        poll_interval = args.poll,
        verbose       = not args.quiet,
    )

    monitor.start()

    try:
        if args.duration:
            print(f"[MON] Monitoring for {args.duration}s (Ctrl+C to stop early)...")
            time.sleep(args.duration)
        else:
            print("[MON] Monitoring — press Ctrl+C to stop")
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        print("\n[MON] Stopping...")

    monitor.stop()
    monitor.print_summary()
    monitor.save_report()


if __name__ == '__main__':
    main()