"""
fuzzer.py — Graduated Payload Fuzzer
======================================
Orchestrates the full attack pipeline:

  Phase 1 — Probe      : Run Excel sheet, record reactions
  Phase 2 — Triage     : Auto-classify results (crash / hang / spike / nothing)
  Phase 3 — Amplify    : Binary-search crash threshold for interesting payloads
  Phase 4 — Report     : Single JSON + console summary

Usage:
  python fuzzer.py "MyApp" --payloads payloads.py
  python fuzzer.py "MyApp" --payloads payloads.py --commit enter
  python fuzzer.py "MyApp" --payloads payloads.py --commit enter --max-multiply 8388608
  python fuzzer.py "MyApp" --payloads payloads.py --skip-amplify
  python fuzzer.py "MyApp" --excel payloads.xlsx   (legacy Excel mode still works)
"""

import sys
import os
import time
import json
import argparse
import threading
from datetime import datetime
from typing import List, Dict, Optional, Tuple

try:
    import pandas as pd
    _PANDAS_OK = True
except ImportError:
    _PANDAS_OK = False

try:
    import psutil
except ImportError:
    sys.exit("ERROR: pip install psutil")

try:
    import win32gui
    import win32process
except ImportError:
    sys.exit("ERROR: pip install pywin32")

try:
    from pywinauto import Application
except ImportError:
    sys.exit("ERROR: pip install pywinauto")

# ── Import our own modules ────────────────────────────────────────────────────
# They live alongside this file
_here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _here)

from crasher import expand_escapes, process_alive
from monitor import ProcessMonitor, find_pid_by_window
from framework_dispatcher import build_crasher, detect_framework, framework_label

# Optional IPC monitor — only used when framework=electron
try:
    from ipc_monitor import IPCMonitor
    _IPC_OK = True
except ImportError:
    _IPC_OK = False

# Optional crash inspector — used when --inspect flag set
try:
    from crash_inspector import CrashInspector
    _INSPECTOR_OK = True
except ImportError:
    _INSPECTOR_OK = False

# Optional adaptive mutator — used when --adaptive flag set
try:
    from adaptive_mutator import AdaptiveMutator
    _MUTATOR_OK = True
except ImportError:
    _MUTATOR_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

# Amplification steps: each step is the TOTAL size in chars
# Start at 2× the original, double each time until crash or ceiling
AMPLIFY_STEPS = [
    2, 4, 8, 16, 32, 64,              # small payloads
    128, 256, 512,                     # medium
    1024, 2048, 4096,                  # large (KB range for 1-char seeds)
    8192, 16384, 32768,
    65536, 131072, 262144,
    524288, 1048576, 4194304, 8388608, # up to 8MB
]

# How long to wait after delivery before declaring "survived"
SETTLE_TIME     = 1.5    # seconds
CRASH_WAIT      = 0.5    # extra wait after suspected crash

# Triage thresholds
SPIKE_SCORE     = 1      # ≥ N cpu spikes = interesting
HANG_SCORE      = 1      # ≥ N hangs      = interesting

# Stability mode defaults
DEFAULT_STABILITY_THRESHOLD = 0.45
SLOW_DELIVERY_THRESHOLD_MS  = 350
CRASH_ATTR_WINDOW_SEC       = 3.0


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


def banner(text: str, char: str = '=', width: int = 60):
    print(f"\n{char * width}")
    print(f"  {text}")
    print(f"{char * width}")


def now_str() -> str:
    return datetime.now().strftime('%Y%m%d_%H%M%S')


# ══════════════════════════════════════════════════════════════════════════════
# FUZZER
# ══════════════════════════════════════════════════════════════════════════════

class Fuzzer:
    def __init__(
        self,
        window_title:   str,
        session_id:     str,
        commit_method:  str  = 'none',
        max_multiply:   int  = 8388608,   # 8MB ceiling
        skip_amplify:   bool = False,
        bypass_limits:  bool = False,
        verbose:        bool = True,
        framework:      str  = 'auto',    # 'auto' | 'electron' | 'native' | 'cli'
        cdp_port:       int  = None,      # Electron CDP port override
        fields_file:    str  = None,      # field_picker.py output — skip auto-discovery
        # CLI mode options
        cli_mode:       str  = 'auto',    # auto | argv | stdin | file | socket
        cli_cmd:        str  = None,      # full command, e.g. "mongosh --nodb"
        cli_argv_flag:  str  = '--eval',  # flag prefix for argv mode
        cli_file_flag:  str  = None,      # flag for file path in file mode
        cli_file_ext:   str  = '.txt',    # temp file extension for file mode
        host:           str  = '127.0.0.1',
        port:           int  = 9999,
        cli_proto:      str  = 'raw',     # socket protocol: raw|vulnserver|redis|ftp|smtp|http
        cli_cmd_template: str = None,     # wrap payload: "set fuzzkey {payload}\n"
        inspect:        bool = False,     # attach crash inspector (Windows Debug API)
        adaptive:       bool = False,     # enable adaptive mutation after probe
        stability_mode: bool = False,     # mutate near-crash payloads too
        stability_threshold: float = DEFAULT_STABILITY_THRESHOLD,
        stability_budget: str = 'balanced',
    ):
        self.window_title  = window_title
        self.session_id    = session_id
        self.commit_method = commit_method
        self.max_multiply  = max_multiply
        self.skip_amplify  = skip_amplify
        self.bypass_limits = bypass_limits
        self.verbose       = verbose
        self.framework     = framework
        self.cdp_port      = cdp_port
        self.fields_file   = fields_file
        # CLI options
        self.cli_mode        = cli_mode
        self.cli_cmd         = cli_cmd
        self.cli_argv_flag   = cli_argv_flag
        self.cli_file_flag   = cli_file_flag
        self.cli_file_ext    = cli_file_ext
        self.host            = host
        self.port            = port
        self.cli_proto       = cli_proto
        self.cli_cmd_template = cli_cmd_template
        self.inspect          = inspect
        self.adaptive         = adaptive
        self.stability_mode   = stability_mode
        self.stability_threshold = stability_threshold
        self.stability_budget = stability_budget

        # Built during run
        self.crasher:      Optional[object]         = None
        self.monitor:      Optional[ProcessMonitor] = None
        self.ipc_monitor:  Optional[object]         = None
        self.inspector:    Optional[object]         = None
        self.mutator:      Optional[object]         = None

        # Results
        self.probe_results:    List[Dict] = []   # per-payload probe outcomes
        self.triage_results:   Dict       = {}   # classified buckets
        self.amplify_results:  List[Dict] = []   # per-payload amplification
        self.stability_selected: List[Dict] = []
        self.crash_correlation: List[Dict] = []

        # Final report
        self.report: Dict = {}

    # ─────────────────────────────────────────────────────────────────────────

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO':    '[FZR] ',
            'PHASE':   '[>>>] ',
            'OK':      '[ OK] ',
            'WARN':    '[WRN] ',
            'ERROR':   '[ERR] ',
            'CRASH':   '[!!!] ',
            'TRIAGE':  '[TRI] ',
            'AMPLIFY': '[AMP] ',
        }.get(level, '[FZR] ')
        print(f"{prefix}{msg}", flush=True)

    # ─────────────────────────────────────────────────────────────────────────
    # SETUP
    # ─────────────────────────────────────────────────────────────────────────

    def setup(self) -> bool:
        """Connect crasher (auto-routed) + start monitor."""
        self.log(
            f"Framework mode: {framework_label(self.framework)} "
            f"({'forced' if self.framework != 'auto' else 'auto-detecting'})"
        )

        self.crasher = build_crasher(
            window_title  = self.window_title,
            framework     = self.framework,
            session_id    = self.session_id,
            cdp_port      = self.cdp_port,
            bypass_limits = self.bypass_limits,
            verbose       = self.verbose,
            # CLI options (ignored by native/electron paths)
            cli_mode         = self.cli_mode,
            cli_cmd          = self.cli_cmd,
            cli_argv_flag    = self.cli_argv_flag,
            cli_file_flag    = self.cli_file_flag,
            cli_file_ext     = self.cli_file_ext,
            host             = self.host,
            port             = self.port,
            cli_proto        = self.cli_proto,
            cli_cmd_template = self.cli_cmd_template,
        )

        if not self.crasher:
            self.log("Failed to connect to target window", 'ERROR')
            return False

        # Write session file
        session_file = f"session_{self.session_id}.json"
        with open(session_file, 'w') as f:
            json.dump({
                'session_id': self.session_id,
                'pid':        self.crasher.pid,
                'app':        self.window_title,
                'started':    ts(),
            }, f, indent=2)

        # Start monitor
        self.monitor = ProcessMonitor(
            pid        = self.crasher.pid,
            session_id = self.session_id,
            app_name   = self.window_title,
            verbose    = self.verbose,
        )
        self.monitor.start()

        # Load manually-picked fields if provided
        if self.fields_file and hasattr(self.crasher, 'load_fields'):
            self.crasher.load_fields(self.fields_file)

        # Start IPC monitor for Electron targets
        self.ipc_monitor = None
        if self.framework in ('electron', 'auto') and _IPC_OK:
            try:
                self.ipc_monitor = IPCMonitor(
                    port       = self.cdp_port or 9222,
                    pid        = self.crasher.pid,
                    session_id = self.session_id,
                    verbose    = self.verbose,
                )
                if self.ipc_monitor.start():
                    self.log("IPC monitor started", 'OK')
                else:
                    self.ipc_monitor = None
            except Exception as e:
                self.log(f"IPC monitor could not start: {e}", 'WARN')
                self.ipc_monitor = None

        self.log(f"Target PID: {self.crasher.pid} | Session: {self.session_id}", 'OK')

        # Start crash inspector if requested
        if self.inspect:
            if _INSPECTOR_OK:
                try:
                    self.inspector = CrashInspector(
                        pid        = self.crasher.pid,
                        session_id = self.session_id,
                        verbose    = self.verbose,
                    )
                    if self.inspector.start():
                        self.log("Crash inspector attached", 'OK')
                    else:
                        self.log(
                            "Crash inspector failed to attach — "
                            "try running as Administrator",
                            'WARN'
                        )
                        self.inspector = None
                except Exception as e:
                    self.log(f"Crash inspector error: {e}", 'WARN')
                    self.inspector = None
            else:
                self.log(
                    "crash_inspector.py not found — "
                    "--inspect flag ignored",
                    'WARN'
                )

        return True

    def _write_active_payload(self, payload_id: str):
        """
        Write the currently-active payload ID to the shared crash log
        so the monitor can correlate events to payloads in real time.
        """
        path = f"crash_session_{self.session_id}.json"
        try:
            # Read existing runs if file already exists
            runs = []
            if os.path.exists(path):
                try:
                    with open(path) as f:
                        runs = json.load(f).get('runs', [])
                except Exception:
                    runs = []
            runs.append({'payload_id': payload_id, 'timestamp': ts()})
            with open(path, 'w') as f:
                json.dump({'runs': runs}, f)
        except Exception as e:
            self.log(f"Could not write active payload log: {e}", 'WARN')

    # ─────────────────────────────────────────────────────────────────────────
    # ─────────────────────────────────────────────────────────────────────────

    def phase_probe(self, source: str) -> bool:
        """
        Deliver every payload once.
        source: path to payloads.py OR path to .xlsx file (legacy).
        Returns False if the app crashes during probing.
        """
        banner("PHASE 1 — PROBE", char='-')

        payloads = self._load_payloads(source)
        if not payloads:
            self.log(f"No payloads loaded from '{source}'", 'ERROR')
            return False

        self.log(f"Probing {len(payloads)} payloads from '{source}'")

        for ridx, entry in enumerate(payloads):
            # ── App still alive? ─────────────────────────────────────────
            if not process_alive(self.crasher.pid):
                self.log("App died during probe — stopping", 'CRASH')
                return False

            payload      = entry['data']
            pid_str      = entry['id']
            ptype        = entry['type']
            amplify_seed = entry.get('_seed', payload)   # compact seed for amplify phase

            self.log(f"[{ridx+1}/{len(payloads)}] {pid_str} ({len(payload):,} chars)")

            # ── Tell monitor which payload is active ──────────────────────
            self._write_active_payload(pid_str)

            # Register payload with crash inspector for offset calculation
            if self.inspector:
                self.inspector.register_payload(pid_str, payload)

            # Snapshot monitor state before delivery
            events_before = len(self.monitor.events)
            crashes_before = self.monitor.stats['crashes_detected']
            hangs_before   = self.monitor.stats['hangs_detected']
            spikes_before  = self.monitor.stats['cpu_spikes']

            # Deliver
            run_rec = self.crasher.run_payload(
                payload, pid_str, ptype, self.commit_method
            )

            # Wait for reactions to settle
            time.sleep(SETTLE_TIME)
            if not process_alive(self.crasher.pid):
                time.sleep(CRASH_WAIT)

            # Snapshot after
            new_events  = self.monitor.events[events_before:]
            crashed     = self.monitor.stats['crashes_detected'] > crashes_before
            hung        = self.monitor.stats['hangs_detected']   > hangs_before
            spiked      = self.monitor.stats['cpu_spikes']       > spikes_before
            delivered_ok = any(d.get('success') for d in run_rec.get('deliveries', []))

            result = {
                'payload_id':      pid_str,
                'payload_type':    ptype,
                'payload_size':    len(payload),
                'amplify_seed':    amplify_seed,  # compact cell value for amplification
                'delivered':       delivered_ok,
                'crashed':         crashed,
                'hung':            hung,
                'cpu_spiked':      spiked,
                'new_events':      new_events,
                'score':           self._score(crashed, hung, spiked),
                'timestamp':       ts(),
            }

            stability_score, stability_signals = self._stability_score(
                crashed=crashed,
                hung=hung,
                spiked=spiked,
                new_events=new_events,
                run_rec=run_rec,
            )
            result['stability_impact_score'] = stability_score
            result['stability_signals'] = stability_signals
            self.probe_results.append(result)

            if crashed:
                self.log(f"  CRASHED on {pid_str}", 'CRASH')
                return False   # No point continuing

            if hung:
                self.log(f"  HANG on {pid_str}", 'WARN')
            elif spiked:
                self.log(f"  CPU spike on {pid_str}", 'WARN')
            else:
                self.log(f"  OK — no reaction", 'INFO')

        self.log(f"Probe complete — {len(self.probe_results)} payloads tested", 'OK')
        return True

    def _expand_generate(self, raw: str) -> str:
        """Expand GENERATE:seed:size directives."""
        if not raw.startswith('GENERATE:'):
            return raw
        try:
            _, seed, size = raw.split(':', 2)
            return seed * (int(size) // len(seed))
        except Exception:
            return raw

    def _load_payloads(self, source: str) -> list:
        """Load payloads from payloads.py or legacy Excel file."""
        if not os.path.exists(source):
            self.log(f"Source not found: {source}", 'ERROR')
            return []

        if source.endswith('.py'):
            return self._load_from_py(source)
        elif source.endswith(('.xlsx', '.xls')):
            return self._load_from_excel(source)
        else:
            self.log(f"Unknown source type: {source} (use .py or .xlsx)", 'ERROR')
            return []

    def _load_from_py(self, path: str) -> list:
        """Import payloads.py and call get_payloads()."""
        import importlib.util
        try:
            spec   = importlib.util.spec_from_file_location('_payloads', path)
            mod    = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            raw    = mod.get_payloads()
            # Normalise — ensure each entry has id/type/data
            result = []
            for p in raw:
                if not p.get('data'):
                    self.log(f"Skipping empty payload: {p.get('id', '?')}", 'WARN')
                    continue
                entry = {
                    'id':    p.get('id',    f"P{len(result)+1}"),
                    'type':  p.get('type',  'Unknown'),
                    'data':  p['data'],
                    'hint':  p.get('hint',  ''),
                    'notes': p.get('notes', ''),
                    '_seed': p['data'],   # full data IS the seed for .py payloads
                }
                result.append(entry)
            self.log(f"Loaded {len(result)} payloads from {path}", 'OK')
            return result
        except Exception as e:
            self.log(f"Failed to load {path}: {e}", 'ERROR')
            return []

    def _load_from_excel(self, path: str) -> list:
        """Legacy Excel loader."""
        if not _PANDAS_OK:
            self.log("pandas not installed — cannot load Excel. pip install pandas openpyxl", 'ERROR')
            return []
        try:
            import pandas as pd
            df = pd.read_excel(path)
            self.log(f"Excel: {len(df)} rows | columns: {list(df.columns)}")
            if len(df) == 0:
                return []
            # Auto-detect columns
            payload_col = id_col = type_col = None
            for col in df.columns:
                lc = col.lower()
                if not payload_col and any(k in lc for k in ('payload', 'data')): payload_col = col
                if not id_col      and any(k in lc for k in ('id', 'case')):      id_col      = col
                if not type_col    and any(k in lc for k in ('type', 'desc')):    type_col    = col
            cols = list(df.columns)
            if not id_col:      id_col      = cols[0]
            if not type_col:    type_col    = cols[1] if len(cols) > 1 else cols[0]
            if not payload_col: payload_col = cols[2] if len(cols) > 2 else cols[0]
            self.log(f"Column map — id='{id_col}' type='{type_col}' payload='{payload_col}'")
            result = []
            for ridx, row in df.iterrows():
                cell = str(row[payload_col]) if pd.notna(row[payload_col]) else ''
                raw  = self._expand_generate(cell)
                data = expand_escapes(raw)
                if not data:
                    continue
                result.append({
                    'id':    str(row[id_col])   if id_col   and pd.notna(row[id_col])   else f"Row_{ridx+1}",
                    'type':  str(row[type_col]) if type_col and pd.notna(row[type_col]) else 'Unknown',
                    'data':  data,
                    '_seed': cell,
                })
            return result
        except Exception as e:
            self.log(f"Excel load failed: {e}", 'ERROR')
            return []

    def _score(self, crashed: bool, hung: bool, spiked: bool) -> int:
        """
        Score how interesting a result is.
        3 = crash (highest)
        2 = hang
        1 = cpu spike
        0 = nothing
        """
        if crashed: return 3
        if hung:    return 2
        if spiked:  return 1
        return 0

    def _delivery_latency_metrics(self, run_rec: Dict) -> Dict:
        deliveries = run_rec.get('deliveries', []) if run_rec else []
        durs = [int(d.get('duration_ms', 0)) for d in deliveries if d.get('duration_ms') is not None]
        if not durs:
            return {
                'delivery_count': 0,
                'delivery_max_ms': 0,
                'delivery_avg_ms': 0.0,
                'delivery_slow': False,
            }
        avg_ms = round(sum(durs) / len(durs), 2)
        max_ms = max(durs)
        return {
            'delivery_count': len(durs),
            'delivery_max_ms': max_ms,
            'delivery_avg_ms': avg_ms,
            'delivery_slow': max_ms >= SLOW_DELIVERY_THRESHOLD_MS or avg_ms >= (SLOW_DELIVERY_THRESHOLD_MS * 0.75),
        }

    def _stability_score(self, crashed: bool, hung: bool, spiked: bool, new_events: List[Dict], run_rec: Dict) -> Tuple[float, Dict]:
        signals = {
            'cpu_near_spike': False,
            'cpu_sustained': False,
            'slow_delivery': False,
            'hang': bool(hung),
            'cpu_spike': bool(spiked),
            'crash': bool(crashed),
        }

        near_spike_count = 0
        sustained_count = 0
        for e in new_events or []:
            kind = e.get('kind')
            if kind == 'CPU_NEAR_SPIKE':
                near_spike_count += 1
            elif kind == 'CPU_SUSTAINED_HIGH':
                sustained_count += 1

        signals['cpu_near_spike'] = near_spike_count > 0
        signals['cpu_sustained'] = sustained_count > 0

        delivery_metrics = self._delivery_latency_metrics(run_rec)
        signals['slow_delivery'] = delivery_metrics['delivery_slow']

        score = 0.0
        if crashed:
            score = 1.0
        else:
            if hung:
                score += 0.55
            if spiked:
                score += 0.25
            if signals['cpu_sustained']:
                score += 0.20
            if signals['cpu_near_spike']:
                score += min(0.15, 0.05 * near_spike_count)
            if signals['slow_delivery']:
                score += 0.15

        score = max(0.0, min(1.0, round(score, 3)))
        return score, {
            **signals,
            'near_spike_events': near_spike_count,
            'sustained_cpu_events': sustained_count,
            **delivery_metrics,
        }

    def _select_stability_payloads(self) -> List[Dict]:
        if not self.stability_mode:
            return []

        selected = []
        for r in self.probe_results:
            stability = float(r.get('stability_impact_score', 0.0) or 0.0)
            if stability >= self.stability_threshold:
                rec = dict(r)
                rec['stability_selected'] = True
                selected.append(rec)

        self.log(
            f"Stability mode selected {len(selected)} payloads "
            f"(threshold={self.stability_threshold:.2f})",
            'INFO'
        )
        return selected

    def _parse_iso(self, value: Optional[str]) -> Optional[datetime]:
        if not value:
            return None
        try:
            return datetime.fromisoformat(value)
        except Exception:
            return None

    def _load_inspector_crashes(self) -> List[Dict]:
        path = f"crash_inspector_{self.session_id}.json"
        if not os.path.exists(path):
            return []
        try:
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
            return data.get('crashes', [])
        except Exception:
            return []

    def _flatten_deliveries(self) -> List[Dict]:
        runs = []
        if self.crasher and hasattr(self.crasher, 'delivery_log'):
            runs = getattr(self.crasher, 'delivery_log') or []

        out = []
        for run in runs:
            for d in run.get('deliveries', []):
                out.append({
                    'run_timestamp': run.get('timestamp'),
                    'run_payload_id': run.get('payload_id'),
                    **d,
                })
        return out

    def _build_crash_correlation(self) -> List[Dict]:
        if not self.monitor:
            return []

        deliveries = self._flatten_deliveries()
        inspector_crashes = self._load_inspector_crashes()
        crash_events = [e for e in self.monitor.events if e.get('kind') == 'CRASH']

        correlated = []
        for event in crash_events:
            payload_id = event.get('active_payload_id')
            crash_ts = self._parse_iso(event.get('timestamp'))
            candidates = [d for d in deliveries if d.get('payload_id') == payload_id or d.get('run_payload_id') == payload_id]

            best = None
            best_delta = None

            if candidates and crash_ts:
                for d in candidates:
                    dts = self._parse_iso(d.get('timestamp'))
                    if not dts:
                        continue
                    delta = abs((crash_ts - dts).total_seconds())
                    if best_delta is None or delta < best_delta:
                        best = d
                        best_delta = delta
            elif candidates:
                best = candidates[-1]

            inspector_match = None
            inspector_delta = None
            for c in inspector_crashes:
                if c.get('payload_id') != payload_id:
                    continue
                if not crash_ts:
                    inspector_match = c
                    break
                its = self._parse_iso(c.get('timestamp'))
                if not its:
                    continue
                d = abs((crash_ts - its).total_seconds())
                if inspector_delta is None or d < inspector_delta:
                    inspector_delta = d
                    inspector_match = c

            confidence = 'low'
            if best and best.get('process_alive') is False:
                confidence = 'high'
            elif best_delta is not None and best_delta <= 1.0:
                confidence = 'high'
            elif best_delta is not None and best_delta <= CRASH_ATTR_WINDOW_SEC:
                confidence = 'medium'

            correlated.append({
                'session_id': self.session_id,
                'event_kind': 'CRASH',
                'event_timestamp': event.get('timestamp'),
                'payload_id': payload_id,
                'field_id': best.get('field_id') if best else None,
                'field_name': best.get('field_name') if best else None,
                'field_index': best.get('field_index') if best else None,
                'field_class': best.get('field_class') if best else None,
                'write_method': best.get('method') if best else None,
                'delivery_timestamp': best.get('timestamp') if best else None,
                'delivery_delta_sec': round(best_delta, 3) if best_delta is not None else None,
                'confidence': confidence,
                'inspector': {
                    'exception_code': inspector_match.get('exception_code'),
                    'exception_address': inspector_match.get('exception_address'),
                    'crash_offset': inspector_match.get('crash_offset'),
                } if inspector_match else None,
            })

        return correlated

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 2 — TRIAGE
    # ─────────────────────────────────────────────────────────────────────────

    def phase_triage(self):
        """Classify probe results into buckets."""
        banner("PHASE 2 — TRIAGE", char='-')

        buckets = {
            'crash':   [],   # crashed during probe
            'hang':    [],   # hung but recovered
            'spike':   [],   # CPU spike only
            'nothing': [],   # no reaction at all
        }

        for r in self.probe_results:
            if r['crashed']:
                buckets['crash'].append(r)
            elif r['hung']:
                buckets['hang'].append(r)
            elif r['cpu_spiked']:
                buckets['spike'].append(r)
            else:
                buckets['nothing'].append(r)

        self.triage_results = buckets

        self.log(f"Crashes : {len(buckets['crash'])}", 'TRIAGE')
        self.log(f"Hangs   : {len(buckets['hang'])}", 'TRIAGE')
        self.log(f"Spikes  : {len(buckets['spike'])}", 'TRIAGE')
        self.log(f"Nothing : {len(buckets['nothing'])}", 'TRIAGE')

        # Interesting = crash + hang + spike (in priority order)
        interesting = (
            buckets['crash'] +
            buckets['hang']  +
            buckets['spike']
        )
        self.log(f"Interesting payloads to amplify: {len(interesting)}", 'TRIAGE')
        for r in interesting:
            self.log(
                f"  [{r['score']}★] {r['payload_id']} — "
                f"{r['payload_size']} chars — "
                f"{'CRASH' if r['crashed'] else 'HANG' if r['hung'] else 'SPIKE'}",
                'TRIAGE'
            )

        return interesting

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 3 — AMPLIFY
    # ─────────────────────────────────────────────────────────────────────────

    def phase_amplify(self, interesting: List[Dict]):
        """
        For each interesting payload, binary-search the crash threshold.
        Strategy: double the payload until crash, then bisect.
        """
        banner("PHASE 3 — AMPLIFY", char='-')

        if not interesting:
            self.log("No interesting payloads — skipping amplify", 'WARN')
            return

        for probe_result in interesting:
            pid_str    = probe_result['payload_id']
            ptype      = probe_result['payload_type']
            base       = expand_escapes(self._expand_generate(probe_result['amplify_seed']))
            base_size  = len(base)

            if base_size == 0:
                self.log(f"Skipping {pid_str} — empty payload", 'WARN')
                continue

            self.log(f"Amplifying: {pid_str} (base={base_size} chars)", 'AMPLIFY')

            # ── Check app is still alive ──────────────────────────────────
            if not process_alive(self.crasher.pid):
                self.log("App is dead — cannot amplify", 'ERROR')
                break

            # Try to reconnect if needed
            if not self._ensure_connected():
                self.log(f"Cannot connect for {pid_str} — skipping", 'WARN')
                continue

            # ── Doubling phase — find crash bracket ───────────────────────
            lo_size     = base_size   # last size that survived
            crash_size  = None        # first size that crashed

            steps = [m for m in AMPLIFY_STEPS if m * base_size <= self.max_multiply]
            if not steps:
                steps = [1]   # at least try 1× if base is huge

            for mult in steps:
                total_size = base_size * mult
                if total_size > self.max_multiply:
                    break

                amplified = base * mult
                amp_id    = f"{pid_str}_x{mult}"

                self.log(
                    f"  x{mult} — {len(amplified)} chars "
                    f"({len(amplified)//1024}KB)",
                    'AMPLIFY'
                )

                if not process_alive(self.crasher.pid):
                    self.log("  App died before this round", 'CRASH')
                    crash_size = total_size
                    break

                crashes_before = self.monitor.stats['crashes_detected']
                hangs_before   = self.monitor.stats['hangs_detected']

                self._write_active_payload(amp_id)
                self.crasher.run_payload(amplified, amp_id, ptype, self.commit_method)
                time.sleep(SETTLE_TIME)

                crashed = (
                    self.monitor.stats['crashes_detected'] > crashes_before or
                    not process_alive(self.crasher.pid)
                )
                hung = self.monitor.stats['hangs_detected'] > hangs_before

                if crashed:
                    crash_size = total_size
                    self.log(
                        f"  CRASH at x{mult} "
                        f"({total_size} chars = {total_size//1024}KB)",
                        'CRASH'
                    )
                    break

                if hung:
                    self.log(f"  Hang at x{mult} — continuing...", 'WARN')

                lo_size = total_size

            # ── Bisection phase — narrow exact threshold ──────────────────
            threshold = None
            if crash_size is not None and lo_size < crash_size:
                self.log(
                    f"  Bisecting between {lo_size} and {crash_size} chars...",
                    'AMPLIFY'
                )
                threshold = self._bisect(
                    base, pid_str, ptype, lo_size, crash_size
                )

            amp_rec = {
                'payload_id':      pid_str,
                'payload_type':    ptype,
                'base_size':       base_size,
                'survived_size':   lo_size,
                'crash_size':      crash_size,
                'threshold_chars': threshold,
                'threshold_kb':    round(threshold / 1024, 1) if threshold else None,
                'timestamp':       ts(),
            }
            self.amplify_results.append(amp_rec)

            if threshold:
                self.log(
                    f"  Threshold found: ~{threshold} chars "
                    f"({threshold//1024}KB) for '{pid_str}'",
                    'OK'
                )
            elif crash_size:
                self.log(
                    f"  Crash at {crash_size} chars — bisect inconclusive",
                    'WARN'
                )
            else:
                self.log(
                    f"  No crash up to {lo_size} chars for '{pid_str}'",
                    'INFO'
                )

    def _bisect(
        self,
        base:      str,
        pid_str:   str,
        ptype:     str,
        lo:        int,
        hi:        int,
        max_iters: int = 8,
    ) -> Optional[int]:
        """
        Binary search the exact crash threshold between lo (survived) and hi (crashed).
        Returns the lowest size that crashes, to within ~5% precision.
        """
        for i in range(max_iters):
            if not process_alive(self.crasher.pid):
                if not self._ensure_connected():
                    return hi   # can't narrow further

            mid = (lo + hi) // 2
            if mid <= lo or mid >= hi:
                break

            # Build payload of exactly mid chars from base
            reps    = mid // len(base) + 1
            payload = (base * reps)[:mid]
            amp_id  = f"{pid_str}_bisect_{i}"

            self.log(f"    bisect iter {i+1}: {mid} chars", 'AMPLIFY')

            crashes_before = self.monitor.stats['crashes_detected']
            self._write_active_payload(amp_id)
            self.crasher.run_payload(payload, amp_id, ptype, self.commit_method)
            time.sleep(SETTLE_TIME)

            crashed = (
                self.monitor.stats['crashes_detected'] > crashes_before or
                not process_alive(self.crasher.pid)
            )

            if crashed:
                hi = mid
                self.log(f"    crashed → hi={hi}", 'AMPLIFY')
            else:
                lo = mid
                self.log(f"    survived → lo={lo}", 'AMPLIFY')

        return hi   # hi is the lowest known crash size

    def _ensure_connected(self) -> bool:
        """Reconnect crasher if app restarted."""
        # CLI mode is stateless per payload — no persistent window to reconnect
        if self.framework == 'cli':
            return True

        if process_alive(self.crasher.pid):
            return True

        self.log("Waiting for app restart...", 'WARN')
        for _ in range(10):
            time.sleep(1)
            if self.crasher.find_window():
                try:
                    self.crasher.app = Application(backend=self.crasher.backend).connect(
                        handle=self.crasher.hwnd, timeout=5
                    )
                    self.crasher.window = self.crasher.app.window(handle=self.crasher.hwnd)
                    self.log("Reconnected after restart", 'OK')
                    return True
                except Exception:
                    pass
        return False

    # ─────────────────────────────────────────────────────────────────────────
    # PHASE 4 — REPORT
    # ─────────────────────────────────────────────────────────────────────────

    def phase_report(self) -> Dict:
        """Build and save the final report."""
        banner("PHASE 4 — REPORT", char='-')

        monitor_report = self.monitor.save_report() if self.monitor else None
        self.crash_correlation = self._build_crash_correlation()
        correlation_path = f"crash_correlation_{self.session_id}.json"
        with open(correlation_path, 'w', encoding='utf-8') as f:
            json.dump(sanitize_for_json({
                'session_id': self.session_id,
                'generated_at': ts(),
                'total_crashes': len(self.crash_correlation),
                'correlations': self.crash_correlation,
            }), f, indent=2, ensure_ascii=False)
        self.log(f"Crash correlation saved: {correlation_path}", 'OK')

        self.report = {
            'session_id':       self.session_id,
            'app':              self.window_title,
            'commit_method':    self.commit_method,
            'timestamp':        ts(),
            'stability_mode': {
                'enabled': self.stability_mode,
                'threshold': self.stability_threshold,
                'budget': self.stability_budget,
                'selected_payloads': len(self.stability_selected),
            },
            'probe': {
                'total':   len(self.probe_results),
                'crashes': len(self.triage_results.get('crash',   [])),
                'hangs':   len(self.triage_results.get('hang',    [])),
                'spikes':  len(self.triage_results.get('spike',   [])),
                'nothing': len(self.triage_results.get('nothing', [])),
                'results': self.probe_results,
            },
            'amplify': {
                'total':    len(self.amplify_results),
                'results':  self.amplify_results,
                'thresholds': [
                    {
                        'payload_id':      r['payload_id'],
                        'threshold_chars': r['threshold_chars'],
                        'threshold_kb':    r['threshold_kb'],
                    }
                    for r in self.amplify_results if r['threshold_chars']
                ],
            },
            'monitor_report': monitor_report,
            'crash_correlation': {
                'path': correlation_path,
                'total': len(self.crash_correlation),
                'results': self.crash_correlation,
            },
        }

        path = f"fuzz_report_{self.session_id}.json"
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(sanitize_for_json(self.report), f, indent=2, ensure_ascii=False)
        self.log(f"Report saved: {path}", 'OK')

        self._print_summary()
        return self.report

    def _print_summary(self):
        banner("FUZZER SUMMARY")

        r = self.report
        print(f"  App            : {r['app']}")
        print(f"  Session        : {r['session_id']}")
        print(f"  Commit method  : {r['commit_method']}")
        print()
        print(f"  PROBE RESULTS")
        print(f"    Total payloads : {r['probe']['total']}")
        print(f"    Crashes        : {r['probe']['crashes']}")
        print(f"    Hangs          : {r['probe']['hangs']}")
        print(f"    CPU spikes     : {r['probe']['spikes']}")
        print(f"    No reaction    : {r['probe']['nothing']}")

        if r['amplify']['thresholds']:
            print()
            print(f"  CRASH THRESHOLDS FOUND")
            for t in r['amplify']['thresholds']:
                print(
                    f"    {t['payload_id']}: "
                    f"~{t['threshold_chars']} chars "
                    f"({t['threshold_kb']}KB)"
                )

        if r['amplify']['results']:
            no_threshold = [
                x for x in r['amplify']['results']
                if x['crash_size'] and not x['threshold_chars']
            ]
            if no_threshold:
                print()
                print(f"  CRASHES (threshold bisect inconclusive)")
                for x in no_threshold:
                    print(f"    {x['payload_id']}: crashed at {x['crash_size']} chars")

        print("=" * 60)

    # ─────────────────────────────────────────────────────────────────────────
    # MAIN RUN
    # ─────────────────────────────────────────────────────────────────────────

    def run(self, source: str):
        if not self.setup():
            return

        try:
            # Phase 1
            probe_ok = self.phase_probe(source)

            # Phase 2
            interesting = self.phase_triage()

            if self.stability_mode:
                stability_candidates = self._select_stability_payloads()
                self.stability_selected = stability_candidates
                existing_ids = {r.get('payload_id') for r in interesting}
                for cand in stability_candidates:
                    if cand.get('payload_id') not in existing_ids:
                        interesting.append(cand)
                        existing_ids.add(cand.get('payload_id'))

            # ── Adaptive mutation — runs between triage and amplify ────────
            if self.adaptive and _MUTATOR_OK and interesting:
                self.log("Adaptive mutation enabled — generating mutations", 'INFO')
                try:
                    self.mutator = AdaptiveMutator(
                        session_id = self.session_id,
                        verbose    = self.verbose,
                        budget_mode = self.stability_budget,
                    )
                    selected_ids = {r.get('payload_id') for r in self.stability_selected}
                    probe_for_mutator = []
                    for r in self.probe_results:
                        rec = dict(r)
                        if rec.get('payload_id') in selected_ids:
                            rec['stability_selected'] = True
                        probe_for_mutator.append(rec)

                    self.mutator.ingest_probe_results(probe_for_mutator)

                    mutations = self.mutator.generate_mutations()
                    self.log(
                        f"Generated {len(mutations)} mutation payloads — "
                        f"appending to interesting list",
                        'OK'
                    )
                    # Append mutations to interesting list so amplify phase
                    # picks them up alongside the original interesting payloads
                    interesting = interesting + mutations

                except Exception as e:
                    self.log(f"Adaptive mutator error: {e}", 'WARN')

            elif self.adaptive and not _MUTATOR_OK:
                self.log(
                    "adaptive_mutator.py not found — "
                    "--adaptive flag ignored",
                    'WARN'
                )

            # Phase 3
            if not self.skip_amplify and interesting and probe_ok:
                self.phase_amplify(interesting)

                # Feed amplify results back into mutator for threshold probes
                if self.mutator and self.amplify_results:
                    self.mutator.ingest_amplify_results(self.amplify_results)
                    self.mutator.save_mutations()
                    self.mutator.save_weights()

            elif self.skip_amplify:
                self.log("--skip-amplify set — skipping Phase 3", 'INFO')
            elif not probe_ok:
                self.log("Probe crashed — skipping amplify", 'WARN')

        except KeyboardInterrupt:
            self.log("\nInterrupted by user", 'WARN')

        finally:
            if self.monitor:
                self.monitor.stop()
                self.monitor.print_summary()

            if self.ipc_monitor:
                self.ipc_monitor.stop()
                self.ipc_monitor.print_summary()
                self.ipc_monitor.save_report()

            # Stop and report crash inspector
            if self.inspector:
                self.inspector.stop()
                self.inspector.print_summary()
                self.inspector.save_report()

            # Phase 4 always runs
            self.phase_report()


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description='fuzzer.py — Graduated Thick-Client Payload Fuzzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python fuzzer.py \"MyApp\" --excel payloads.xlsx\n"
            "  python fuzzer.py \"MyApp\" --excel payloads.xlsx --commit enter\n"
            "  python fuzzer.py \"MyApp\" --excel payloads.xlsx --skip-amplify\n"
            "  python fuzzer.py \"MyApp\" --excel payloads.xlsx --max-multiply 4194304\n"
        ),
    )

    parser.add_argument('window_title',
        help='Target window title (partial match OK) or CLI target name')
    parser.add_argument('--framework',
        choices=['auto', 'electron', 'native', 'cli'],
        default='auto',
        help=(
            'Target framework (default: auto). '
            '"auto" detects from running process DLLs. '
            '"electron" forces Electron/CDP path. '
            '"native" forces Win32/pywinauto path. '
            '"cli" uses universal CLI delivery engine.'
        ))
    parser.add_argument('--cdp-port',
        type=int,
        default=None,
        help='Electron CDP remote debugging port (default: auto-scan 9220-9240). '
             'Launch app with: --remote-debugging-port=9222')
    parser.add_argument('--payloads',
        default='payloads.py',
        help='Payload source: payloads.py (default) or legacy .xlsx file')
    parser.add_argument('--commit',
        choices=['enter', 'tab', 'blur', 'none'],
        default='none',
        help='Commit key after each delivery (default: none)')
    parser.add_argument('--skip-amplify',
        action='store_true',
        help='Only run probe phase — skip amplification')
    parser.add_argument('--max-multiply',
        type=int,
        default=8388608,
        help='Max payload size in chars for amplify phase (default: 8MB)')
    parser.add_argument('--bypass-limits',
        action='store_true',
        help='Lift Win32 EM text limits before delivery')
    parser.add_argument('--fields',
        default=None,
        help='JSON file from field_picker.py — use manually-picked fields instead of auto-discovery')
    parser.add_argument('--session-id',
        default=None,
        help='Custom session ID (default: timestamp)')
    parser.add_argument('--quiet',
        action='store_true',
        help='Suppress verbose output')
    parser.add_argument('--inspect',
        action='store_true',
        help=(
            'Attach crash inspector via Windows Debug API. '
            'Captures EIP, registers, hex dump, and crash offset. '
            'Requires crash_inspector.py. Run as Administrator for best results.'
        ))
    parser.add_argument('--adaptive',
        action='store_true',
        help=(
            'Enable adaptive mutation between triage and amplify phases. '
            'Generates mutated payloads based on probe results. '
            'Requires adaptive_mutator.py.'
        ))
    parser.add_argument('--stability-mode',
        action='store_true',
        help=(
            'Prioritize near-crash payloads for mutation even when they do not crash. '
            'Uses hangs, CPU near-spikes/sustained high events, and slowdown signals.'
        ))
    parser.add_argument('--stability-threshold',
        type=float,
        default=DEFAULT_STABILITY_THRESHOLD,
        help=f'Stability impact threshold for near-crash selection (default: {DEFAULT_STABILITY_THRESHOLD})')
    parser.add_argument('--stability-budget',
        choices=['conservative', 'balanced', 'aggressive'],
        default='balanced',
        help='Mutation intensity for stability-selected payloads (default: balanced)')
    # ── CLI mode flags (--framework cli only) ────────────────────────────────
    parser.add_argument('--cli-mode',
        choices=['auto', 'argv', 'stdin', 'file', 'socket'],
        default='auto',
        help='CLI delivery mode (default: auto-detect). '
             'argv=arg flag, stdin=pipe to REPL, file=temp file, socket=TCP')
    parser.add_argument('--cli-cmd',
        default=None,
        help='Full command to launch CLI target, e.g. "mongosh --nodb" or "sqlite3 :memory:"')
    parser.add_argument('--cli-argv-flag',
        default='--eval',
        help='Flag to prefix payload in argv mode (default: --eval)')
    parser.add_argument('--cli-file-flag',
        default=None,
        help='Flag for temp file path in file mode (e.g. "-in"). Omit for positional arg.')
    parser.add_argument('--cli-file-ext',
        default='.txt',
        help='Temp file extension for file mode (default: .txt)')
    parser.add_argument('--host',
        default='127.0.0.1',
        help='Target host for socket mode (default: 127.0.0.1)')
    parser.add_argument('--port',
        type=int,
        default=9999,
        help='Target port for socket mode (default: 9999)')
    parser.add_argument('--cli-proto',
        choices=['raw', 'vulnserver', 'redis', 'ftp', 'smtp', 'http', 'imap', 'pop3', 'telnet'],
        default='raw',
        help='Socket protocol framing for socket mode (default: raw)')
    parser.add_argument('--cli-cmd-template',
        default=None,
        help=(
            'Wrap every payload in a command before delivery. '
            'Use {payload} as placeholder. '
            'Examples: '
            '"set fuzzkey {payload}\\n" for leveldb/redis, '
            '"TRUN {payload}\\r\\n" for vulnserver, '
            '"SELECT \'{payload}\';\\n" for sqlite3, '
            '"{payload}\\n" for raw stdin (default when not set)'
        ))

    args = parser.parse_args()

    session_id = args.session_id or now_str()

    fuzzer = Fuzzer(
        window_title  = args.window_title,
        session_id    = session_id,
        commit_method = args.commit,
        max_multiply  = args.max_multiply,
        skip_amplify  = args.skip_amplify,
        bypass_limits = args.bypass_limits,
        verbose       = not args.quiet,
        framework     = args.framework,
        cdp_port      = args.cdp_port,
        fields_file   = args.fields,
        cli_mode      = args.cli_mode,
        cli_cmd       = args.cli_cmd,
        cli_argv_flag = args.cli_argv_flag,
        cli_file_flag = args.cli_file_flag,
        cli_file_ext  = args.cli_file_ext,
        host          = args.host,
        port             = args.port,
        cli_proto        = args.cli_proto,
        cli_cmd_template = args.cli_cmd_template,
        inspect          = args.inspect,
        adaptive         = args.adaptive,
        stability_mode   = args.stability_mode,
        stability_threshold = args.stability_threshold,
        stability_budget = args.stability_budget,
    )

    fuzzer.run(args.payloads)


if __name__ == '__main__':
    main()