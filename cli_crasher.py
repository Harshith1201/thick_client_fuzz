"""
cli_crasher.py — Universal CLI Delivery Engine
================================================
Delivers payloads to ANY CLI-based thick client using one of four modes:

  MODE 1 — argv      : payload injected as a command-line argument
  MODE 2 — stdin     : payload piped into the process via stdin
  MODE 3 — file      : payload written to a temp file, path passed as arg
  MODE 4 — socket    : payload sent over a raw TCP socket (vulnserver, redis, etc.)

Auto-detection order (when --cli-mode auto):
  1. If --host/--port given   → socket
  2. If target is a REPL      → stdin  (mongosh, sqlite3, psql, redis-cli)
  3. If target has --eval flag → argv
  4. Fallback                 → stdin

Drop-in compatible with crasher.py and electron_crasher.py.
Implements the same interface: pid, find_window(), run_payload(), load_fields()

Usage (via fuzzer.py):
  python fuzzer.py "mongosh"    --framework cli --cli-mode stdin  --cli-cmd "mongosh --nodb" --payloads payloads/postman_crash_payloads.py
  python fuzzer.py "sqlite3"    --framework cli --cli-mode file   --cli-cmd "sqlite3 :memory:" --cli-file-flag "" --payloads payloads/payloads.py
  python fuzzer.py "vulnserver" --framework cli --cli-mode socket --host 127.0.0.1 --port 9999 --cli-proto vulnserver --payloads payloads/payloads.py
  python fuzzer.py "redis-cli"  --framework cli --cli-mode stdin  --cli-cmd "redis-cli" --payloads payloads/payloads.py
  python fuzzer.py "plink"      --framework cli --cli-mode argv   --cli-cmd "plink" --cli-argv-flag "-l" --payloads payloads/payloads.py

Supported --cli-proto values (socket mode):
  raw          : send payload bytes directly (default)
  vulnserver   : "TRUN {payload}\r\n" — reads banner first
  redis        : "SET fuzzkey {payload}\r\n"
  ftp          : "USER {payload}\r\n"
  smtp         : "EHLO {payload}\r\n"
  http         : "GET /{payload} HTTP/1.0\r\n\r\n"
"""

import os
import sys
import time
import json
import socket
import tempfile
import subprocess
import threading
import psutil
from datetime import datetime
from typing import Dict, List, Optional


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

SETTLE_TIME      = 2.0    # seconds to wait after delivery
SOCKET_TIMEOUT   = 10     # seconds for socket recv
PROC_TIMEOUT     = 30     # seconds before killing a hung subprocess
BANNER_WAIT      = 1.0    # seconds to wait for socket banner

# REPL targets that should default to stdin mode
REPL_TARGETS = {
    'mongosh', 'mongo', 'sqlite3', 'psql', 'redis-cli',
    'mysql', 'python', 'node', 'irb', 'julia',
}

# Targets that prefer argv --eval style
EVAL_TARGETS = {
    'mongosh': '--eval',
    'node':    '--eval',
    'python':  '-c',
    'ruby':    '-e',
}

# Protocol templates for socket mode
PROTO_TEMPLATES = {
    'raw':        '{payload}',
    'vulnserver': 'TRUN {payload}\r\n',
    'redis':      'SET fuzzkey {payload}\r\n',
    'ftp':        'USER {payload}\r\n',
    'smtp':       'EHLO {payload}\r\n',
    'http':       'GET /{payload} HTTP/1.0\r\n\r\n',
    'imap':       'A001 LOGIN {payload} password\r\n',
    'pop3':       'USER {payload}\r\n',
    'telnet':     '{payload}\r\n',
}


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def ts() -> str:
    return datetime.now().isoformat()


def process_alive(pid: int) -> bool:
    """Check if a PID is still running."""
    if pid is None:
        return False
    try:
        p = psutil.Process(pid)
        return p.status() not in (psutil.STATUS_ZOMBIE, psutil.STATUS_DEAD)
    except psutil.NoSuchProcess:
        return False


def find_pid_by_name(name: str) -> Optional[int]:
    """Find a running process PID by executable name (partial match)."""
    name_lower = name.lower()
    for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            if name_lower in proc.info['name'].lower():
                return proc.info['pid']
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return None


# ══════════════════════════════════════════════════════════════════════════════
# MAIN CLASS
# ══════════════════════════════════════════════════════════════════════════════

class CLICrasher:
    """
    Universal CLI payload delivery engine.
    Compatible interface with crasher.py and electron_crasher.py.
    """

    def __init__(
        self,
        target_name:    str,
        session_id:     str,
        cli_mode:       str  = 'auto',     # auto | argv | stdin | file | socket
        cli_cmd:        str  = None,       # full command to launch (e.g. "mongosh --nodb")
        cli_argv_flag:  str  = '--eval',   # flag to prefix payload in argv mode
        cli_file_flag:  str  = None,       # flag to pass file path (None = positional arg)
        cli_file_ext:   str  = '.txt',     # temp file extension for file mode
        host:           str  = '127.0.0.1',
        port:           int  = 9999,
        cli_proto:      str  = 'raw',      # socket protocol template
        bypass_limits:  bool = False,
        verbose:        bool = True,
    ):
        self.target_name   = target_name
        self.session_id    = session_id
        self.cli_mode      = cli_mode
        self.cli_cmd       = cli_cmd or target_name
        self.cli_argv_flag = cli_argv_flag
        self.cli_file_flag = cli_file_flag
        self.cli_file_ext  = cli_file_ext
        self.host          = host
        self.port          = port
        self.cli_proto     = cli_proto
        self.bypass_limits = bypass_limits
        self.verbose       = verbose

        # Filled during connect()
        self.pid:       Optional[int]  = None
        self.hwnd:      None           = None   # not applicable for CLI — kept for interface compat
        self._proc:     Optional[subprocess.Popen] = None  # for persistent REPL processes
        self._resolved_mode: str       = 'stdin'

        self.delivery_log: List[Dict]  = []

    # ─────────────────────────────────────────────────────────────────────────

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO':  '[CLI] ',
            'OK':    '[ OK] ',
            'WARN':  '[WRN] ',
            'ERROR': '[ERR] ',
            'CRASH': '[!!!] ',
        }.get(level, '[CLI] ')
        print(f"{prefix}{msg}", flush=True)

    # ─────────────────────────────────────────────────────────────────────────
    # INTERFACE COMPAT — find_window / load_fields
    # ─────────────────────────────────────────────────────────────────────────

    def find_window(self) -> bool:
        """
        For CLI targets, 'find window' means 'confirm the binary is reachable'.
        For socket mode: attempt a test connection.
        For process modes: check the binary exists on PATH.
        """
        if self._resolved_mode == 'socket':
            return self._check_socket_alive()
        else:
            # Check the first token of cli_cmd exists on PATH
            binary = self.cli_cmd.split()[0]
            found = any(
                os.path.isfile(os.path.join(d, binary)) or
                os.path.isfile(os.path.join(d, binary + '.exe'))
                for d in os.environ.get('PATH', '').split(os.pathsep)
            )
            if not found:
                self.log(f"Binary not found on PATH: {binary}", 'WARN')
            return True   # still proceed — might be a full path

    def load_fields(self, fields_file: str):
        """No-op for CLI mode — kept for interface compatibility."""
        self.log("load_fields() called — not applicable in CLI mode, ignoring.", 'INFO')

    # ─────────────────────────────────────────────────────────────────────────
    # CONNECT
    # ─────────────────────────────────────────────────────────────────────────

    def connect(self) -> bool:
        """Resolve delivery mode, set up persistent process if needed."""
        self._resolved_mode = self._resolve_mode()
        self.log(f"Delivery mode: {self._resolved_mode.upper()}", 'OK')
        self.log(f"Target command: {self.cli_cmd}")

        if self._resolved_mode == 'socket':
            self.log(f"Socket target: {self.host}:{self.port} proto={self.cli_proto}")
            if not self._check_socket_alive():
                self.log(
                    f"Cannot connect to {self.host}:{self.port} — "
                    "is the target running?", 'ERROR'
                )
                return False
            # Use a fake PID for monitor compat — find any matching process
            self.pid = find_pid_by_name(self.target_name) or os.getpid()
            return True

        if self._resolved_mode == 'stdin':
            # Launch a persistent REPL process we can write to repeatedly
            return self._launch_repl()

        # argv / file modes: each payload spawns its own process — no persistent proc
        self.pid = os.getpid()   # use our own PID as placeholder
        return True

    def _resolve_mode(self) -> str:
        """Auto-detect the best delivery mode for this target."""
        if self.cli_mode != 'auto':
            return self.cli_mode

        # Explicit socket indicators
        if self.port and self.port != 0:
            return 'socket'

        # REPL targets → stdin
        binary = os.path.basename(self.cli_cmd.split()[0]).lower().replace('.exe', '')
        if binary in REPL_TARGETS:
            return 'stdin'

        # Has an eval flag → argv
        if self.cli_argv_flag:
            return 'argv'

        return 'stdin'

    def _launch_repl(self) -> bool:
        """Launch a persistent stdin REPL subprocess."""
        try:
            cmd = self.cli_cmd.split()
            self._proc = subprocess.Popen(
                cmd,
                stdin  = subprocess.PIPE,
                stdout = subprocess.PIPE,
                stderr = subprocess.PIPE,
                text   = False,   # binary mode — handle encoding ourselves
            )
            self.pid = self._proc.pid
            time.sleep(0.5)   # let it start up

            if self._proc.poll() is not None:
                self.log(f"Process exited immediately (rc={self._proc.returncode})", 'ERROR')
                return False

            self.log(f"REPL launched — PID={self.pid}", 'OK')
            return True

        except FileNotFoundError:
            self.log(f"Command not found: {self.cli_cmd}", 'ERROR')
            return False
        except Exception as e:
            self.log(f"Failed to launch REPL: {e}", 'ERROR')
            return False

    def _check_socket_alive(self) -> bool:
        """Test TCP connectivity to host:port."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((self.host, self.port))
            s.close()
            return True
        except (ConnectionRefusedError, socket.timeout, OSError):
            return False

    # ─────────────────────────────────────────────────────────────────────────
    # DELIVERY METHODS
    # ─────────────────────────────────────────────────────────────────────────

    def _deliver_argv(self, payload: str) -> Dict:
        """
        MODE 1 — argv
        Spawns a new process with the payload as a command-line argument.
        e.g.: mongosh --nodb --eval "<payload>"
              plink -l "<payload>"
        """
        result = {'mode': 'argv', 'success': False, 'output': '', 'error': '', 'returncode': None}
        try:
            cmd = self.cli_cmd.split()
            if self.cli_argv_flag:
                cmd += [self.cli_argv_flag, payload]
            else:
                cmd += [payload]

            self.log(f"  argv: {' '.join(cmd[:3])} ... ({len(payload)} char payload)")

            proc = subprocess.run(
                cmd,
                capture_output = True,
                timeout        = PROC_TIMEOUT,
                text           = True,
                errors         = 'replace',
            )
            result['returncode'] = proc.returncode
            result['output']     = proc.stdout[:500]
            result['error']      = proc.stderr[:500]
            result['success']    = True   # process completed (crash = non-zero rc)

            if proc.returncode != 0:
                self.log(f"  Non-zero exit: {proc.returncode}", 'WARN')
                result['crashed'] = True

        except subprocess.TimeoutExpired:
            self.log("  Process timed out (hang?)", 'WARN')
            result['timed_out'] = True
            result['success']   = True

        except Exception as e:
            self.log(f"  argv delivery error: {e}", 'ERROR')
            result['error'] = str(e)

        return result

    def _deliver_stdin(self, payload: str) -> Dict:
        """
        MODE 2 — stdin
        Writes payload to the persistent REPL's stdin.
        Handles both persistent REPL and one-shot subprocess.
        """
        result = {'mode': 'stdin', 'success': False, 'output': '', 'error': '', 'returncode': None}

        # If persistent REPL is alive, write to it
        if self._proc and self._proc.poll() is None:
            try:
                encoded = (payload + '\n').encode('utf-8', errors='replace')
                self._proc.stdin.write(encoded)
                self._proc.stdin.flush()
                result['success'] = True
                self.log(f"  stdin → REPL PID={self._proc.pid} ({len(payload)} chars)")

                # Check if process died right after
                time.sleep(0.3)
                if self._proc.poll() is not None:
                    result['crashed']    = True
                    result['returncode'] = self._proc.returncode
                    self.log(f"  REPL died after payload (rc={self._proc.returncode})", 'CRASH')

            except (BrokenPipeError, OSError) as e:
                self.log(f"  Broken pipe — process likely crashed: {e}", 'CRASH')
                result['crashed'] = True
                result['success'] = True   # delivery completed, process died
            except Exception as e:
                result['error'] = str(e)

        else:
            # REPL is dead or not started — spawn a one-shot process
            self.log("  REPL not running — spawning one-shot process", 'WARN')
            try:
                proc = subprocess.run(
                    self.cli_cmd.split(),
                    input          = (payload + '\n').encode('utf-8', errors='replace'),
                    capture_output = True,
                    timeout        = PROC_TIMEOUT,
                )
                result['returncode'] = proc.returncode
                result['output']     = proc.stdout[:500].decode('utf-8', errors='replace')
                result['error']      = proc.stderr[:500].decode('utf-8', errors='replace')
                result['success']    = True
                if proc.returncode != 0:
                    result['crashed'] = True

            except subprocess.TimeoutExpired:
                result['timed_out'] = True
                result['success']   = True
            except Exception as e:
                result['error'] = str(e)

        return result

    def _deliver_file(self, payload: str) -> Dict:
        """
        MODE 3 — file
        Writes payload to a temp file, passes the path as an argument.
        e.g.: sqlite3 :memory: < /tmp/fuzz_abc.sql
              openssl x509 -in /tmp/fuzz_abc.pem
              ttpmacro /tmp/fuzz_abc.ttl
        """
        result = {'mode': 'file', 'success': False, 'output': '', 'error': '', 'returncode': None}
        tmp_path = None
        try:
            # Write payload to temp file
            suffix   = self.cli_file_ext if self.cli_file_ext.startswith('.') else f'.{self.cli_file_ext}'
            fd, tmp_path = tempfile.mkstemp(suffix=suffix, prefix='fuzz_')
            with os.fdopen(fd, 'w', encoding='utf-8', errors='replace') as f:
                f.write(payload)

            self.log(f"  file: {tmp_path} ({len(payload)} chars)")

            # Build command
            cmd = self.cli_cmd.split()
            if self.cli_file_flag:
                cmd += [self.cli_file_flag, tmp_path]
            else:
                cmd += [tmp_path]

            proc = subprocess.run(
                cmd,
                capture_output = True,
                timeout        = PROC_TIMEOUT,
                text           = True,
                errors         = 'replace',
            )
            result['returncode'] = proc.returncode
            result['output']     = proc.stdout[:500]
            result['error']      = proc.stderr[:500]
            result['success']    = True
            result['tmp_file']   = tmp_path

            if proc.returncode != 0:
                self.log(f"  Non-zero exit: {proc.returncode}", 'WARN')
                result['crashed'] = True

        except subprocess.TimeoutExpired:
            result['timed_out'] = True
            result['success']   = True
        except Exception as e:
            self.log(f"  file delivery error: {e}", 'ERROR')
            result['error'] = str(e)
        finally:
            # Clean up temp file
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass

        return result

    def _deliver_socket(self, payload: str) -> Dict:
        """
        MODE 4 — socket
        Opens a fresh TCP connection per payload.
        Applies the selected protocol template.
        Works for: vulnserver, redis-cli, FTP servers, SMTP, HTTP, custom protocols.
        """
        result = {'mode': 'socket', 'success': False, 'banner': '', 'response': '', 'error': ''}
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(SOCKET_TIMEOUT)
            s.connect((self.host, self.port))

            # Read banner (most servers send one)
            try:
                banner = s.recv(1024).decode('utf-8', errors='replace').strip()
                result['banner'] = banner
                self.log(f"  banner: {banner[:80]}")
            except socket.timeout:
                pass   # no banner — that's fine

            # Apply protocol template
            template = PROTO_TEMPLATES.get(self.cli_proto, '{payload}')

            # For raw mode, send payload bytes directly without truncation in repr
            if self.cli_proto == 'raw':
                data = payload.encode('utf-8', errors='replace')
            else:
                framed = template.replace('{payload}', payload)
                data   = framed.encode('utf-8', errors='replace')

            self.log(
                f"  socket → {self.host}:{self.port} "
                f"proto={self.cli_proto} ({len(data)} bytes)"
            )
            s.sendall(data)

            # Read response
            try:
                resp = s.recv(4096).decode('utf-8', errors='replace')
                result['response'] = resp[:200]
            except socket.timeout:
                result['response'] = '(no response — possible hang)'

            result['success'] = True

        except ConnectionResetError:
            self.log("  Connection reset — server likely crashed", 'CRASH')
            result['crashed'] = True
            result['success'] = True

        except ConnectionRefusedError:
            self.log("  Connection refused — server down", 'WARN')
            result['server_down'] = True

        except socket.timeout:
            self.log("  Socket timed out — possible hang", 'WARN')
            result['timed_out'] = True
            result['success']   = True

        except Exception as e:
            self.log(f"  Socket error: {e}", 'ERROR')
            result['error'] = str(e)

        finally:
            try:
                s.close()
            except Exception:
                pass

        return result

    # ─────────────────────────────────────────────────────────────────────────
    # run_payload — MAIN INTERFACE (matches crasher.py signature exactly)
    # ─────────────────────────────────────────────────────────────────────────

    def run_payload(
        self,
        payload:        str,
        payload_id:     str,
        payload_type:   str = '',
        commit_method:  str = 'none',   # ignored for CLI — kept for interface compat
    ) -> Dict:
        """
        Deliver one payload via the resolved CLI mode.
        Returns a run record compatible with fuzzer.py's expectations.
        """
        run_rec = {
            'session_id':      self.session_id,
            'payload_id':      payload_id,
            'payload_type':    payload_type,
            'payload_size':    len(payload),
            'payload_preview': repr(payload[:80]),
            'cli_mode':        self._resolved_mode,
            'timestamp':       ts(),
            'deliveries':      [],
            'any_crashed':     False,
        }

        mode = self._resolved_mode

        if mode == 'argv':
            delivery = self._deliver_argv(payload)
        elif mode == 'stdin':
            delivery = self._deliver_stdin(payload)
        elif mode == 'file':
            delivery = self._deliver_file(payload)
        elif mode == 'socket':
            delivery = self._deliver_socket(payload)
        else:
            self.log(f"Unknown mode: {mode}", 'ERROR')
            delivery = {'mode': mode, 'success': False, 'error': 'unknown mode'}

        # Normalise crash flag
        crashed = (
            delivery.get('crashed')     or
            delivery.get('timed_out')   or
            delivery.get('server_down') or
            not delivery.get('success', False)
        )

        delivery['process_alive'] = not crashed
        run_rec['deliveries'].append(delivery)
        run_rec['any_crashed'] = crashed

        self.delivery_log.append(run_rec)
        return run_rec

    # ─────────────────────────────────────────────────────────────────────────
    # CLEANUP
    # ─────────────────────────────────────────────────────────────────────────

    def close(self):
        """Cleanly terminate any persistent REPL process."""
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self.log("REPL process terminated", 'INFO')

    def save_log(self, path: str = None):
        path = path or f"cli_delivery_{self.session_id}.json"
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(self.delivery_log, f, indent=2, ensure_ascii=False)
        self.log(f"Delivery log saved: {path}", 'OK')