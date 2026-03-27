"""
crash_inspector.py — Windows Debug API Crash Inspector
========================================================
Attaches to a target process BEFORE fuzzing begins and captures
precise crash data when the process dies:

  - CPU register dump (EIP, ESP, EBP, EAX, EBX, ECX, EDX, ESI, EDI)
  - Faulting instruction address
  - Exception code and description
  - Hex dump of memory around the crash location (stack + EIP region)
  - Offset of crash byte within the active payload (for buffer sizing)
  - Which field was being written when the crash occurred

Works alongside the existing monitor.py and fuzzer.py pipeline.
Saves crash_inspector_<session_id>.json after each crash.

Usage (standalone):
  python crash_inspector.py --pid 1234 --session-id abc123
  python crash_inspector.py --window "vulnserver"

Usage (integrated — fuzzer calls this automatically when --inspect flag set):
  python fuzzer.py "vulnserver" --framework cli ... --inspect

Requires: pywin32 (pip install pywin32)
Platform: Windows only — uses Windows Debug API via ctypes + win32api

IMPORTANT: Must run as Administrator for reliable attach on some targets.
"""

import os
import sys
import json
import time
import ctypes
import ctypes.wintypes
import threading
import argparse
from datetime import datetime
from typing import Optional, Dict, List, Tuple

try:
    import win32api
    import win32con
    import win32process
    import win32gui
    import psutil
except ImportError:
    sys.exit("ERROR: pip install pywin32 psutil")


# ══════════════════════════════════════════════════════════════════════════════
# WINDOWS DEBUG API CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

# Debug event codes
EXCEPTION_DEBUG_EVENT       = 1
CREATE_THREAD_DEBUG_EVENT   = 2
CREATE_PROCESS_DEBUG_EVENT  = 3
EXIT_THREAD_DEBUG_EVENT     = 4
EXIT_PROCESS_DEBUG_EVENT    = 5
LOAD_DLL_DEBUG_EVENT        = 6
UNLOAD_DLL_DEBUG_EVENT      = 7
OUTPUT_DEBUG_STRING_EVENT   = 8

# Exception codes
EXCEPTION_ACCESS_VIOLATION          = 0xC0000005
EXCEPTION_ARRAY_BOUNDS_EXCEEDED     = 0xC000008C
EXCEPTION_BREAKPOINT                = 0x80000003
EXCEPTION_DATATYPE_MISALIGNMENT     = 0x80000002
EXCEPTION_FLT_DIVIDE_BY_ZERO       = 0xC000008E
EXCEPTION_ILLEGAL_INSTRUCTION       = 0xC000001D
EXCEPTION_INT_DIVIDE_BY_ZERO       = 0xC0000094
EXCEPTION_INT_OVERFLOW             = 0xC0000095
EXCEPTION_PRIV_INSTRUCTION         = 0xC0000096
EXCEPTION_SINGLE_STEP              = 0x80000004
EXCEPTION_STACK_OVERFLOW           = 0xC00000FD
EXCEPTION_HEAP_CORRUPTION          = 0xC0000374

EXCEPTION_NAMES = {
    EXCEPTION_ACCESS_VIOLATION:      'ACCESS_VIOLATION',
    EXCEPTION_ARRAY_BOUNDS_EXCEEDED: 'ARRAY_BOUNDS_EXCEEDED',
    EXCEPTION_BREAKPOINT:            'BREAKPOINT',
    EXCEPTION_DATATYPE_MISALIGNMENT: 'DATATYPE_MISALIGNMENT',
    EXCEPTION_FLT_DIVIDE_BY_ZERO:   'FLT_DIVIDE_BY_ZERO',
    EXCEPTION_ILLEGAL_INSTRUCTION:   'ILLEGAL_INSTRUCTION',
    EXCEPTION_INT_DIVIDE_BY_ZERO:   'INT_DIVIDE_BY_ZERO',
    EXCEPTION_INT_OVERFLOW:         'INT_OVERFLOW',
    EXCEPTION_PRIV_INSTRUCTION:     'PRIV_INSTRUCTION',
    EXCEPTION_SINGLE_STEP:          'SINGLE_STEP',
    EXCEPTION_STACK_OVERFLOW:       'STACK_OVERFLOW',
    EXCEPTION_HEAP_CORRUPTION:      'HEAP_CORRUPTION',
}

# Debug continuation codes
DBG_CONTINUE                = 0x00010002
DBG_EXCEPTION_NOT_HANDLED   = 0x80010001

# Process access rights
PROCESS_ALL_ACCESS           = 0x1F0FFF
PROCESS_VM_READ              = 0x0010

# Memory read size constants
STACK_DUMP_BYTES   = 256    # bytes to dump from ESP
EIP_DUMP_BYTES     = 64     # bytes to dump around EIP


# ══════════════════════════════════════════════════════════════════════════════
# CTYPES STRUCTURES
# ══════════════════════════════════════════════════════════════════════════════

class EXCEPTION_RECORD(ctypes.Structure):
    pass

EXCEPTION_RECORD._fields_ = [
    ('ExceptionCode',        ctypes.wintypes.DWORD),
    ('ExceptionFlags',       ctypes.wintypes.DWORD),
    ('ExceptionRecord',      ctypes.POINTER(EXCEPTION_RECORD)),
    ('ExceptionAddress',     ctypes.c_void_p),
    ('NumberParameters',     ctypes.wintypes.DWORD),
    ('ExceptionInformation', ctypes.c_ulong * 15),
]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ('ExceptionRecord', EXCEPTION_RECORD),
        ('dwFirstChance',   ctypes.wintypes.DWORD),
    ]


class CONTEXT(ctypes.Structure):
    """x86 CONTEXT structure — register snapshot at exception time."""
    _fields_ = [
        ('ContextFlags', ctypes.wintypes.DWORD),
        ('Dr0',  ctypes.wintypes.DWORD),
        ('Dr1',  ctypes.wintypes.DWORD),
        ('Dr2',  ctypes.wintypes.DWORD),
        ('Dr3',  ctypes.wintypes.DWORD),
        ('Dr6',  ctypes.wintypes.DWORD),
        ('Dr7',  ctypes.wintypes.DWORD),
        # Floating point (skipped)
        ('FloatSave', ctypes.c_byte * 112),
        # Segment registers
        ('SegGs', ctypes.wintypes.DWORD),
        ('SegFs', ctypes.wintypes.DWORD),
        ('SegEs', ctypes.wintypes.DWORD),
        ('SegDs', ctypes.wintypes.DWORD),
        # General purpose registers
        ('Edi',  ctypes.wintypes.DWORD),
        ('Esi',  ctypes.wintypes.DWORD),
        ('Ebx',  ctypes.wintypes.DWORD),
        ('Edx',  ctypes.wintypes.DWORD),
        ('Ecx',  ctypes.wintypes.DWORD),
        ('Eax',  ctypes.wintypes.DWORD),
        ('Ebp',  ctypes.wintypes.DWORD),
        ('Eip',  ctypes.wintypes.DWORD),
        ('SegCs', ctypes.wintypes.DWORD),
        ('EFlags', ctypes.wintypes.DWORD),
        ('Esp',  ctypes.wintypes.DWORD),
        ('SegSs', ctypes.wintypes.DWORD),
    ]

CONTEXT_FULL = 0x00010007  # CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def ts() -> str:
    return datetime.now().isoformat()


def hex_dump(data: bytes, base_addr: int = 0) -> str:
    """
    Format bytes as a readable hex dump.
    16 bytes per line with address, hex, and ASCII columns.
    """
    lines = []
    for i in range(0, len(data), 16):
        chunk    = data[i:i+16]
        addr     = base_addr + i
        hex_part = ' '.join(f'{b:02X}' for b in chunk).ljust(47)
        asc_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'  {addr:08X}  {hex_part}  {asc_part}')
    return '\n'.join(lines)


def read_process_memory(handle, address: int, size: int) -> Optional[bytes]:
    """Read bytes from a process's virtual memory."""
    buf   = ctypes.create_string_buffer(size)
    read  = ctypes.c_size_t(0)
    ok    = ctypes.windll.kernel32.ReadProcessMemory(
        handle,
        ctypes.c_void_p(address),
        buf,
        size,
        ctypes.byref(read),
    )
    if ok and read.value > 0:
        return bytes(buf[:read.value])
    return None


def find_offset_in_payload(payload: str, eip: int) -> Optional[int]:
    """
    Given the EIP value at crash time, search for those 4 bytes
    inside the payload to find the exact stack offset.
    EIP bytes at crash are the 4 bytes that overwrote the return address.
    """
    try:
        eip_bytes = eip.to_bytes(4, 'little')
        # Search in both the raw payload bytes and hex representation
        payload_bytes = payload.encode('latin-1', errors='replace')
        idx = payload_bytes.find(eip_bytes)
        if idx != -1:
            return idx
        # Also try big-endian
        eip_bytes_be = eip.to_bytes(4, 'big')
        idx = payload_bytes.find(eip_bytes_be)
        if idx != -1:
            return idx
    except Exception:
        pass
    return None


def load_crash_log(session_id: str) -> Optional[Dict]:
    """Read the active payload from the fuzzer's crash session file."""
    path = f"crash_session_{session_id}.json"
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            data = json.load(f)
        runs = data.get('runs', [])
        return runs[-1] if runs else None
    except Exception:
        return None


# ══════════════════════════════════════════════════════════════════════════════
# CRASH INSPECTOR
# ══════════════════════════════════════════════════════════════════════════════

class CrashInspector:
    """
    Attaches to a running process via Windows Debug API.
    Captures full register state, memory dumps, and crash context
    whenever an unhandled exception occurs.

    Compatible with fuzzer.py pipeline — reads crash_session_<id>.json
    to correlate crashes with the payload that caused them.
    """

    def __init__(
        self,
        pid:        int,
        session_id: str,
        verbose:    bool = True,
        payload_store: Optional[Dict] = None,
    ):
        self.pid           = pid
        self.session_id    = session_id
        self.verbose       = verbose
        self.payload_store = payload_store or {}  # payload_id → payload string

        self._stop_flag   = threading.Event()
        self._thread:     Optional[threading.Thread] = None
        self._proc_handle = None

        self.crashes: List[Dict] = []
        self.attached = False

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO':  '[INS] ',
            'OK':    '[ OK] ',
            'WARN':  '[WRN] ',
            'ERROR': '[ERR] ',
            'CRASH': '[!!!] ',
        }.get(level, '[INS] ')
        print(f"{prefix}{msg}", flush=True)

    # ─────────────────────────────────────────────────────────────────────────
    # ATTACH
    # ─────────────────────────────────────────────────────────────────────────

    def attach(self) -> bool:
        """Attach to the target process as a debugger."""
        try:
            ok = ctypes.windll.kernel32.DebugActiveProcess(self.pid)
            if not ok:
                err = ctypes.windll.kernel32.GetLastError()
                self.log(
                    f"DebugActiveProcess failed — PID={self.pid} "
                    f"Error={err} (try running as Administrator)",
                    'ERROR'
                )
                return False

            # Open handle for memory reads
            self._proc_handle = ctypes.windll.kernel32.OpenProcess(
                PROCESS_VM_READ, False, self.pid
            )
            if not self._proc_handle:
                self.log("OpenProcess failed — memory dumps unavailable", 'WARN')

            # Prevent debugger from killing target on detach
            ctypes.windll.kernel32.DebugSetProcessKillOnExit(False)

            self.attached = True
            self.log(f"Attached to PID={self.pid}", 'OK')
            return True

        except Exception as e:
            self.log(f"Attach failed: {e}", 'ERROR')
            return False

    def detach(self):
        """Detach from the target process."""
        try:
            if self.attached:
                ctypes.windll.kernel32.DebugActiveProcessStop(self.pid)
                self.attached = False
                self.log("Detached from target process")
            if self._proc_handle:
                ctypes.windll.kernel32.CloseHandle(self._proc_handle)
                self._proc_handle = None
        except Exception as e:
            self.log(f"Detach error: {e}", 'WARN')

    # ─────────────────────────────────────────────────────────────────────────
    # REGISTER CAPTURE
    # ─────────────────────────────────────────────────────────────────────────

    def _capture_registers(self, thread_id: int) -> Optional[Dict]:
        """
        Open a thread handle, call GetThreadContext to get register snapshot.
        Returns dict of register name → hex value.
        """
        try:
            THREAD_GET_CONTEXT = 0x0008
            h_thread = ctypes.windll.kernel32.OpenThread(
                THREAD_GET_CONTEXT, False, thread_id
            )
            if not h_thread:
                return None

            ctx = CONTEXT()
            ctx.ContextFlags = CONTEXT_FULL
            ok = ctypes.windll.kernel32.GetThreadContext(h_thread, ctypes.byref(ctx))
            ctypes.windll.kernel32.CloseHandle(h_thread)

            if not ok:
                return None

            return {
                'EIP': f'0x{ctx.Eip:08X}',
                'ESP': f'0x{ctx.Esp:08X}',
                'EBP': f'0x{ctx.Ebp:08X}',
                'EAX': f'0x{ctx.Eax:08X}',
                'EBX': f'0x{ctx.Ebx:08X}',
                'ECX': f'0x{ctx.Ecx:08X}',
                'EDX': f'0x{ctx.Edx:08X}',
                'ESI': f'0x{ctx.Esi:08X}',
                'EDI': f'0x{ctx.Edi:08X}',
                'EFlags': f'0x{ctx.EFlags:08X}',
                # Raw values for offset calculation
                '_EIP_raw': ctx.Eip,
                '_ESP_raw': ctx.Esp,
                '_EBP_raw': ctx.Ebp,
            }
        except Exception as e:
            self.log(f"Register capture failed: {e}", 'WARN')
            return None

    # ─────────────────────────────────────────────────────────────────────────
    # MEMORY DUMPS
    # ─────────────────────────────────────────────────────────────────────────

    def _capture_memory(self, regs: Dict) -> Dict:
        """
        Read memory around crash point:
          - Stack dump: STACK_DUMP_BYTES from ESP
          - EIP region: EIP_DUMP_BYTES around the faulting instruction
        """
        dumps = {}
        if not self._proc_handle:
            return dumps

        esp_raw = regs.get('_ESP_raw', 0)
        eip_raw = regs.get('_EIP_raw', 0)

        # Stack dump — what's on the stack at crash time
        if esp_raw:
            stack_bytes = read_process_memory(
                self._proc_handle, esp_raw, STACK_DUMP_BYTES
            )
            if stack_bytes:
                dumps['stack_hex_dump'] = hex_dump(stack_bytes, esp_raw)
                dumps['stack_bytes']    = stack_bytes.hex()
                dumps['stack_address']  = f'0x{esp_raw:08X}'

        # EIP region — instructions around the crash point
        if eip_raw:
            # Read before and after EIP for context
            eip_start = max(0, eip_raw - 8)
            eip_bytes  = read_process_memory(
                self._proc_handle, eip_start, EIP_DUMP_BYTES
            )
            if eip_bytes:
                dumps['eip_hex_dump']   = hex_dump(eip_bytes, eip_start)
                dumps['eip_bytes']      = eip_bytes.hex()
                dumps['eip_address']    = f'0x{eip_raw:08X}'

        return dumps

    # ─────────────────────────────────────────────────────────────────────────
    # EXCEPTION HANDLER
    # ─────────────────────────────────────────────────────────────────────────

    def _handle_exception(
        self,
        exc_record: EXCEPTION_RECORD,
        thread_id:  int,
        first_chance: bool,
    ) -> Dict:
        """
        Called when an exception is received.
        Captures all available crash data and correlates with active payload.
        """
        code     = exc_record.ExceptionCode
        address  = exc_record.ExceptionAddress
        exc_name = EXCEPTION_NAMES.get(code, f'UNKNOWN_0x{code:08X}')

        self.log(
            f"Exception: {exc_name} @ 0x{address or 0:08X} "
            f"(first_chance={first_chance})",
            'CRASH'
        )

        # Get registers
        regs = self._capture_registers(thread_id) or {}

        # Get memory dumps
        mem  = self._capture_memory(regs) if regs else {}

        # Correlate with active payload
        active = load_crash_log(self.session_id)
        payload_id   = active.get('payload_id', 'unknown') if active else 'unknown'
        payload_data = self.payload_store.get(payload_id, '')

        # Try to find offset in payload
        eip_raw   = regs.get('_EIP_raw', 0)
        offset    = None
        eip_chars = None
        if eip_raw and payload_data:
            offset = find_offset_in_payload(payload_data, eip_raw)
            # Show what 4 chars are at that offset
            if offset is not None:
                eip_chars = repr(payload_data[offset:offset+4])

        # Access violation specific — read/write fault address
        av_detail = {}
        if code == EXCEPTION_ACCESS_VIOLATION and exc_record.NumberParameters >= 2:
            av_type = 'READ' if exc_record.ExceptionInformation[0] == 0 else 'WRITE'
            av_addr = exc_record.ExceptionInformation[1]
            av_detail = {
                'av_type':    av_type,
                'av_address': f'0x{av_addr:08X}',
            }
            self.log(
                f"  Access violation: {av_type} @ 0x{av_addr:08X}",
                'CRASH'
            )

        # Log register summary
        if regs:
            self.log(
                f"  EIP=0x{regs.get('_EIP_raw',0):08X}  "
                f"ESP=0x{regs.get('_ESP_raw',0):08X}  "
                f"EBP=0x{regs.get('_EBP_raw',0):08X}",
                'CRASH'
            )
            if eip_raw == 0x41414141:
                self.log(
                    "  EIP = 0x41414141 — FULL EIP CONTROL CONFIRMED",
                    'CRASH'
                )
            elif eip_raw == 0x42424242:
                self.log(
                    "  EIP = 0x42424242 — EIP CONTROL CONFIRMED (precision test)",
                    'CRASH'
                )

        if offset is not None:
            self.log(
                f"  Crash offset in payload: byte {offset} "
                f"(chars at that position: {eip_chars})",
                'CRASH'
            )

        crash = {
            'timestamp':        ts(),
            'session_id':       self.session_id,
            'exception_code':   f'0x{code:08X}',
            'exception_name':   exc_name,
            'exception_address': f'0x{address or 0:08X}',
            'first_chance':     first_chance,
            'payload_id':       payload_id,
            'payload_size':     len(payload_data),
            'crash_offset':     offset,
            'eip_chars':        eip_chars,
            'eip_control':      eip_raw in (0x41414141, 0x42424242) if eip_raw else False,
            'registers':        {k: v for k, v in regs.items() if not k.startswith('_')},
            'memory':           mem,
            **av_detail,
        }

        self.crashes.append(crash)
        return crash

    # ─────────────────────────────────────────────────────────────────────────
    # DEBUG LOOP
    # ─────────────────────────────────────────────────────────────────────────

    def _debug_loop(self):
        """
        Main Windows debug event loop.
        Calls WaitForDebugEvent, processes events, calls ContinueDebugEvent.
        Runs in a background thread.
        """
        DEBUG_EVENT_SIZE = 96  # sizeof(DEBUG_EVENT) on x86
        debug_event      = ctypes.create_string_buffer(DEBUG_EVENT_SIZE)

        self.log("Debug loop started", 'OK')

        while not self._stop_flag.is_set():
            # Wait for next debug event (100ms timeout so we can check stop flag)
            got_event = ctypes.windll.kernel32.WaitForDebugEvent(
                debug_event, 100
            )

            if not got_event:
                continue

            # Parse event type and thread ID from buffer
            event_code = ctypes.c_uint.from_buffer_copy(debug_event[:4]).value
            process_id = ctypes.c_uint.from_buffer_copy(debug_event[4:8]).value
            thread_id  = ctypes.c_uint.from_buffer_copy(debug_event[8:12]).value

            cont_status = DBG_CONTINUE

            if event_code == EXCEPTION_DEBUG_EVENT:
                # Parse exception record from event buffer offset 12
                exc_info = EXCEPTION_DEBUG_INFO.from_buffer_copy(debug_event[12:])
                exc_rec  = exc_info.ExceptionRecord
                first    = bool(exc_info.dwFirstChance)
                code     = exc_rec.ExceptionCode

                # Ignore breakpoints — these are normal on process attach
                if code == EXCEPTION_BREAKPOINT:
                    pass
                elif code == EXCEPTION_SINGLE_STEP:
                    pass
                else:
                    # Real exception — capture it
                    self._handle_exception(exc_rec, thread_id, first)

                    if not first:
                        # Second chance = unhandled = process about to die
                        cont_status = DBG_EXCEPTION_NOT_HANDLED
                        self.save_report()

            elif event_code == EXIT_PROCESS_DEBUG_EVENT:
                self.log(f"Target process {process_id} exited", 'INFO')
                self._stop_flag.set()

            # Continue execution
            ctypes.windll.kernel32.ContinueDebugEvent(
                process_id, thread_id, cont_status
            )

        self.log("Debug loop ended")

    # ─────────────────────────────────────────────────────────────────────────
    # PUBLIC API
    # ─────────────────────────────────────────────────────────────────────────

    def start(self) -> bool:
        """Attach and start the debug loop in a background thread."""
        if not self.attach():
            return False
        self._stop_flag.clear()
        self._thread = threading.Thread(target=self._debug_loop, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        """Stop the debug loop and detach."""
        self._stop_flag.set()
        if self._thread:
            self._thread.join(timeout=5)
        self.detach()

    def register_payload(self, payload_id: str, payload: str):
        """
        Register a payload string so the inspector can calculate
        crash offsets when EIP is overwritten.
        Called by fuzzer.py before each payload delivery.
        """
        self.payload_store[payload_id] = payload

    def save_report(self, path: str = None) -> str:
        path = path or f"crash_inspector_{self.session_id}.json"
        with open(path, 'w', encoding='utf-8') as f:
            json.dump({
                'session_id': self.session_id,
                'pid':        self.pid,
                'timestamp':  ts(),
                'total_crashes': len(self.crashes),
                'crashes':    self.crashes,
            }, f, indent=2, ensure_ascii=False)
        self.log(f"Inspector report saved: {path}", 'OK')
        return path

    def print_summary(self):
        print("\n" + "=" * 60)
        print("CRASH INSPECTOR SUMMARY")
        print("=" * 60)
        print(f"  PID          : {self.pid}")
        print(f"  Session      : {self.session_id}")
        print(f"  Total crashes: {len(self.crashes)}")

        for i, c in enumerate(self.crashes, 1):
            print(f"\n  Crash #{i}")
            print(f"    Exception  : {c['exception_name']} @ {c['exception_address']}")
            print(f"    Payload    : {c['payload_id']} ({c['payload_size']:,} chars)")
            if c.get('crash_offset') is not None:
                print(f"    Offset     : byte {c['crash_offset']} in payload")
                print(f"    EIP chars  : {c['eip_chars']}")
            if c.get('eip_control'):
                print(f"    EIP CONTROL: CONFIRMED ← exploit primitive ready")
            regs = c.get('registers', {})
            if regs:
                print(f"    EIP={regs.get('EIP','?')}  ESP={regs.get('ESP','?')}  EBP={regs.get('EBP','?')}")
            if c.get('av_type'):
                print(f"    AV Type    : {c['av_type']} @ {c['av_address']}")
        print("=" * 60)


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description='crash_inspector.py — Windows Debug API Crash Capture',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python crash_inspector.py --pid 1234 --session-id abc123\n"
            "  python crash_inspector.py --window \"vulnserver\"\n\n"
            "Run BEFORE the fuzzer so it is attached before payloads arrive.\n"
            "Requires Administrator for reliable attach on protected processes.\n"
        )
    )
    parser.add_argument('--pid',        type=int, default=None)
    parser.add_argument('--window',     default=None,
                        help='Window title to find PID from')
    parser.add_argument('--session-id', default=None,
                        help='Session ID to correlate with fuzzer payloads')
    parser.add_argument('--quiet',      action='store_true')
    args = parser.parse_args()

    pid        = args.pid
    session_id = args.session_id or datetime.now().strftime('%Y%m%d_%H%M%S')

    if not pid and args.window:
        import win32gui, win32process
        found = []
        def cb(hwnd, _):
            if win32gui.IsWindowVisible(hwnd):
                t = win32gui.GetWindowText(hwnd)
                if t and args.window.lower() in t.lower():
                    _, wpid = win32process.GetWindowThreadProcessId(hwnd)
                    found.append(wpid)
        win32gui.EnumWindows(cb, None)
        pid = found[0] if found else None

    if not pid:
        parser.print_help()
        sys.exit("ERROR: provide --pid or --window")

    inspector = CrashInspector(
        pid        = pid,
        session_id = session_id,
        verbose    = not args.quiet,
    )

    if not inspector.start():
        sys.exit("Failed to attach — try running as Administrator")

    print(f"[INS] Attached to PID={pid} — waiting for crashes (Ctrl+C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[INS] Stopping...")

    inspector.stop()
    inspector.print_summary()
    inspector.save_report()


if __name__ == '__main__':
    main()
