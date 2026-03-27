"""
fuzz_leveldb.py — Standalone LevelDB CLI Fuzzer
=================================================
Runs directly against liderman/leveldb-cli without needing
the full fuzzer framework. Self-contained, no imports needed
beyond standard library.

Usage:
    python fuzz_leveldb.py
    python fuzz_leveldb.py --db C:\path\to\db
    python fuzz_leveldb.py --db C:\path\to\db --mode value
    python fuzz_leveldb.py --db C:\path\to\db --mode both

Modes:
    key    — fuzz the key argument   (default)
    value  — fuzz the value argument
    both   — fuzz both key and value
"""

import subprocess
import sys
import os
import json
import time
import argparse
from datetime import datetime


# ══════════════════════════════════════════════════════════════════════════════
# CONFIG
# ══════════════════════════════════════════════════════════════════════════════

DB_PATH     = r'C:\Users\H661541\Downloads\testdb'
LEVELDB_CLI = 'leveldb-cli'
TIMEOUT     = 10      # seconds per payload before declaring hang
SETTLE      = 0.2     # seconds between payloads


# ══════════════════════════════════════════════════════════════════════════════
# PAYLOADS
# All built lazily — nothing allocated until the test runs
# ══════════════════════════════════════════════════════════════════════════════

def get_payloads():
    return [
        # ── Size floods ───────────────────────────────────────────────────────
        ('SIZE_100',       'Size',       'A' * 100),
        ('SIZE_1K',        'Size',       'A' * 1_000),
        ('SIZE_10K',       'Size',       'A' * 10_000),
        ('SIZE_100K',      'Size',       'A' * 100_000),
        ('SIZE_1M',        'Size',       'A' * 1_000_000),
        ('SIZE_10M',       'Size',       'A' * 10_000_000),

        # ── Null bytes ────────────────────────────────────────────────────────
        # LevelDB C++ handles nulls fine but Go binding may use C-string strlen
        ('NULL_START',     'Null',       '\x00nullbyte'),
        ('NULL_MIDDLE',    'Null',       'key\x00null'),
        ('NULL_END',       'Null',       'keyvalue\x00'),
        ('NULL_ONLY',      'Null',       '\x00'),
        ('NULL_REPEAT',    'Null',       '\x00' * 100),
        ('NULL_MIXED',     'Null',       'A\x00B\x00C\x00D' * 50),

        # ── High bytes / encoding ─────────────────────────────────────────────
        ('HIGHBYTE_FF',    'Encoding',   '\xff' * 500),
        ('HIGHBYTE_FE',    'Encoding',   '\xfe' * 500),
        ('HIGHBYTE_MIXED', 'Encoding',   ''.join(chr(i) for i in range(128, 256)) * 4),
        ('UTF8_EMOJI',     'Encoding',   '😀' * 500),
        ('UTF8_CJK',       'Encoding',   '中文日本語한국어' * 200),
        ('BIDI',           'Encoding',   '\u202e\u202d\u200f\u200e' * 100),
        ('ZALGO',          'Encoding',   'Z̴̧̡̛̗̘̙̜̝̞̟̠A̷̧' * 50),
        ('SURROGATE',      'Encoding',   '\ud800\udfff' * 100),

        # ── Format strings ────────────────────────────────────────────────────
        ('FMT_BASIC',      'FmtStr',     '%s' * 50),
        ('FMT_N',          'FmtStr',     '%n' * 50),
        ('FMT_X',          'FmtStr',     '%x' * 50),
        ('FMT_MIXED',      'FmtStr',     '%s%d%x%n%p%f' * 20),
        ('FMT_LONG',       'FmtStr',     '%' + '9' * 100 + 's'),

        # ── Special characters ────────────────────────────────────────────────
        ('NEWLINES',       'Special',    '\n' * 1000),
        ('CRLF',           'Special',    '\r\n' * 500),
        ('TABS',           'Special',    '\t' * 1000),
        ('BACKSLASH',      'Special',    '\\' * 1000),
        ('QUOTES_SINGLE',  'Special',    "'" * 1000),
        ('QUOTES_DOUBLE',  'Special',    '"' * 1000),
        ('SPACES',         'Special',    ' ' * 10000),
        ('SLASHES',        'Special',    '/' * 1000),
        ('PATH_TRAVERSAL', 'Special',    '../' * 200 + 'etc/passwd'),
        ('NULL_TERM_C',    'Special',    'normal\x00injection'),

        # ── Integer boundaries ────────────────────────────────────────────────
        ('INT_MAX',        'Integer',    '2147483647'),
        ('INT_MIN',        'Integer',    '-2147483648'),
        ('UINT_MAX',       'Integer',    '4294967295'),
        ('INT64_MAX',      'Integer',    '9223372036854775807'),
        ('ZERO',           'Integer',    '0'),
        ('NEG_ONE',        'Integer',    '-1'),
        ('OVERFLOW',       'Integer',    '99999999999999999999999999999999'),

        # ── Cyclic patterns — offset identification ───────────────────────────
        ('CYCLIC_100',     'Cyclic',     'ABCDEFGHIJ' * 10),
        ('CYCLIC_1K',      'Cyclic',     'ABCDEFGHIJ' * 100),
        ('CYCLIC_10K',     'Cyclic',     'ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 385),

        # ── XML / JSON bombs ──────────────────────────────────────────────────
        ('XML_BOMB',       'Structured', '<?xml version="1.0"?>' + '<a>' * 1000 + '</a>' * 1000),
        ('JSON_DEEP',      'Structured', '{' * 1000 + '"k":"v"' + '}' * 1000),
        ('JSON_LARGE',     'Structured', '{"key":"' + 'A' * 100000 + '"}'),

        # ── LevelDB-specific edge cases ───────────────────────────────────────
        ('LDB_EMPTY_KEY',     'LevelDB', ''),
        ('LDB_DOT_KEY',       'LevelDB', '.'),
        ('LDB_DOTDOT_KEY',    'LevelDB', '..'),
        ('LDB_SPACE_KEY',     'LevelDB', '   '),
        ('LDB_BINARY_KEY',    'LevelDB', bytes(range(256)).decode('latin-1')),
        ('LDB_VERY_LONG_KEY', 'LevelDB', 'k' * 65536),    # 64KB key
        ('LDB_MAX_KEY',       'LevelDB', 'k' * 131072),   # 128KB key
    ]


# ══════════════════════════════════════════════════════════════════════════════
# RUNNER
# ══════════════════════════════════════════════════════════════════════════════

def run_payload(db_path, payload_id, payload, mode):
    """
    Run leveldb-cli with payload as key, value, or both.
    Returns result dict.
    """
    result = {
        'id':          payload_id,
        'mode':        mode,
        'size':        len(payload),
        'outcome':     'survived',
        'returncode':  None,
        'error':       '',
        'duration_ms': 0,
        'timestamp':   datetime.now().isoformat(),
    }

    try:
        if mode == 'key':
            cmd = [LEVELDB_CLI, db_path, 'set', payload, 'fuzzvalue']
        elif mode == 'value':
            cmd = [LEVELDB_CLI, db_path, 'set', 'fuzzkey', payload]
        else:  # both
            cmd = [LEVELDB_CLI, db_path, 'set', payload, payload]

        t0   = time.time()
        proc = subprocess.run(
            cmd,
            capture_output = True,
            timeout        = TIMEOUT,
            text           = True,
            errors         = 'replace',
        )
        result['duration_ms'] = int((time.time() - t0) * 1000)
        result['returncode']  = proc.returncode
        result['stdout']      = proc.stdout[:200]
        result['stderr']      = proc.stderr[:200]

        if proc.returncode != 0:
            result['outcome'] = 'CRASH'
            result['error']   = proc.stderr[:200]
        else:
            result['outcome'] = 'survived'

    except subprocess.TimeoutExpired:
        result['outcome']     = 'HANG'
        result['duration_ms'] = TIMEOUT * 1000

    except FileNotFoundError:
        print(f"\n[ERR] leveldb-cli not found on PATH. Is it installed?")
        sys.exit(1)

    except Exception as e:
        result['outcome'] = 'ERROR'
        result['error']   = str(e)

    return result


def run_fuzzer(db_path, mode):
    payloads = get_payloads()
    session  = datetime.now().strftime('%Y%m%d_%H%M%S')
    results  = []

    # Counters
    counts = {'survived': 0, 'CRASH': 0, 'HANG': 0, 'ERROR': 0}

    print(f"""
╔══════════════════════════════════════════════════════╗
║          LevelDB CLI Fuzzer — Standalone             ║
╚══════════════════════════════════════════════════════╝
  Database : {db_path}
  Mode     : {mode}
  Payloads : {len(payloads)}
  Session  : {session}
""")

    for i, (pid, ptype, payload) in enumerate(payloads, 1):
        # Skip empty key in key mode — leveldb-cli won't accept it
        if mode in ('key', 'both') and len(payload) == 0:
            print(f"  [{i:02d}/{len(payloads)}] {pid:<25} SKIPPED (empty key)")
            continue

        size_str = f"{len(payload):>10,} chars"
        print(f"  [{i:02d}/{len(payloads)}] {pid:<25} {ptype:<12} {size_str} ", end='', flush=True)

        result = run_payload(db_path, pid, payload, mode)
        results.append(result)

        outcome = result['outcome']
        counts[outcome] = counts.get(outcome, 0) + 1

        if outcome == 'CRASH':
            print(f"  *** CRASH ***  rc={result['returncode']}  {result['error'][:50]}")
        elif outcome == 'HANG':
            print(f"  *** HANG ***  (>{TIMEOUT}s)")
        elif outcome == 'ERROR':
            print(f"  ERROR: {result['error'][:60]}")
        else:
            print(f"  ok  ({result['duration_ms']}ms)")

        time.sleep(SETTLE)

    # ── Summary ───────────────────────────────────────────────────────────────
    print(f"""
{'='*55}
  RESULTS
{'='*55}
  Survived : {counts['survived']}
  Crashes  : {counts['CRASH']}
  Hangs    : {counts['HANG']}
  Errors   : {counts['ERROR']}
{'='*55}
""")

    if counts['CRASH'] > 0:
        print("  CRASHES FOUND:")
        for r in results:
            if r['outcome'] == 'CRASH':
                print(f"    [{r['id']}] size={r['size']:,}  rc={r['returncode']}")
                print(f"      stderr: {r.get('stderr', '')[:100]}")
        print()

    if counts['HANG'] > 0:
        print("  HANGS FOUND:")
        for r in results:
            if r['outcome'] == 'HANG':
                print(f"    [{r['id']}] size={r['size']:,}")
        print()

    # ── Save report ───────────────────────────────────────────────────────────
    report_path = f"leveldb_fuzz_{session}.json"
    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump({
            'session':  session,
            'db_path':  db_path,
            'mode':     mode,
            'summary':  counts,
            'results':  results,
        }, f, indent=2, ensure_ascii=False)

    print(f"  Report saved: {report_path}")
    return results


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description='Standalone LevelDB CLI fuzzer'
    )
    parser.add_argument('--db',
        default=DB_PATH,
        help=f'Path to LevelDB database (default: {DB_PATH})')
    parser.add_argument('--mode',
        choices=['key', 'value', 'both'],
        default='key',
        help='What to fuzz: key, value, or both (default: key)')
    parser.add_argument('--timeout',
        type=int,
        default=TIMEOUT,
        help=f'Seconds before declaring hang (default: {TIMEOUT})')

    args = parser.parse_args()

    global TIMEOUT
    TIMEOUT = args.timeout

    # Verify database path exists
    if not os.path.exists(args.db):
        print(f"[ERR] Database not found: {args.db}")
        print(f"      Create it first:")
        print(f"      leveldb-cli {args.db} set init ready")
        sys.exit(1)

    run_fuzzer(args.db, args.mode)


if __name__ == '__main__':
    main()