"""
push_to_github.py — Push framework to GitHub
=============================================
Structures all files into the correct repo layout,
writes README, .gitignore, requirements.txt, then pushes.

Set GITHUB_REPO_URL before running.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from datetime import datetime

# ══════════════════════════════════════════════════════════════════════════════
# !! SET THIS BEFORE RUNNING !!
GITHUB_REPO_URL = "https://github.com/Harsh-comp/thickclient_fuzz.git"
# ══════════════════════════════════════════════════════════════════════════════

HERE        = Path(__file__).parent
EXPORT_DIR  = HERE / 'repo_export'
COMMIT_MSG  = f"Update: CLI delivery engine + setup script [{datetime.now().strftime('%Y-%m-%d')}]"

# ── File manifest ─────────────────────────────────────────────────────────────
# (source relative to HERE, dest relative to EXPORT_DIR)
FILES = {
    # Core framework
    'fuzzer.py':              'fuzzer.py',
    'crasher.py':             'crasher.py',
    'electron_crasher.py':    'electron_crasher.py',
    'cli_crasher.py':         'cli_crasher.py',
    'framework_dispatcher.py':'framework_dispatcher.py',
    'monitor.py':             'monitor.py',
    'crash_inspector.py':     'crash_inspector.py',       # NEW
    'adaptive_mutator.py':    'adaptive_mutator.py',      # NEW
    'setup.py':               'setup.py',
    'push_to_github.py':      'push_to_github.py',
    'fuzz_leveldb.py':        'fuzz_leveldb.py',          # NEW

    # Tools (optional — copy if they exist)
    'ipc_monitor.py':         'tools/ipc_monitor.py',
    'field_picker.py':        'tools/field_picker.py',
    'cdp_inspect.py':         'tools/cdp_inspect.py',

    # Payloads
    'payloads/payloads.py':              'payloads/payloads.py',
    'payloads/electron_payloads.py':     'payloads/electron_payloads.py',
    'payloads/postman_crash_payloads.py':'payloads/postman_crash_payloads.py',
}

README = '''# Thick-Client Fuzzing Framework

Automated fuzzing framework targeting Windows desktop applications.
Supports **native Win32**, **Electron/CDP**, and **CLI** targets.

## Architecture

```
fuzzer.py                  <- Main orchestrator (4 phases)
framework_dispatcher.py    <- Routes to correct engine
crasher.py                 <- Native Win32 delivery
electron_crasher.py        <- Electron/CDP delivery
cli_crasher.py             <- Universal CLI delivery
monitor.py                 <- Process crash/hang/CPU monitor
crash_inspector.py         <- Windows Debug API register + hex dump capture
adaptive_mutator.py        <- Feedback-driven payload mutation engine
setup.py                   <- One-command setup
fuzz_leveldb.py            <- Standalone LevelDB CLI fuzzer
```

### New flags

| Flag | Purpose |
|------|---------|
| `--inspect` | Capture EIP, registers, hex dump at crash time |
| `--adaptive` | Generate mutations guided by probe results |
| `--cli-cmd-template` | Wrap payload in command format for any CLI |

## Setup

```cmd
python setup.py
```

## Quick-Start

```cmd
# Vulnserver
vulnserver.exe
python fuzzer.py "vulnserver" --framework cli --cli-mode socket --host 127.0.0.1 --port 9999 --cli-proto vulnserver --payloads payloads\\payloads.py --inspect --adaptive

# Postman
python fuzzer.py "Postman" --framework electron --cdp-port 9222 --commit enter --payloads payloads\\postman_crash_payloads.py --adaptive

# LevelDB standalone
python fuzz_leveldb.py --db C:\\path\\to\\db --mode key
```

## Confirmed Findings

| Target | Finding | Severity |
|--------|---------|----------|
| Postman v12.0.8 | Prototype pollution renderer crash | Critical |
| Postman v12.0.8 | nodeIntegration=true, contextIsolation=false | Critical |
| Notepad++ | Scintilla overflow @ 444,596,330 chars | High |
| vulnserver | Stack overflow TRUN command CWE-121 | Confirmed |

## Requirements

```
pywinauto pywin32 psutil pandas openpyxl websocket-client requests
```

All testing on authorised targets only.
'''

REQUIREMENTS = '''pywinauto>=0.6.8
pywin32>=306
psutil>=5.9.0
pandas>=2.0.0
openpyxl>=3.1.0
websocket-client>=1.6.0
requests>=2.31.0
'''

GITIGNORE = '''# Python
__pycache__/
*.py[cod]
*.pyo
*.pyd
.Python
*.egg-info/
dist/
build/

# Session outputs
fuzz_report_*.json
monitor_session_*.json
ipc_monitor_*.json
session_*.json
crash_session_*.json
cli_delivery_*.json

# Temp
repo_export/
*.tmp
*.log

# VS Code
.vscode/
'''


def run(cmd, cwd=None):
    print(f"  $ {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"  ERROR: {result.stderr.strip()}")
    return result.returncode == 0


def build_export():
    print("\n[1/4] Building export directory...")

    if EXPORT_DIR.exists():
        shutil.rmtree(EXPORT_DIR)
    EXPORT_DIR.mkdir()
    (EXPORT_DIR / 'payloads').mkdir()
    (EXPORT_DIR / 'tools').mkdir()
    (EXPORT_DIR / 'docs').mkdir()

    copied = 0
    skipped = 0
    for src_rel, dst_rel in FILES.items():
        src = HERE / src_rel
        dst = EXPORT_DIR / dst_rel
        if src.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            print(f"  ✓ {src_rel} → {dst_rel}")
            copied += 1
        else:
            print(f"  - {src_rel} (not found, skipping)")
            skipped += 1

    # Write generated files
    (EXPORT_DIR / 'README.md').write_text(README)
    (EXPORT_DIR / 'requirements.txt').write_text(REQUIREMENTS)
    (EXPORT_DIR / '.gitignore').write_text(GITIGNORE)

    print(f"\n  {copied} files copied, {skipped} skipped")


def git_push():
    print("\n[2/4] Initialising git repo...")
    if not (EXPORT_DIR / '.git').exists():
        if not run(['git', 'init'], cwd=EXPORT_DIR): return False
        if not run(['git', 'remote', 'add', 'origin', GITHUB_REPO_URL], cwd=EXPORT_DIR): return False
    else:
        print("  (git repo already exists)")

    print("\n[3/4] Staging files...")
    if not run(['git', 'add', '-A'], cwd=EXPORT_DIR): return False

    print("\n[4/4] Committing and pushing...")
    run(['git', 'commit', '-m', COMMIT_MSG], cwd=EXPORT_DIR)
    return run(['git', 'push', '-u', 'origin', 'main', '--force'], cwd=EXPORT_DIR)


def main():
    if GITHUB_REPO_URL == "https://github.com/YOUR_USERNAME/YOUR_REPO.git":
        print("ERROR: Set GITHUB_REPO_URL at the top of this script before running.")
        sys.exit(1)

    build_export()
    success = git_push()

    if success:
        print(f"\n✓ Pushed to {GITHUB_REPO_URL}")
        print(f"  Export folder: {EXPORT_DIR}")
    else:
        print(f"\n✗ Push failed — check git credentials and repo URL")
        print(f"  Files are ready in: {EXPORT_DIR}")
        print("  You can push manually: cd repo_export && git push")


if __name__ == '__main__':
    main()
