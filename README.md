# Thick-Client Fuzzing Framework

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
| `--stability-mode` | Prioritize near-crash payloads (hang/CPU/slowdown) for mutation |
| `--stability-threshold` | Near-crash selection threshold (default: 0.45) |
| `--stability-budget` | Mutation intensity for near-crash seeds (conservative/balanced/aggressive) |
| `--cli-cmd-template` | Wrap payload in command format for any CLI |

## Setup

```cmd
python setup.py
```

## Quick-Start

```cmd
# Vulnserver
vulnserver.exe
python fuzzer.py "vulnserver" --framework cli --cli-mode socket --host 127.0.0.1 --port 9999 --cli-proto vulnserver --payloads payloads\payloads.py --inspect --adaptive

# Postman
python fuzzer.py "Postman" --framework electron --cdp-port 9222 --commit enter --payloads payloads\postman_crash_payloads.py --adaptive

# Near-crash guided mutation mode
python fuzzer.py "Postman" --framework electron --cdp-port 9222 --commit enter --payloads payloads\postman_crash_payloads.py --adaptive --stability-mode --stability-threshold 0.45 --stability-budget balanced

# LevelDB standalone
python fuzz_leveldb.py --db C:\path\to\db --mode key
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

## Crash Attribution Output

Each session now also writes `crash_correlation_<session_id>.json` with per-crash mapping to:
- payload id
- input field id/name/index (when available)
- event and delivery timestamps
- confidence score
- optional crash inspector details (exception code/address/offset)
