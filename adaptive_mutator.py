"""
adaptive_mutator.py — Feedback-Driven Payload Mutation Engine
==============================================================
Sits between the Triage and Amplify phases.
Takes interesting payloads (crashes, hangs, spikes) and generates
mutations guided by what the probe phase observed.

Two levels of adaptation:

  Level 1 — Category weighting
    Tracks which payload categories produce reactions.
    Shifts probability toward productive categories.
    If TC_NULL_* causes spikes but TC_ASCII_* does nothing,
    next round generates more null byte variants.

  Level 2 — Payload mutation
    Takes a payload that caused a reaction and mutates it:
      - Byte flip        : flip individual bits/bytes
      - Boundary insert  : insert edge-case bytes at key positions
      - Length tweak     : ±1, ±2, ±4, ±8 bytes from crash threshold
      - Splice           : combine two interesting payloads
      - Null inject      : inject null bytes at varying positions
      - Category cross   : mix payload types (e.g. null + format string)

Usage (standalone):
  python adaptive_mutator.py --report fuzz_report_20260317.json

Usage (integrated — fuzzer calls this automatically):
  python fuzzer.py "target" ... --adaptive
  The fuzzer passes probe_results into AdaptiveMutator and gets
  a prioritised, mutated payload list back for the amplify phase.

Output:
  adaptive_payloads_<session_id>.json — generated mutation payloads
  category_weights_<session_id>.json  — learned category scores
"""

import os
import sys
import json
import random
import string
import argparse
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from copy import deepcopy


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

# Score weights for triage outcomes
OUTCOME_SCORES = {
    'crash': 10,
    'hang':   6,
    'spike':  3,
    'nothing': 0,
}

# How many mutations to generate per interesting payload
MUTATIONS_PER_PAYLOAD = 8

# Additional mutations for stability-selected seeds by budget mode
STABILITY_MUTATION_BONUS = {
    'conservative': 2,
    'balanced': 4,
    'aggressive': 8,
}

# Mutation operation weights — higher = more likely to be chosen
MUTATION_WEIGHTS = {
    'byte_flip':       10,
    'null_inject':     15,   # highest — best chance at CLI binding bugs
    'boundary_insert': 12,
    'length_tweak':    10,
    'splice':           8,
    'category_cross':  10,
    'highbyte_inject':  9,
    'format_inject':    8,
    'repeat_pattern':   8,
}

# Category prefix map — used to identify payload type from ID
CATEGORY_MAP = {
    'TC_ASCII':   'ascii_flood',
    'TC_EMOJI':   'emoji',
    'TC_NULL':    'null_byte',
    'TC_BIDI':    'unicode',
    'TC_ZALGO':   'unicode',
    'TC_FMTSTR':  'format_string',
    'TC_CYCLIC':  'cyclic',
    'TC_SPECIAL': 'special',
    'TC_SCI':     'scintilla',
    'TC_INT':     'integer',
    'TC_UINT':    'integer',
    'TC_REP':     'repeat',
    'PROTO':      'prototype_pollution',
    'HEAP':       'heap',
    'IPC':        'ipc',
    'GC':         'gc',
    'URL':        'url',
    'LDB':        'leveldb',
    'SIZE':       'size_flood',
    'NULL':       'null_byte',
    'HIGHBYTE':   'highbyte',
    'FMT':        'format_string',
    'CYCLIC':     'cyclic',
}

# Injection bytes for various mutation types
NULL_BYTES      = ['\x00', '\x00\x00', '\x00' * 4]
HIGH_BYTES      = ['\xff', '\xfe', '\xff\xff', '\xff' * 4]
FORMAT_BYTES    = ['%s', '%n', '%x', '%d', '%p', '%s%s%s%n']
BOUNDARY_BYTES  = [
    '\x00', '\xff', '\x7f', '\x80',
    '\x01', '\xfe', '\x41\x41\x41\x41',
    '\n', '\r\n', '\t',
]


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def ts() -> str:
    return datetime.now().isoformat()


def get_category(payload_id: str) -> str:
    """Infer category from payload ID prefix."""
    pid_upper = payload_id.upper()
    for prefix, cat in CATEGORY_MAP.items():
        if pid_upper.startswith(prefix):
            return cat
    return 'unknown'


def weighted_choice(options: Dict[str, int]) -> str:
    """Choose a key from a dict with integer weights."""
    total   = sum(options.values())
    r       = random.randint(0, total - 1)
    running = 0
    for key, weight in options.items():
        running += weight
        if r < running:
            return key
    return list(options.keys())[-1]


# ══════════════════════════════════════════════════════════════════════════════
# MUTATION OPERATIONS
# ══════════════════════════════════════════════════════════════════════════════

def mutate_byte_flip(payload: str) -> str:
    """Flip a random byte in the payload."""
    if not payload:
        return payload
    idx = random.randint(0, len(payload) - 1)
    b   = ord(payload[idx])
    flipped = chr(b ^ (1 << random.randint(0, 7)))
    return payload[:idx] + flipped + payload[idx+1:]


def mutate_null_inject(payload: str) -> str:
    """Inject null bytes at random or strategic positions."""
    null = random.choice(NULL_BYTES)
    strategy = random.choice(['start', 'end', 'middle', 'every_n'])

    if strategy == 'start':
        return null + payload
    elif strategy == 'end':
        return payload + null
    elif strategy == 'middle':
        mid = len(payload) // 2
        return payload[:mid] + null + payload[mid:]
    else:  # every_n
        n      = random.choice([10, 50, 100, 256])
        result = []
        for i, c in enumerate(payload):
            result.append(c)
            if i > 0 and i % n == 0:
                result.append('\x00')
        return ''.join(result)


def mutate_boundary_insert(payload: str) -> str:
    """Insert boundary bytes at beginning, end, or middle."""
    insert = random.choice(BOUNDARY_BYTES)
    pos    = random.choice(['start', 'end', 'middle', 'random'])

    if pos == 'start':
        return insert + payload
    elif pos == 'end':
        return payload + insert
    elif pos == 'middle':
        mid = len(payload) // 2
        return payload[:mid] + insert + payload[mid:]
    else:
        idx = random.randint(0, len(payload))
        return payload[:idx] + insert + payload[idx:]


def mutate_length_tweak(payload: str, threshold: Optional[int] = None) -> str:
    """
    If a crash threshold is known, generate payloads at:
      threshold - 1, threshold + 1, threshold - 4, threshold + 4
    Otherwise just ±1/±4/±8 from current length.
    """
    base = threshold or len(payload)
    delta = random.choice([-8, -4, -2, -1, 1, 2, 4, 8])
    target = max(1, base + delta)

    if len(payload) == 0:
        return 'A' * target

    # Build to target length using base payload as seed
    seed   = payload[0]  # use first char as seed
    result = (seed * target)[:target]
    return result


def mutate_splice(payload_a: str, payload_b: str) -> str:
    """Splice two payloads together at a random cut point."""
    if not payload_a or not payload_b:
        return payload_a or payload_b
    cut_a = random.randint(0, len(payload_a))
    cut_b = random.randint(0, len(payload_b))
    return payload_a[:cut_a] + payload_b[cut_b:]


def mutate_highbyte_inject(payload: str) -> str:
    """Inject high bytes (0xff, 0xfe) at strategic positions."""
    inject = random.choice(HIGH_BYTES)
    pos    = random.randint(0, len(payload))
    return payload[:pos] + inject + payload[pos:]


def mutate_format_inject(payload: str) -> str:
    """Inject format string directives into the payload."""
    fmt = random.choice(FORMAT_BYTES)
    pos = random.randint(0, len(payload))
    return payload[:pos] + fmt + payload[pos:]


def mutate_repeat_pattern(payload: str) -> str:
    """Replace a section with a repeated pattern."""
    patterns = ['AB', 'ABCD', 'AAAA', '\x41\x42\x43\x44', '%s%n']
    pattern  = random.choice(patterns)
    size     = len(payload) or 100
    return (pattern * (size // len(pattern) + 1))[:size]


# ══════════════════════════════════════════════════════════════════════════════
# ADAPTIVE MUTATOR
# ══════════════════════════════════════════════════════════════════════════════

class AdaptiveMutator:
    """
    Analyses probe results and generates targeted mutation payloads.
    Learns which categories are productive and weights future mutations.
    """

    def __init__(self, session_id: str, verbose: bool = True, budget_mode: str = 'balanced'):
        self.session_id = session_id
        self.verbose    = verbose
        self.budget_mode = budget_mode if budget_mode in STABILITY_MUTATION_BONUS else 'balanced'

        # Category scores — accumulated across rounds
        self.category_scores: Dict[str, float] = {}

        # All interesting probe results fed in
        self.interesting: List[Dict] = []

        # Generated mutations
        self.mutations: List[Dict] = []

        # Crash thresholds from amplify phase (payload_id → threshold)
        self.thresholds: Dict[str, int] = {}

        # Payload IDs selected by stability mode (near-crash behavior)
        self.stability_selected_ids = set()

        # Round counter
        self.round = 0

    def log(self, msg: str, level: str = 'INFO'):
        if not self.verbose:
            return
        prefix = {
            'INFO': '[MUT] ',
            'OK':   '[ OK] ',
            'WARN': '[WRN] ',
            'STAT': '[STA] ',
        }.get(level, '[MUT] ')
        print(f"{prefix}{msg}", flush=True)

    # ─────────────────────────────────────────────────────────────────────────
    # LEVEL 1 — CATEGORY WEIGHTING
    # ─────────────────────────────────────────────────────────────────────────

    def ingest_probe_results(self, probe_results: List[Dict]):
        """
        Feed probe results in.
        Updates category scores based on observed outcomes.
        """
        self.interesting = []

        for result in probe_results:
            score = OUTCOME_SCORES.get(
                'crash' if result.get('crashed') else
                'hang'  if result.get('hung')    else
                'spike' if result.get('cpu_spiked') else
                'nothing', 0
            )

            if score > 0 or result.get('stability_selected'):
                self.interesting.append(result)

            if result.get('stability_selected'):
                pid = result.get('payload_id')
                if pid:
                    self.stability_selected_ids.add(pid)

            # Update category score
            cat = get_category(result.get('payload_id', ''))
            if cat not in self.category_scores:
                self.category_scores[cat] = 0.0
            self.category_scores[cat] += score

        self.log(
            f"Ingested {len(probe_results)} results — "
            f"{len(self.interesting)} interesting",
            'OK'
        )
        self._log_category_scores()

    def ingest_amplify_results(self, amplify_results: List[Dict]):
        """Feed amplify phase thresholds for precision length-tweak mutations."""
        for result in amplify_results:
            pid       = result.get('payload_id', '')
            threshold = result.get('threshold_chars')
            if pid and threshold:
                self.thresholds[pid] = threshold
                self.log(f"Threshold registered: {pid} @ {threshold:,} chars")

    def _log_category_scores(self):
        if not self.category_scores:
            return
        self.log("Category scores:", 'STAT')
        sorted_cats = sorted(
            self.category_scores.items(),
            key=lambda x: x[1],
            reverse=True
        )
        for cat, score in sorted_cats:
            if score > 0:
                bar = '█' * min(int(score / 2), 20)
                self.log(f"  {cat:<20} {score:6.1f}  {bar}", 'STAT')

    def get_weighted_categories(self) -> Dict[str, int]:
        """
        Return category weights for mutation selection.
        Categories with higher scores get more mutations.
        Minimum weight of 1 for all known categories.
        """
        weights = {}
        for cat, score in self.category_scores.items():
            weights[cat] = max(1, int(score))
        # Ensure all categories have at least weight 1
        for cat in set(CATEGORY_MAP.values()):
            if cat not in weights:
                weights[cat] = 1
        return weights

    # ─────────────────────────────────────────────────────────────────────────
    # LEVEL 2 — PAYLOAD MUTATION
    # ─────────────────────────────────────────────────────────────────────────

    def _mutate_single(
        self,
        payload: str,
        payload_id: str,
        mutation_op: str,
        second_payload: Optional[str] = None,
    ) -> Tuple[str, str]:
        """
        Apply one mutation operation to a payload.
        Returns (mutated_payload, description).
        """
        threshold = self.thresholds.get(payload_id)

        op_map = {
            'byte_flip':       lambda: (mutate_byte_flip(payload),       'byte flip'),
            'null_inject':     lambda: (mutate_null_inject(payload),     'null byte injection'),
            'boundary_insert': lambda: (mutate_boundary_insert(payload), 'boundary byte insert'),
            'length_tweak':    lambda: (mutate_length_tweak(payload, threshold), f'length tweak (base={threshold or len(payload)})'),
            'splice':          lambda: (mutate_splice(payload, second_payload or payload), 'splice'),
            'highbyte_inject': lambda: (mutate_highbyte_inject(payload), 'high byte inject'),
            'format_inject':   lambda: (mutate_format_inject(payload),   'format string inject'),
            'repeat_pattern':  lambda: (mutate_repeat_pattern(payload),  'repeat pattern'),
        }

        fn = op_map.get(mutation_op)
        if fn:
            try:
                return fn()
            except Exception as e:
                return payload, f'mutation_error: {e}'
        return payload, 'no_op'

    def generate_mutations(self) -> List[Dict]:
        """
        Generate mutation payloads from interesting probe results.
        Returns list of payload dicts compatible with fuzzer.py format.
        """
        self.round     += 1
        self.mutations  = []

        if not self.interesting:
            self.log("No interesting payloads to mutate — skipping", 'WARN')
            return []

        self.log(
            f"Round {self.round}: generating mutations from "
            f"{len(self.interesting)} interesting payloads"
        )

        # Get category weights for this round
        cat_weights = self.get_weighted_categories()

        for base_result in self.interesting:
            pid     = base_result.get('payload_id', 'unknown')
            payload = base_result.get('amplify_seed', '') or base_result.get('payload_id', '')
            outcome = (
                'crash' if base_result.get('crashed')    else
                'hang'  if base_result.get('hung')       else
                'spike' if base_result.get('cpu_spiked') else
                'nothing'
            )

            self.log(f"  Mutating: {pid} ({outcome}, {len(payload):,} chars)")

            # Pick a second payload for splice operations
            other_results = [r for r in self.interesting if r.get('payload_id') != pid]
            second = None
            if other_results:
                second = random.choice(other_results).get('amplify_seed', '')

            mutation_count = MUTATIONS_PER_PAYLOAD
            if pid in self.stability_selected_ids:
                mutation_count += STABILITY_MUTATION_BONUS.get(self.budget_mode, 4)

            # Generate N mutations per payload
            for i in range(mutation_count):
                # Weight mutation ops by category
                op = weighted_choice(MUTATION_WEIGHTS)

                mutated, desc = self._mutate_single(payload, pid, op, second)

                if not mutated:
                    continue

                mut_id = f"{pid}_MUT_{self.round}_{i+1}_{op[:4].upper()}"

                self.mutations.append({
                    'id':          mut_id,
                    'type':        f'Mutation/{outcome}/{op}',
                    'data':        mutated,
                    'hint':        f'Mutated from {pid} via {desc}',
                    'base_id':     pid,
                    'base_outcome': outcome,
                    'mutation_op': op,
                    'round':       self.round,
                    '_seed':       mutated,
                })

        # Deduplicate by content
        seen    = set()
        unique  = []
        for m in self.mutations:
            key = m['data'][:100]  # first 100 chars as dedup key
            if key not in seen:
                seen.add(key)
                unique.append(m)

        self.mutations = unique
        attempted = 0
        for base_result in self.interesting:
            base_pid = base_result.get('payload_id', '')
            attempted += MUTATIONS_PER_PAYLOAD
            if base_pid in self.stability_selected_ids:
                attempted += STABILITY_MUTATION_BONUS.get(self.budget_mode, 4)

        self.log(
            f"Generated {len(self.mutations)} unique mutations "
            f"({max(0, attempted - len(unique))} deduplicated)",
            'OK'
        )
        return self.mutations

    # ─────────────────────────────────────────────────────────────────────────
    # TARGETED GENERATORS — specific attack scenarios
    # ─────────────────────────────────────────────────────────────────────────

    def generate_threshold_probes(self, payload_id: str, threshold: int, seed: str) -> List[Dict]:
        """
        Given a known crash threshold, generate payloads bracketing it:
          threshold - 1, threshold + 1, threshold - 4, threshold + 4, etc.
        Used to precisely identify the buffer boundary.
        """
        probes  = []
        deltas  = [-4, -2, -1, 0, 1, 2, 4, 8, -8]
        base    = seed[0] if seed else 'A'

        for delta in deltas:
            size   = max(1, threshold + delta)
            probe  = (base * size)[:size]
            pid    = f"{payload_id}_THRESH_{'+' if delta >= 0 else ''}{delta}"
            probes.append({
                'id':    pid,
                'type':  'ThresholdProbe',
                'data':  probe,
                'hint':  f'Threshold probe: {threshold} {delta:+d} = {size} chars',
                '_seed': probe,
            })

        self.log(f"Generated {len(probes)} threshold probes around {threshold:,} chars")
        return probes

    def generate_eip_control_probes(self, offset: int) -> List[Dict]:
        """
        Given a confirmed crash offset, generate probes to verify EIP control.
        Puts 0x42424242 (BBBB) at the exact offset so EIP = 0x42424242
        confirms full control.
        """
        probes = []

        # Probe 1: AAAA...BBBB...CCCC
        # A = padding, B = overwrites EIP, C = rest
        padding = 'A' * offset
        eip_bb  = 'BBBB'
        rest    = 'C' * 100
        probes.append({
            'id':    f'EIP_CONTROL_BBBB_OFFSET_{offset}',
            'type':  'EIPControl',
            'data':  padding + eip_bb + rest,
            'hint':  f'EIP control: BBBB at offset {offset}. Verify EIP=0x42424242 in debugger.',
            '_seed': padding + eip_bb + rest,
        })

        # Probe 2: cyclic pattern starting at offset for precise bisection
        import string as smod
        chars   = smod.ascii_uppercase + smod.ascii_lowercase + smod.digits
        pattern = ''
        for i in range(offset + 20):
            a = chars[i // len(chars) % len(chars)]
            b = chars[i % len(chars)]
            pattern += a
        probes.append({
            'id':    f'EIP_CYCLIC_FROM_{offset}',
            'type':  'EIPControl',
            'data':  pattern,
            'hint':  f'Cyclic from offset {offset} — read EIP chars to confirm exact position',
            '_seed': pattern,
        })

        self.log(f"Generated {len(probes)} EIP control probes at offset {offset}")
        return probes

    # ─────────────────────────────────────────────────────────────────────────
    # SAVE / LOAD
    # ─────────────────────────────────────────────────────────────────────────

    def save_mutations(self, path: str = None) -> str:
        path = path or f"adaptive_payloads_{self.session_id}.json"
        with open(path, 'w', encoding='utf-8') as f:
            json.dump({
                'session_id':       self.session_id,
                'round':            self.round,
                'timestamp':        ts(),
                'total_mutations':  len(self.mutations),
                'category_scores':  self.category_scores,
                'thresholds':       self.thresholds,
                'mutations':        [
                    {k: v for k, v in m.items() if k != 'data'}
                    for m in self.mutations
                ],
            }, f, indent=2, ensure_ascii=False)
        self.log(f"Mutations saved: {path}", 'OK')
        return path

    def save_weights(self, path: str = None) -> str:
        path = path or f"category_weights_{self.session_id}.json"
        with open(path, 'w', encoding='utf-8') as f:
            json.dump({
                'session_id':      self.session_id,
                'round':           self.round,
                'timestamp':       ts(),
                'category_scores': self.category_scores,
            }, f, indent=2)
        return path

    def load_weights(self, path: str):
        """Load previously learned weights to continue across sessions."""
        try:
            with open(path) as f:
                data = json.load(f)
            self.category_scores = data.get('category_scores', {})
            self.round           = data.get('round', 0)
            self.log(f"Loaded weights from {path} (round {self.round})", 'OK')
        except Exception as e:
            self.log(f"Could not load weights: {e}", 'WARN')


# ══════════════════════════════════════════════════════════════════════════════
# FUZZER INTEGRATION HELPER
# ══════════════════════════════════════════════════════════════════════════════

def run_adaptive_round(
    probe_results:   List[Dict],
    amplify_results: List[Dict],
    session_id:      str,
    verbose:         bool = True,
) -> List[Dict]:
    """
    One-call helper for fuzzer.py integration.
    Takes probe + amplify results, returns mutation payload list.
    """
    mutator = AdaptiveMutator(session_id=session_id, verbose=verbose)
    mutator.ingest_probe_results(probe_results)
    mutator.ingest_amplify_results(amplify_results)
    mutations = mutator.generate_mutations()
    mutator.save_mutations()
    mutator.save_weights()
    return mutations


# ══════════════════════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description='adaptive_mutator.py — Feedback-Driven Payload Mutation',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adaptive_mutator.py --report fuzz_report_20260317.json\n"
            "  python adaptive_mutator.py --report fuzz_report.json --rounds 3\n\n"
            "Output:\n"
            "  adaptive_payloads_<session>.json — generated mutations\n"
            "  category_weights_<session>.json  — learned scores\n"
        )
    )
    parser.add_argument('--report',    required=True,
                        help='fuzz_report_<session>.json from fuzzer.py')
    parser.add_argument('--rounds',    type=int, default=1,
                        help='Number of mutation rounds (default: 1)')
    parser.add_argument('--weights',   default=None,
                        help='Load previous category weights from file')
    parser.add_argument('--quiet',     action='store_true')
    args = parser.parse_args()

    # Load report
    try:
        with open(args.report) as f:
            report = json.load(f)
    except Exception as e:
        sys.exit(f"Could not load report: {e}")

    session_id      = report.get('session_id', datetime.now().strftime('%Y%m%d_%H%M%S'))
    probe_results   = report.get('probe',   {}).get('results',  [])
    amplify_results = report.get('amplify', {}).get('results',  [])

    print(f"""
╔══════════════════════════════════════════════════════╗
║        Adaptive Mutator — Feedback-Driven Fuzzing    ║
╚══════════════════════════════════════════════════════╝
  Report   : {args.report}
  Session  : {session_id}
  Probe    : {len(probe_results)} results
  Amplify  : {len(amplify_results)} results
  Rounds   : {args.rounds}
""")

    mutator = AdaptiveMutator(
        session_id = session_id,
        verbose    = not args.quiet,
    )

    if args.weights:
        mutator.load_weights(args.weights)

    mutator.ingest_probe_results(probe_results)
    mutator.ingest_amplify_results(amplify_results)

    all_mutations = []
    for r in range(args.rounds):
        print(f"\n--- Round {r+1}/{args.rounds} ---")
        mutations = mutator.generate_mutations()
        all_mutations.extend(mutations)

    mutator.save_mutations()
    mutator.save_weights()

    print(f"""
{'='*55}
  MUTATION SUMMARY
{'='*55}
  Total mutations  : {len(all_mutations)}
  Interesting base : {len(mutator.interesting)} payloads
  Rounds run       : {args.rounds}
  Report saved     : adaptive_payloads_{session_id}.json
  Weights saved    : category_weights_{session_id}.json
{'='*55}
""")


if __name__ == '__main__':
    main()
