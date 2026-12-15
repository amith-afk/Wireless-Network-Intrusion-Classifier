#!/usr/bin/env python3
"""Integrity verifier for evidence.jsonl produced by logger.py.

Checks, for every record:
  1. host chain  : sha256(prev_host_chain + host_utc + '|' + device_line) == chain
  2. device hash : sha256(device line body) == the firmware's own "hash" field
  3. device link : the firmware's "prev" == previous record's hash, and seq increases by 1
     (a firmware reboot restarts the chain at seq 0 / prev = 64 zeros; reported as a new segment)
Also compares the whole-file SHA-256 with evidence.jsonl.sha256 if present.

Usage:
  python verify.py data/evidence.jsonl
  python verify.py data/evidence.jsonl --demo-tamper edit      # alter one record, show detection
  python verify.py data/evidence.jsonl --demo-tamper delete    # delete one record, show detection
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys

ZERO = "0" * 64
MARK = ',"hash":"'


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def split_device(line: str):
    """Return (body, hash) exactly as the firmware computed them."""
    i = line.rfind(MARK)
    if i < 0 or not line.endswith('"}'):
        raise ValueError("no hash field")
    return line[:i], line[i + len(MARK):-2]


def verify(path: str, quiet: bool = False):
    problems = []     # integrity failures (tampering / corruption)
    notes = []        # explainable, non-tampering observations
    segments = 1
    prev_host = ZERO
    prev_dev_hash = None
    prev_seq = None
    total = 0

    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, start=1):
            raw = raw.strip()
            if not raw:
                continue
            total += 1
            try:
                e = json.loads(raw)
                host_utc, dev_line, chain = e["host_utc"], e["device"], e["chain"]
            except (ValueError, KeyError):
                problems.append((n, "record is not valid evidence JSON"))
                continue

            # 1) host chain
            host_ok = sha(prev_host + host_utc + "|" + dev_line) == chain
            if not host_ok:
                problems.append((n, "HOST CHAIN mismatch (timestamp/line altered, or a record before it removed)"))
            prev_host = chain      # use the STORED value so each fault is pinpointed

            # 2) device hash
            try:
                body, dev_hash = split_device(dev_line)
                dev = json.loads(dev_line)
            except ValueError:
                problems.append((n, "device line malformed"))
                continue
            dev_ok = sha(body) == dev_hash
            if not dev_ok:
                problems.append((n, "DEVICE HASH mismatch (record content altered)"))

            # 3) device link
            seq = dev.get("seq")
            if seq == 0 and dev.get("prev") == ZERO:
                if prev_dev_hash is not None:
                    segments += 1          # device rebooted -> new chain segment
                    notes.append((n, "device restarted here (seq 0): new chain segment"))
            elif prev_dev_hash is None:
                notes.append((n, f"log starts mid-chain at device seq {seq}; this first record is the anchor"))
            else:
                link_bad = dev.get("prev") != prev_dev_hash
                seq_bad = seq != prev_seq + 1
                if link_bad or seq_bad:
                    if host_ok and dev_ok and isinstance(seq, int) and seq > prev_seq + 1:
                        # host chain intact -> nothing was removed from the log; the
                        # records were simply never captured (logger not running / data lost)
                        missing = seq - prev_seq - 1
                        notes.append((n, f"CAPTURE GAP: {missing} window(s) never logged between device seq "
                                         f"{prev_seq} and {seq} (logger stopped/restarted or serial data lost); "
                                         f"host chain intact, so not tampering"))
                    else:
                        if link_bad:
                            problems.append((n, "DEVICE LINK broken (previous record missing or reordered)"))
                        if seq_bad:
                            problems.append((n, f"SEQUENCE gap: expected {prev_seq + 1}, found {seq}"))
            prev_dev_hash = dev_hash
            prev_seq = seq

    # whole-file digest
    digest_note = None
    dpath = path + ".sha256"
    if os.path.exists(dpath):
        h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        saved = open(dpath).read().split()[0]
        digest_note = (h == saved)

    if not quiet:
        print(f"File            : {path}")
        print(f"Records checked : {total}   (device chain segments: {segments})")
        if digest_note is None:
            print("File digest     : no .sha256 file found")
        else:
            print("File digest     :", "MATCHES custody record" if digest_note else "DOES NOT MATCH custody record")
        if notes:
            print(f"Notes           : {len(notes)} (explainable, not integrity failures)")
            for n, msg in notes[:20]:
                print(f"   line {n}: {msg}")
        if problems:
            print(f"RESULT          : FAILED - {len(problems)} problem(s)")
            for n, msg in problems[:20]:
                print(f"   line {n}: {msg}")
        else:
            print("RESULT          : PASSED - all records intact" + (" (see notes)" if notes else ""))
    return (not problems and digest_note is not False), problems


def demo_tamper(path: str, mode: str):
    out = os.path.splitext(path)[0] + "_tampered.jsonl"
    shutil.copyfile(path, out)
    lines = open(out, encoding="utf-8").read().splitlines()
    if len(lines) < 5:
        sys.exit("Need at least 5 records for the demo.")
    mid = len(lines) // 2
    if mode == "edit":
        # change the deauth count inside the device line of one record
        new, k = re.subn(r'\\"deauth\\":(\d+)', lambda m: '\\"deauth\\":' + str(int(m.group(1)) + 7), lines[mid], count=1)
        if k == 0:
            sys.exit("could not find a field to edit")
        lines[mid] = new
        print(f"[demo] EDITED record on line {mid + 1}: deauth count increased by 7")
    else:
        removed = lines.pop(mid)
        print(f"[demo] DELETED record on line {mid + 1}")
    open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print(f"[demo] tampered copy written to {out}\n")
    print("--- verifying the ORIGINAL ---")
    verify(path)
    print("\n--- verifying the TAMPERED copy ---")
    ok, _ = verify(out)
    sys.exit(0 if not ok else 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("evidence", help="path to evidence.jsonl")
    ap.add_argument("--demo-tamper", choices=["edit", "delete"], help="demonstrate tamper detection")
    a = ap.parse_args()
    if a.demo_tamper:
        demo_tamper(a.evidence, a.demo_tamper)
    ok, _ = verify(a.evidence)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
