#!/usr/bin/env python3
"""Generate a SIMULATED labelled dataset of 1-second wireless management-frame windows.

It uses the same columns as logger.py's dataset.csv, so real captures and
simulated windows can be mixed. State clearly in your report which rows are
simulated (src column = SYNTH) and which were captured (src = RULE).

Some attack windows are deliberately low-intensity so they overlap with normal
traffic; this makes the rules-vs-ML comparison meaningful.

Usage:
  python generate_dataset.py --n 400 --out data/synthetic.csv
"""
import argparse
import csv
import os
from datetime import datetime, timedelta, timezone

import numpy as np

from common import CLASSES, CSV_COLS, rule_label


def base_window(rng):
    probe = int(rng.poisson(6))
    if rng.random() < 0.05:                      # occasional busy moment (phones scanning)
        probe += int(rng.poisson(25))
    return {
        "deauth": int(rng.poisson(0.1)),
        "disassoc": int(rng.poisson(0.05)),
        "beacon": int(rng.poisson(35)),
        "probe": probe,
        "auth": int(rng.poisson(0.5)),
        "assoc": int(rng.poisson(0.4)),
        "uniq_bssid": int(rng.integers(3, 12)),
        "rogue": 0,
        "rssi": int(rng.normal(-65, 5)),
    }


def make_window(cls, rng):
    d = base_window(rng)
    low = rng.random() < 0.30                    # 30% low-intensity (hard) attack windows
    if cls == "deauth_flood":
        d["deauth"] = int(rng.integers(4, 25) if low else rng.integers(25, 150))
        d["disassoc"] += int(rng.integers(0, 10))
    elif cls == "beacon_flood":
        u = int(rng.integers(25, 45) if low else rng.integers(45, 160))
        d["uniq_bssid"] = u
        d["beacon"] = int(u * rng.uniform(1, 3))
    elif cls == "probe_flood":
        d["probe"] = int(rng.integers(30, 80) if low else rng.integers(80, 400))
    elif cls == "auth_flood":
        d["auth"] = int(rng.integers(12, 35) if low else rng.integers(35, 200))
        d["assoc"] += int(rng.integers(0, 20))
    elif cls == "evil_twin":
        d["rogue"] = int(rng.integers(1, 6))
        d["beacon"] += int(rng.integers(5, 25))
        d["uniq_bssid"] += 1
    d["total"] = (d["deauth"] + d["disassoc"] + d["beacon"] + d["probe"]
                  + d["auth"] + d["assoc"] + int(rng.poisson(10)))
    return d


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n", type=int, default=400, help="windows per class")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="data/synthetic.csv")
    a = ap.parse_args()

    rng = np.random.default_rng(a.seed)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    t0 = datetime.now(timezone.utc)
    seq = 0
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLS)
        w.writeheader()
        for cls in CLASSES:
            for _ in range(a.n):
                d = make_window(cls, rng)
                row = {"host_utc": (t0 + timedelta(seconds=seq)).isoformat(timespec="milliseconds"),
                       "seq": seq, "ms": seq * 1000, "ch": 6, **d,
                       "device_label": rule_label(d), "src": "SYNTH", "scenario": cls}
                w.writerow(row)
                seq += 1
    print(f"wrote {seq} simulated windows to {a.out}")


if __name__ == "__main__":
    main()
