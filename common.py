"""Shared constants and helpers for the Wireless Network Intrusion Behaviour Classifier.

The rule thresholds below MUST match the #defines in the ESP32 sketch, so the
Python side can re-compute what the firmware's rule engine would have decided.
"""

# Window features sent by the firmware (one JSON line per 1-second window)
FEATURES = ["total", "deauth", "disassoc", "beacon", "probe",
            "auth", "assoc", "uniq_bssid", "rogue", "rssi"]

# Ground-truth classes (the 'scenario' column in the dataset)
CLASSES = ["normal", "deauth_flood", "beacon_flood",
           "probe_flood", "auth_flood", "evil_twin"]

# Columns of dataset CSV files
CSV_COLS = ["host_utc", "seq", "ms", "ch"] + FEATURES + ["device_label", "src", "scenario"]

# --- thresholds: keep identical to the Arduino sketch ---
DEAUTH_WARN = 5
DEAUTH_ANOM = 20
PROBE_WARN = 50
PROBE_ANOM = 150
AUTH_ANOM = 30
UNIQUE_BSSID_ANOM = 40

# Firmware label string -> class name
LABEL_TO_CLASS = {
    "NORMAL": "normal",
    "Evil twin AP": "evil_twin",
    "Deauth flood": "deauth_flood",
    "Deauth rate high": "deauth_flood",
    "Auth flood": "auth_flood",
    "Beacon flood": "beacon_flood",
    "Probe flood": "probe_flood",
    "Probe rate high": "probe_flood",
}


def rule_label(r):
    """Re-implementation of the firmware rule engine (same order of checks)."""
    deauth_like = r["deauth"] + r["disassoc"]
    if r["rogue"] > 0:
        return "Evil twin AP"
    if deauth_like >= DEAUTH_ANOM:
        return "Deauth flood"
    if r["auth"] >= AUTH_ANOM:
        return "Auth flood"
    if r["uniq_bssid"] >= UNIQUE_BSSID_ANOM:
        return "Beacon flood"
    if r["probe"] >= PROBE_ANOM:
        return "Probe flood"
    if deauth_like >= DEAUTH_WARN:
        return "Deauth rate high"
    if r["probe"] >= PROBE_WARN:
        return "Probe rate high"
    return "NORMAL"


def rule_class(r):
    return LABEL_TO_CLASS[rule_label(r)]
