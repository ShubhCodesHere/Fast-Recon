import csv
import json
from datetime import datetime
from pathlib import Path


def _stamp():
    return datetime.now().strftime("%Y-%m-%d_%H%M%S")


def to_json(findings, output_dir="output"):
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    out = Path(output_dir) / f"recon_{_stamp()}.json"
    with open(out, "w") as f:
        json.dump(findings, f, indent=2, default=str)
    return str(out)


def to_csv(findings, output_dir="output"):
    if not findings:
        return None

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    out = Path(output_dir) / f"recon_{_stamp()}.csv"

    keys = list(findings[0].keys())
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for row in findings:
            w.writerow({k: str(row.get(k, "")) for k in keys})

    return str(out)
