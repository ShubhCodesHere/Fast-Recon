from dataclasses import dataclass, field
from pathlib import Path

import yaml


DEFAULTS = {
    "seeds_file": "seeds.txt",
    "db_path": "fast_recon.db",
    "webhook_url": "",
    "concurrency": 20,
    "rate_limit": 10,
    "timeout": 120,
    "cloud_providers": ["aws"],
    "output_dir": "output",
    "permutation_suffixes": [
        "staging", "dev", "backup", "assets", "internal",
        "prod", "test", "data", "api", "cdn", "static",
        "logs", "media", "uploads", "private",
    ],
}


@dataclass
class Settings:
    seeds_file: str = DEFAULTS["seeds_file"]
    db_path: str = DEFAULTS["db_path"]
    webhook_url: str = DEFAULTS["webhook_url"]
    concurrency: int = DEFAULTS["concurrency"]
    rate_limit: int = DEFAULTS["rate_limit"]
    timeout: int = DEFAULTS["timeout"]
    cloud_providers: list = field(default_factory=lambda: ["aws"])
    output_dir: str = DEFAULTS["output_dir"]
    permutation_suffixes: list = field(
        default_factory=lambda: DEFAULTS["permutation_suffixes"].copy()
    )


def load(path=None):
    candidates = [
        path,
        Path.cwd() / "config.yaml",
        Path.cwd() / "config.yml",
        Path.home() / ".fast_recon" / "config.yaml",
    ]

    for fp in candidates:
        if fp and Path(fp).is_file():
            with open(fp) as f:
                raw = yaml.safe_load(f) or {}
            merged = {**DEFAULTS, **raw}
            valid = {k: merged[k] for k in Settings.__dataclass_fields__ if k in merged}
            return Settings(**valid)

    return Settings()
