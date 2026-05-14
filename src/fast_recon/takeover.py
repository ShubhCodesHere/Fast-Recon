import json
import urllib3
from collections import namedtuple
from pathlib import Path

import dns.resolver
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TakeoverHit = namedtuple(
    "TakeoverHit", ["host", "cname", "service", "fingerprint", "vulnerable"]
)

_fp_cache = None


def _load_fps():
    global _fp_cache
    if _fp_cache is not None:
        return _fp_cache
    fp_file = Path(__file__).parent / "fingerprints.json"
    with open(fp_file) as f:
        _fp_cache = json.load(f)
    return _fp_cache


def _get_cname(host):
    try:
        answers = dns.resolver.resolve(host, "CNAME")
        return str(answers[0].target).rstrip(".")
    except Exception:
        return None


def _match(cname, fingerprints):
    lower = cname.lower()
    for entry in fingerprints:
        for pat in entry.get("cnames", []):
            if pat.lower() in lower:
                return entry
    return None


def _body_match(host, text):
    for scheme in ("https", "http"):
        try:
            r = requests.get(
                f"{scheme}://{host}", timeout=8,
                allow_redirects=True, verify=False,
            )
            if text.lower() in r.text.lower():
                return True
        except requests.RequestException:
            continue
    return False


def check(hosts):
    fps = _load_fps()
    hits = []

    for host in hosts:
        cname = _get_cname(host)
        if not cname:
            continue

        svc = _match(cname, fps)
        if not svc:
            continue

        vuln = False
        if svc.get("takeover"):
            vuln = _body_match(host, svc["fingerprint"])

        hits.append(TakeoverHit(
            host=host,
            cname=cname,
            service=svc["service"],
            fingerprint=svc["fingerprint"],
            vulnerable=vuln,
        ))

    return hits
