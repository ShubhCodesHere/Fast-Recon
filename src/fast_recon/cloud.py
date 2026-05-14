import time
from collections import namedtuple

import boto3
import requests
from botocore import UNSIGNED
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError


BucketHit = namedtuple("BucketHit", ["name", "provider", "status", "url"])

ANON = BotoConfig(signature_version=UNSIGNED)


def _perms(domain, suffixes):
    base = domain.replace(".", "-")
    short = domain.split(".")[0]
    names = {base, short}

    for s in suffixes:
        names |= {f"{base}-{s}", f"{short}-{s}", f"{s}-{base}", f"{s}-{short}"}

    return names


def _s3(name):
    s3 = boto3.client("s3", config=ANON)
    try:
        s3.head_bucket(Bucket=name)
        return BucketHit(name, "aws-s3", "public", f"https://{name}.s3.amazonaws.com")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "403":
            return BucketHit(name, "aws-s3", "exists-no-access", f"https://{name}.s3.amazonaws.com")
    except Exception:
        pass
    return None


def _azure(name):
    url = f"https://{name}.blob.core.windows.net/$root?comp=list&restype=container"
    try:
        r = requests.get(url, timeout=5)
        if r.status_code == 200:
            return BucketHit(name, "azure-blob", "public", url)
        if r.status_code == 403:
            return BucketHit(name, "azure-blob", "exists-no-access", url)
    except requests.RequestException:
        pass
    return None


def _gcp(name):
    url = f"https://storage.googleapis.com/{name}"
    try:
        r = requests.get(url, timeout=5)
        if r.status_code == 200:
            return BucketHit(name, "gcp-bucket", "public", url)
        if r.status_code == 403:
            return BucketHit(name, "gcp-bucket", "exists-no-access", url)
    except requests.RequestException:
        pass
    return None


def _firebase(name):
    url = f"https://{name}.firebaseio.com/.json"
    try:
        r = requests.get(url, timeout=5)
        if r.status_code == 200 and r.text.strip() != "null":
            return BucketHit(name, "firebase", "public", url)
    except requests.RequestException:
        pass
    return None


PROVIDERS = {
    "aws": _s3,
    "azure": _azure,
    "gcp": _gcp,
    "firebase": _firebase,
}


def scan(domains, providers=None, suffixes=None, rate_limit=10):
    providers = providers or ["aws"]
    suffixes = suffixes or []
    delay = 1.0 / rate_limit if rate_limit else 0

    names = set()
    for d in domains:
        names |= _perms(d, suffixes)

    hits = []
    for name in names:
        for p in providers:
            fn = PROVIDERS.get(p)
            if not fn:
                continue
            hit = fn(name)
            if hit:
                hits.append(hit)
            if delay:
                time.sleep(delay)

    return hits
