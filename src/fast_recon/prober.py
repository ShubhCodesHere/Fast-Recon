import json
import os
import shutil
import subprocess
import tempfile
from collections import namedtuple


ProbeResult = namedtuple(
    "ProbeResult", ["url", "status", "title", "tech", "content_length", "host"]
)


def probe(hosts, threads=20, timeout=120):
    if not hosts or not shutil.which("httpx"):
        return []

    tmp = tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", delete=False, prefix="fr_"
    )
    try:
        tmp.write("\n".join(hosts))
        tmp.close()

        proc = subprocess.run(
            ["httpx", "-l", tmp.name, "-json", "-silent", "-threads", str(threads)],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return []
    finally:
        os.unlink(tmp.name)

    results = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            results.append(ProbeResult(
                url=obj.get("url", ""),
                status=obj.get("status_code", 0),
                title=obj.get("title", ""),
                tech=obj.get("tech", []),
                content_length=obj.get("content_length", 0),
                host=obj.get("host", obj.get("input", "")),
            ))
        except json.JSONDecodeError:
            continue

    return results
