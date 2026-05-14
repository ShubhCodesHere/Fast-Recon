import shutil
import subprocess


def _exec(cmd, timeout=120):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return set(
            line.strip() for line in proc.stdout.splitlines() if line.strip()
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return set()


def subfinder(domain, timeout=120):
    if not shutil.which("subfinder"):
        return set()
    return _exec(["subfinder", "-d", domain, "-silent"], timeout)


def amass(domain, timeout=300):
    if not shutil.which("amass"):
        return set()
    return _exec(["amass", "enum", "-passive", "-d", domain], timeout)


def enumerate(domain, timeout=120):
    subs = set()
    subs |= subfinder(domain, timeout)
    subs |= amass(domain, timeout * 2)
    return subs
