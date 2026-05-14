import sys
import time
from pathlib import Path

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import typer
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, TextColumn
from rich.spinner import Spinner

from fast_recon import config, db, enumerator, differ, prober, cloud, takeover, notifier, exporter

app = typer.Typer(name="fast-recon", add_completion=False, rich_markup_mode="rich")
console = Console(highlight=False, force_terminal=True)

BANNER = """[bold red]
  ___         _     ___
 | __|_ _ ___| |_  | _ \\___ __ ___ _ _
 | _/ _` (_-<|  _| |   / -_) _/ _ \\ ' \\
 |_|\\__,_/__/ \\__| |_|_\\___\\__\\___/_||_|
[/bold red]
 [dim]Framework by @Shubhhacksu | v1.0.0[/dim]
"""


def _banner():
    console.print(BANNER)


def _spin(msg):
    return Progress(TextColumn("  [bold blue]*[/bold blue] {task.description}"), console=console)


def _findings_table(findings):
    tbl = Table(title="Findings", show_lines=True)
    tbl.add_column("Type", style="bold")
    tbl.add_column("Title")
    tbl.add_column("Details")

    palette = {"takeover": "red", "bucket": "yellow", "service": "green"}

    for f in findings:
        ftype = f.get("type", "?")
        color = palette.get(ftype, "white")
        detail = " | ".join(
            f"{k}={v}" for k, v in f.items() if k not in ("type", "title")
        )
        tbl.add_row(f"[{color}]{ftype}[/{color}]", f.get("title", ""), detail)

    console.print(tbl)


def _run_pipeline(cfg, store, targets=None):
    seeds_path = Path(cfg.seeds_file)

    if targets:
        domains = [targets] if isinstance(targets, str) else targets
    elif seeds_path.is_file():
        domains = [
            l.strip() for l in seeds_path.read_text().splitlines()
            if l.strip() and not l.startswith("#")
        ]
    else:
        console.print("[red]no targets - pass --domain or create a seeds file[/red]")
        raise typer.Exit(1)

    all_findings = []

    for domain in domains:
        console.print(f"\n[bold yellow]>> {domain}[/bold yellow]")

        with _spin("") as prog:
            t = prog.add_task("enumerating subdomains...", total=None)
            found = enumerator.enumerate(domain, cfg.timeout)
            prog.update(t, description=f"found {len(found)} subdomains")

        fresh = differ.sync(store, domain, found, source="subfinder+amass")
        if not fresh:
            console.print("  [dim]no new subdomains[/dim]")
            continue

        console.print(f"  [green]+{len(fresh)} new[/green]")

        with _spin("") as prog:
            t = prog.add_task("probing live services...", total=None)
            live = prober.probe(fresh, threads=cfg.concurrency, timeout=cfg.timeout)
            prog.update(t, description=f"{len(live)} live services")

        for hit in live:
            all_findings.append({
                "type": "service",
                "title": f"Live: {hit.host}",
                "url": hit.url, "status": hit.status,
                "tech": ", ".join(hit.tech) if hit.tech else "",
                "domain": domain,
            })

        with _spin("") as prog:
            t = prog.add_task("checking takeover vectors...", total=None)
            vulns = takeover.check(fresh)
            prog.update(t, description=f"{len(vulns)} potential takeovers")

        for v in vulns:
            all_findings.append({
                "type": "takeover",
                "title": f"Takeover: {v.host}",
                "host": v.host, "cname": v.cname,
                "service": v.service, "vulnerable": v.vulnerable,
                "domain": domain,
            })

        with _spin("") as prog:
            t = prog.add_task("scanning cloud assets...", total=None)
            buckets = cloud.scan(
                [domain], providers=cfg.cloud_providers,
                suffixes=cfg.permutation_suffixes, rate_limit=cfg.rate_limit,
            )
            prog.update(t, description=f"{len(buckets)} buckets found")

        for b in buckets:
            all_findings.append({
                "type": "bucket",
                "title": f"Bucket: {b.name}",
                "name": b.name, "provider": b.provider,
                "access": b.status, "url": b.url,
                "domain": domain,
            })

    if all_findings:
        _findings_table(all_findings)
        notifier.push(all_findings, cfg.webhook_url)
        out = exporter.to_json(all_findings, cfg.output_dir)
        console.print(f"\n[dim]saved to {out}[/dim]")

    return all_findings


@app.command()
def scan(
    domain: str = typer.Option(None, "--domain", "-d", help="single domain to scan"),
    config_file: str = typer.Option(None, "--config", "-c", help="path to config.yaml"),
):
    _banner()
    cfg = config.load(config_file)
    store = db.Store(cfg.db_path)
    try:
        _run_pipeline(cfg, store, targets=domain)
    finally:
        store.close()


@app.command()
def watch(
    interval: int = typer.Option(300, "--interval", "-i", help="seconds between scans"),
    config_file: str = typer.Option(None, "--config", "-c"),
):
    _banner()
    cfg = config.load(config_file)
    store = db.Store(cfg.db_path)
    console.print(f"[bold]watching every {interval}s - ctrl+c to stop[/bold]\n")
    try:
        while True:
            _run_pipeline(cfg, store)
            console.print(f"\n[dim]sleeping {interval}s...[/dim]")
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]stopped[/yellow]")
    finally:
        store.close()


@app.command()
def stats(
    config_file: str = typer.Option(None, "--config", "-c"),
):
    _banner()
    cfg = config.load(config_file)
    store = db.Store(cfg.db_path)
    data = store.stats()

    console.print(f"\n[bold]total subdomains:[/bold] {data['total']}\n")

    if data["by_domain"]:
        tbl = Table(title="By Domain")
        tbl.add_column("Domain", style="cyan")
        tbl.add_column("Count", style="green", justify="right")
        for d, c in data["by_domain"].items():
            tbl.add_row(d, str(c))
        console.print(tbl)

    store.close()


@app.command("export")
def export_cmd(
    fmt: str = typer.Option("json", "--format", "-f", help="json or csv"),
    config_file: str = typer.Option(None, "--config", "-c"),
):
    cfg = config.load(config_file)
    store = db.Store(cfg.db_path)
    known = store.known()
    findings = [{"host": h} for h in known]

    out = exporter.to_csv(findings, cfg.output_dir) if fmt == "csv" else exporter.to_json(findings, cfg.output_dir)
    console.print(f"exported {len(findings)} records to {out}")
    store.close()


@app.command()
def init():
    _banner()
    cfg_file = Path("config.yaml")
    seeds_file = Path("seeds.txt")

    if not cfg_file.exists():
        example = Path(__file__).parent.parent.parent / "config.example.yaml"
        if example.exists():
            cfg_file.write_text(example.read_text())
        else:
            cfg_file.write_text(
                "seeds_file: seeds.txt\ndb_path: fast_recon.db\n"
                "webhook_url: \"\"\nconcurrency: 20\nrate_limit: 10\n"
                "cloud_providers:\n  - aws\noutput_dir: output\n"
            )
        console.print("[green][+][/green] config.yaml")

    if not seeds_file.exists():
        seeds_file.write_text("# one domain per line\nexample.com\n")
        console.print("[green][+][/green] seeds.txt")

    console.print("\n[dim]edit config.yaml and seeds.txt, then run: fast-recon scan[/dim]")


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="bind address"),
    port: int = typer.Option(8787, "--port", "-p", help="port number"),
    config_file: str = typer.Option(None, "--config", "-c"),
):
    _banner()
    cfg = config.load(config_file)
    console.print(f"[bold]dashboard at http://{host}:{port}[/bold]\n")
    from fast_recon import dashboard as dash
    dash.run(host=host, port=port, cfg=cfg)


if __name__ == "__main__":
    app()
