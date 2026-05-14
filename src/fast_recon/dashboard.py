import json
import glob
import threading
from pathlib import Path
from datetime import datetime

from flask import Flask, render_template, jsonify, request, send_from_directory

from fast_recon import config, db, enumerator, differ, prober, cloud, takeover, exporter


def create_app(cfg=None):
    cfg = cfg or config.load()
    app = Flask(
        __name__,
        template_folder=Path(__file__).parent / "templates",
        static_folder=Path(__file__).parent / "static",
    )
    app.config["CFG"] = cfg

    _active_scans = {}

    def _store():
        return db.Store(cfg.db_path)

    def _scan_files():
        pattern = str(Path(cfg.output_dir) / "recon_*.json")
        files = sorted(glob.glob(pattern), reverse=True)
        scans = []
        for fp in files:
            name = Path(fp).stem
            ts_part = name.replace("recon_", "")
            try:
                ts = datetime.strptime(ts_part, "%Y-%m-%d_%H%M%S")
            except ValueError:
                ts = None
            try:
                with open(fp) as f:
                    data = json.load(f)
            except (json.JSONDecodeError, IOError):
                data = []
            scans.append({
                "file": Path(fp).name,
                "timestamp": ts.isoformat() if ts else ts_part,
                "display": ts.strftime("%b %d, %Y %H:%M") if ts else ts_part,
                "findings": data,
                "count": len(data),
            })
        return scans

    def _get_targets():
        seeds = Path(cfg.seeds_file)
        if not seeds.exists():
            return []
        return [
            l.strip() for l in seeds.read_text().splitlines()
            if l.strip() and not l.startswith("#")
        ]

    def _save_targets(targets):
        Path(cfg.seeds_file).write_text("\n".join(targets) + "\n")

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/stats")
    def api_stats():
        store = _store()
        data = store.stats()
        store.close()
        scans = _scan_files()
        total_findings = sum(s["count"] for s in scans)
        return jsonify({
            "subdomains": data["total"],
            "domains": len(data["by_domain"]),
            "by_domain": data["by_domain"],
            "total_findings": total_findings,
            "total_scans": len(scans),
            "last_scan": scans[0]["display"] if scans else "never",
        })

    @app.route("/api/targets")
    def api_targets():
        return jsonify(_get_targets())

    @app.route("/api/targets/add", methods=["POST"])
    def api_add_target():
        domain = request.json.get("domain", "").strip().lower()
        if not domain:
            return jsonify({"error": "empty domain"}), 400
        targets = _get_targets()
        if domain not in targets:
            targets.append(domain)
            _save_targets(targets)
        return jsonify({"ok": True, "targets": targets})

    @app.route("/api/targets/remove", methods=["POST"])
    def api_remove_target():
        domain = request.json.get("domain", "").strip().lower()
        targets = _get_targets()
        targets = [t for t in targets if t != domain]
        _save_targets(targets)
        return jsonify({"ok": True, "targets": targets})

    @app.route("/api/scan", methods=["POST"])
    def api_scan():
        domain = request.json.get("domain", "").strip().lower()
        if not domain:
            return jsonify({"error": "no domain"}), 400
        if domain in _active_scans and _active_scans[domain] == "running":
            return jsonify({"status": "already running"})

        def _bg_scan(d):
            _active_scans[d] = "running"
            try:
                store = _store()
                found = enumerator.enumerate(d, cfg.timeout)
                fresh = differ.sync(store, d, found, source="subfinder+amass")
                findings = []
                if fresh:
                    live = prober.probe(fresh, threads=cfg.concurrency, timeout=cfg.timeout)
                    for h in live:
                        findings.append({
                            "type": "service", "title": f"Live: {h.host}",
                            "url": h.url, "status": h.status,
                            "tech": ", ".join(h.tech) if h.tech else "",
                            "domain": d,
                        })
                    vulns = takeover.check(fresh)
                    for v in vulns:
                        findings.append({
                            "type": "takeover", "title": f"Takeover: {v.host}",
                            "host": v.host, "cname": v.cname,
                            "service": v.service, "vulnerable": v.vulnerable,
                            "domain": d,
                        })
                    buckets = cloud.scan(
                        [d], providers=cfg.cloud_providers,
                        suffixes=cfg.permutation_suffixes, rate_limit=cfg.rate_limit,
                    )
                    for b in buckets:
                        findings.append({
                            "type": "bucket", "title": f"Bucket: {b.name}",
                            "name": b.name, "provider": b.provider,
                            "access": b.status, "url": b.url, "domain": d,
                        })
                if findings:
                    exporter.to_json(findings, cfg.output_dir)
                store.close()
                _active_scans[d] = "done"
            except Exception:
                _active_scans[d] = "error"

        t = threading.Thread(target=_bg_scan, args=(domain,), daemon=True)
        t.start()
        return jsonify({"status": "started"})

    @app.route("/api/scan/status")
    def api_scan_status():
        return jsonify(_active_scans)

    @app.route("/api/findings")
    def api_findings():
        scans = _scan_files()
        out = []
        for s in scans:
            for f in s["findings"]:
                f["scan_time"] = s["display"]
                out.append(f)
        return jsonify(out)

    @app.route("/api/subdomains")
    def api_subdomains():
        store = _store()
        domain = request.args.get("domain")
        if domain:
            rows = store.conn.execute(
                "SELECT host, domain, first_seen, last_seen, source "
                "FROM subdomains WHERE domain = ? ORDER BY first_seen DESC",
                (domain,)
            ).fetchall()
        else:
            rows = store.conn.execute(
                "SELECT host, domain, first_seen, last_seen, source "
                "FROM subdomains ORDER BY first_seen DESC"
            ).fetchall()
        store.close()
        return jsonify([dict(r) for r in rows])

    @app.route("/api/scans")
    def api_scans():
        scans = _scan_files()
        return jsonify([{
            "file": s["file"],
            "timestamp": s["timestamp"],
            "display": s["display"],
            "count": s["count"],
            "breakdown": _breakdown(s["findings"]),
        } for s in scans])

    def _breakdown(findings):
        out = {"service": 0, "takeover": 0, "bucket": 0}
        for f in findings:
            t = f.get("type", "")
            if t in out:
                out[t] += 1
        return out

    @app.route("/api/subdomains/delete", methods=["POST"])
    def api_delete_subs():
        hosts = request.json.get("hosts", [])
        if not hosts:
            return jsonify({"error": "no hosts"}), 400
        store = _store()
        store.delete_subdomains(hosts)
        store.close()
        return jsonify({"ok": True, "deleted": len(hosts)})

    @app.route("/api/domain/delete", methods=["POST"])
    def api_delete_domain():
        domain = request.json.get("domain", "").strip()
        if not domain:
            return jsonify({"error": "no domain"}), 400
        store = _store()
        store.delete_domain(domain)
        store.close()
        targets = _get_targets()
        targets = [t for t in targets if t != domain]
        _save_targets(targets)
        return jsonify({"ok": True})

    @app.route("/api/scans/delete", methods=["POST"])
    def api_delete_scan():
        filename = request.json.get("file", "")
        fp = Path(cfg.output_dir) / filename
        if fp.exists():
            fp.unlink()
            return jsonify({"ok": True})
        return jsonify({"error": "not found"}), 404

    @app.route("/api/purge", methods=["POST"])
    def api_purge():
        store = _store()
        store.purge()
        store.close()
        pattern = str(Path(cfg.output_dir) / "recon_*.json")
        for fp in glob.glob(pattern):
            Path(fp).unlink()
        return jsonify({"ok": True})

    return app


def run(host="127.0.0.1", port=8787, cfg=None):
    app = create_app(cfg)
    app.run(host=host, port=port, debug=False)
