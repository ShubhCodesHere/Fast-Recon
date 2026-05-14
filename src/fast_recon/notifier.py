import time

import requests


def _is_slack(url):
    return "hooks.slack.com" in url


def _discord_embeds(findings):
    embeds = []
    colors = {"takeover": 0xE74C3C, "bucket": 0xF39C12, "service": 0x2ECC71}

    for f in findings[:10]:
        fields = []
        for k, v in f.items():
            if k in ("type", "title"):
                continue
            fields.append({"name": k, "value": str(v)[:1024], "inline": True})

        embeds.append({
            "title": f.get("title", "Finding"),
            "color": colors.get(f.get("type"), 0x95A5A6),
            "fields": fields,
        })

    return {"embeds": embeds}


def _slack_blocks(findings):
    blocks = [{
        "type": "header",
        "text": {"type": "plain_text", "text": "Fast-Recon Alert"},
    }]

    for f in findings[:10]:
        lines = "\n".join(f"*{k}*: {v}" for k, v in f.items() if k != "type")
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": lines},
        })
        blocks.append({"type": "divider"})

    return {"blocks": blocks}


def push(findings, webhook_url):
    if not webhook_url or not findings:
        return

    batches = [findings[i:i + 10] for i in range(0, len(findings), 10)]

    for batch in batches:
        payload = _slack_blocks(batch) if _is_slack(webhook_url) else _discord_embeds(batch)
        try:
            requests.post(webhook_url, json=payload, timeout=10)
        except requests.RequestException:
            pass

        if len(batches) > 1:
            time.sleep(1)
