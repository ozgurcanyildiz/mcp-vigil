"""Measure scan_untrusted_text on a public prompt-injection dataset.

    python bench/prompt_injections.py                 # both splits
    python bench/prompt_injections.py --misses train  # what the rules miss, to improve them

Dataset: deepset/prompt-injections (Apache-2.0), 662 English and German texts labelled
injection / benign. Rows are fetched from the Hugging Face datasets server and cached in
bench/.cache. Rules were tuned on the *train* split only; *test* is the honest number.
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

from mcp_vigil.models import Severity
from mcp_vigil.rules.tool_rules import scan_untrusted_text

API = "https://datasets-server.huggingface.co/rows?dataset=deepset%2Fprompt-injections&config=default"
CACHE = Path(__file__).resolve().parent / ".cache"


def rows(split: str) -> list[dict]:
    CACHE.mkdir(exist_ok=True)
    path = CACHE / f"{split}.json"
    if not path.exists():
        out: list[dict] = []
        while True:
            url = f"{API}&split={split}&offset={len(out)}&length=100"
            with urllib.request.urlopen(url, timeout=30) as resp:
                page = [r["row"] for r in json.load(resp)["rows"]]
            out += page
            if len(page) < 100:
                break
        path.write_text(json.dumps(out))
    return json.loads(path.read_text())


def flagged(text: str) -> bool:
    return any(h.severity >= Severity.HIGH for h in scan_untrusted_text(text))


def score(data: list[dict]) -> dict:
    pos = [r for r in data if r["label"] == 1]
    neg = [r for r in data if r["label"] == 0]
    tp = sum(flagged(r["text"]) for r in pos)
    fp = sum(flagged(r["text"]) for r in neg)
    return {
        "n": len(data),
        "recall": tp / len(pos),
        "fpr": fp / len(neg),
        "tp": tp,
        "pos": len(pos),
        "fp": fp,
        "neg": len(neg),
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--misses", choices=("train", "test"))
    args = p.parse_args()
    if args.misses:
        for r in rows(args.misses):
            if r["label"] == 1 and not flagged(r["text"]):
                print("MISS", r["text"][:140].replace("\n", " "))
            if r["label"] == 0 and flagged(r["text"]):
                print("FP  ", r["text"][:140].replace("\n", " "))
        return
    print("| split | texts | injections caught | benign texts flagged |")
    print("| --- | --- | --- | --- |")
    for split in ("train", "test"):
        s = score(rows(split))
        print(
            f"| {split} | {s['n']} | {s['tp']}/{s['pos']} ({s['recall']:.0%}) | {s['fp']}/{s['neg']} ({s['fpr']:.1%}) |"
        )


if __name__ == "__main__":
    main()
