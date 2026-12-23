"""Refreshes src/opensecurityaudit/data/end-of-life.json from https://endoflife.date (MIT). Run it before a release."""

from __future__ import annotations

import json
import re
import urllib.request
from datetime import date
from pathlib import Path

PRODUCTS = ["alpine-linux", "amazon-eks", "angular", "aws-lambda", "debian", "django", "dotnet", "go", "laravel", "mysql", "nextjs", "nodejs", "php", "postgresql", "python", "rails", "redis", "ruby", "spring-boot", "ubuntu"]
TARGET = Path(__file__).parents[1] / "src" / "opensecurityaudit" / "data" / "end-of-life.json"


def main() -> None:
    out: dict[str, dict[str, str]] = {}
    for product in PRODUCTS:
        request = urllib.request.Request(f"https://endoflife.date/api/v1/products/{product}/", headers={"User-Agent": "end-of-life-refresh"})
        with urllib.request.urlopen(request, timeout=30) as answer:
            releases = json.load(answer)["result"]["releases"]
        field = "eoasFrom" if product == "aws-lambda" else "eolFrom"  # for Lambda, eolFrom is only the day on which updates are blocked
        out[product] = {r["name"]: r[field] for r in releases if re.fullmatch(r"\d{4}-\d\d-\d\d", r.get(field) or "")}
        if not out[product]:
            raise SystemExit(f"{product}: no dates in the answer")
    TARGET.write_text(json.dumps({"source": "https://endoflife.date", "fetched": date.today().isoformat(), "products": out}, separators=(",", ":"), sort_keys=True) + "\n", "utf-8", newline="\n")
    print(f"{TARGET.name}: {len(out)} products, {TARGET.stat().st_size} bytes")


if __name__ == "__main__":
    main()
