"""Runtimes, base images and frameworks whose makers have stopped fixing security flaws."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import date
from pathlib import Path

from ..analyzers import cdk
from ..analyzers.common import Context, hit
from ..core.models import Confidence, Raw

LABELS = {"nodejs": "Node.js", "python": "Python", "php": "PHP", "ruby": "Ruby", "debian": "Debian", "ubuntu": "Ubuntu", "alpine-linux": "Alpine Linux", "postgresql": "PostgreSQL", "mysql": "MySQL", "redis": "Redis", "go": "Go", "dotnet": ".NET", "django": "Django",
          "rails": "Rails", "laravel": "Laravel", "angular": "Angular", "nextjs": "Next.js", "spring-boot": "Spring Boot", "aws-lambda": "The Lambda runtime", "amazon-eks": "Kubernetes on EKS"}
IMAGES = {"node": "nodejs", "python": "python", "php": "php", "ruby": "ruby", "debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine-linux", "postgres": "postgresql", "mysql": "mysql", "redis": "redis", "golang": "go", "dotnet/sdk": "dotnet", "dotnet/aspnet": "dotnet", "dotnet/runtime": "dotnet"}
PACKAGES = {("npm", "next"): "nextjs", ("npm", "@angular/core"): "angular", ("pypi", "django"): "django", ("rubygems", "rails"): "rails", ("packagist", "laravel/framework"): "laravel",
            ("maven", "org.springframework.boot:spring-boot"): "spring-boot", ("maven", "org.springframework.boot:spring-boot-starter"): "spring-boot", ("maven", "org.springframework.boot:spring-boot-starter-parent"): "spring-boot"}
VERSION_FILES = {".nvmrc": "nodejs", ".node-version": "nodejs", ".python-version": "python", ".ruby-version": "ruby", "runtime.txt": "python"}
IMAGE = re.compile(r"""^\s*(?:FROM\s+(?:--platform=\S+\s+)?|(?:-\s+)?image:\s*["']?)(?:(?:docker\.io|public\.ecr\.aws/docker|mcr\.microsoft\.com)/)?(?:library/)?([a-z][\w/-]*):v?(\d+(?:\.\d+)*)""", re.I)
RUNTIME = re.compile(r"""^\s*(?:-\s*)?["']?runtime["']?\s*[:=]\s*["']?((?:nodejs|python|java|dotnet|dotnetcore|ruby|go|provided)[\w.]*)""", re.I)
CLUSTER = re.compile(r"""^\s*(?:version|Version|cluster_version|KubernetesVersion)\s*[:=]\s*["']?(1\.\d{2})["']?\s*$""")


def scan(ctx: Context, parts: list, today: date | None = None) -> list[Raw]:
    dates = json.loads((Path(__file__).parents[1] / "data" / "end-of-life.json").read_text("utf-8"))["products"]
    now = (today or date.today()).isoformat()
    places: dict[tuple[str, str], list[tuple[str, int]]] = {}
    for product, version, file, line in [*_files(ctx), *_parts(parts)]:
        cycle = _cycle(dates.get(product, {}), version)
        if cycle and dates[product][cycle] < now:
            places.setdefault((product, cycle), []).append((file, line))
    out = []
    for (product, cycle), found in sorted(places.items()):
        file, line = found[0]
        more = f" It is used in {len(found)} places." if len(found) > 1 else ""
        out.append(hit("dep.end-of-life", file, line, f"{LABELS[product]} {cycle} gets no security fixes since {dates[product][cycle]}.{more}", conf=Confidence.HIGH, repo=ctx.repo, key=f"{product}@{cycle}"))
    return out


def _cycle(known: dict[str, str], version: str) -> str:
    """`16.20.2` belongs to the line 16, `3.8.1` to 3.8. A bare `3` says too little."""
    numbers = version.split(".")
    return next((name for n in range(len(numbers), 0, -1) if (name := ".".join(numbers[:n])) in known), "") if version[:1].isdigit() else version if version in known else ""


def _files(ctx: Context) -> Iterator[tuple[str, str, str, int]]:
    for file in ctx.repo.files.values():
        if file.text is None or file.copied or file.test:
            continue
        name = file.name.lower()
        if name in VERSION_FILES:
            m = re.match(r"\s*(?:v|python-|ruby-)?(\d+(?:\.\d+)*)\s*$", file.text)
            if m:
                yield VERSION_FILES[name], m.group(1), file.path, 1
            continue
        box, config = "dockerfile" in name or name == "containerfile", file.suffix in (".yml", ".yaml")
        cloud = config and re.search(r"AWS::|^provider:", file.text, re.M) or file.suffix == ".tf" or file.suffix in (".json", ".template") and "AWS::Lambda" in file.text
        cluster = file.suffix == ".tf" and "aws_eks_cluster" in file.text or config and "AWS::EKS::Cluster" in file.text
        if cdk.is_cdk(file):
            for m in re.finditer(r"\bRuntime\.((?:NODEJS|PYTHON|JAVA|DOTNET|RUBY|PROVIDED)\w*)", file.text):
                yield "aws-lambda", _constant(m.group(1)), file.path, file.text.count("\n", 0, m.start()) + 1
        if not (box or config or cloud):
            continue
        for number, row in enumerate(file.lines, 1):
            if len(row) > 300:
                continue
            if (box or config) and (m := IMAGE.match(row)) and m.group(1).lower() in IMAGES:
                yield IMAGES[m.group(1).lower()], m.group(2), file.path, number
            elif cloud and (m := RUNTIME.match(row)):
                yield "aws-lambda", m.group(1).lower(), file.path, number
            elif cluster and (m := CLUSTER.match(row)):
                yield "amazon-eks", m.group(1), file.path, number


def _constant(name: str) -> str:
    """`NODEJS_14_X` stands for nodejs14.x and `PYTHON_3_8` for python3.8."""
    word, _, rest = name.lower().partition("_")
    return word + rest.replace("_", ".")


def _parts(parts: list) -> Iterator[tuple[str, str, str, int]]:
    for part in parts:
        product = PACKAGES.get((part.ecosystem.lower(), part.name.lower()))
        if product and part.version:
            yield product, part.version, part.file, part.line or 1
