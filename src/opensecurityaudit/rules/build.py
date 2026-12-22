"""Turns flow.yml into plain rules. YAML merge keys are resolved here, because scanners read rules more strictly."""

from __future__ import annotations

import re
from pathlib import Path

import yaml


# Code may write the package in front of a class. A pattern with the short name misses that.
JAVA = {
    "File": "java.io", "FileInputStream": "java.io", "FileOutputStream": "java.io", "FileReader": "java.io", "FileWriter": "java.io", "RandomAccessFile": "java.io", "ObjectInputStream": "java.io", "PrintWriter": "java.io", "Paths": "java.nio.file", "URL": "java.net", "URI": "java.net",
    "Statement": "java.sql", "Connection": "java.sql", "HttpServletRequest": "javax.servlet.http", "HttpServletResponse": "javax.servlet.http", "Cookie": "javax.servlet.http", "XPath": "javax.xml.xpath", "DirContext": "javax.naming.directory", "InitialDirContext": "javax.naming.directory", "JdbcTemplate": "org.springframework.jdbc.core",
}
# Values keep their origin when they pass through a list, a map or a text builder.
PASS_ON = [{"pattern": p, "from": "$V", "to": "$BOX"} for p in ("$BOX.add($V)", "$BOX.addAll($V)", "$BOX.put($K, $V)", "$BOX.append($V)")]
SHARP = [{"pattern": p, "from": "$V", "to": "$BOX"} for p in ("$BOX.Add($V)", "$BOX.Append($V)", "$BOX.AppendFormat(..., $V, ...)")]


def rules() -> dict:
    data = yaml.safe_load(Path(__file__).with_name("flow.yml").read_text("utf-8"))
    out = [{k: v for k, v in rule.items() if v is not None} for rule in data["rules"]]
    for rule in out:
        if "java" in rule["languages"]:
            for key in [k for k in rule if k.startswith("pattern")]:
                rule[key] = _full_names(rule[key], key)
        if rule.get("mode") == "taint" and rule["languages"] in (["java"], ["csharp"]):
            rule["pattern-propagators"] = PASS_ON if rule["languages"] == ["java"] else SHARP
    return {"rules": out}


ANY_OF = {"pattern-either", "pattern-sources", "pattern-sinks", "pattern-sanitizers"}  # in other lists every line has to match


def _full_names(node: object, key: str) -> object:
    if isinstance(node, dict):
        return {k: _full_names(v, k) for k, v in node.items()}
    if not isinstance(node, list):
        return node
    out = []
    for item in node:
        out.append(_full_names(item, ""))
        text = item.get("pattern") if key in ANY_OF and isinstance(item, dict) and len(item) == 1 else None
        long = re.sub(r"(?<![\w.$])(" + "|".join(JAVA) + r")(?=[(. ])", lambda m: f"{JAVA[m.group(1)]}.{m.group(1)}", text) if text else None
        if long and long != text:
            out.append({"pattern": long})
    return out
