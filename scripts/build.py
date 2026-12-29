#!/usr/bin/env python3
"""Manifest-driven Quantumult X & Surge ruleset builder.

Converts upstream Surge / MetaCubeX classical rulesets declared in sources.json
simultaneously into:
  - Quantumult X native 3-part rules (TYPE,VALUE,POLICY) in ruleset/
  - Surge RULE-SET 2-part rules (TYPE,VALUE) in ruleset-surge/

Uses Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any

USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
REQUEST_TIMEOUT = 20
MAX_RETRIES = 3

TYPE_MAP: dict[str, str] = {
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "HOST-SUFFIX": "HOST-SUFFIX",
    "DOMAIN": "HOST",
    "HOST": "HOST",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "HOST-KEYWORD": "HOST-KEYWORD",
    "DOMAIN-WILDCARD": "HOST-WILDCARD",
    "HOST-WILDCARD": "HOST-WILDCARD",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP6-CIDR",
    "IP6-CIDR": "IP6-CIDR",
    "IP-ASN": "IP-ASN",
    "GEOIP": "GEOIP",
    "USER-AGENT": "USER-AGENT",
}

QX_TO_SURGE_TYPE_MAP: dict[str, str] = {
    "HOST-SUFFIX": "DOMAIN-SUFFIX",
    "HOST": "DOMAIN",
    "HOST-KEYWORD": "DOMAIN-KEYWORD",
    "HOST-WILDCARD": "DOMAIN-WILDCARD",
    "IP-CIDR": "IP-CIDR",
    "IP6-CIDR": "IP-CIDR6",
    "IP-ASN": "IP-ASN",
    "GEOIP": "GEOIP",
    "USER-AGENT": "USER-AGENT",
}

SURGE_TRAILING_OPTIONS: set[str] = {
    "no-resolve",
    "extended-matching",
    "force-remote-dns",
    "pre-matching",
}

INLINE_COMMENT_RE = re.compile(r"(?://|#)")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclasses.dataclass
class BuildResult:
    name: str
    ok: bool
    upstream_lines: int = 0
    qx_lines: int = 0
    surge_lines: int = 0
    skipped: dict[str, int] = dataclasses.field(default_factory=dict)
    deduped: int = 0
    min_lines: int = 0
    strict: bool = False
    qx_written: bool = False
    surge_written: bool = False
    error: str = ""


def fetch_text(url: str) -> str:
    """Fetch UTF-8 text from url with browser User-Agent, timeout, and retries."""
    last_exc: Exception | None = None
    total_attempts = 1 + MAX_RETRIES
    for attempt in range(1, total_attempts + 1):
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/plain, */*;q=0.8",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                status = getattr(resp, "status", 200)
                if status != 200:
                    raise RuntimeError(f"Unexpected HTTP status {status}")
                raw = resp.read()
                return raw.decode("utf-8-sig")
        except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, RuntimeError) as exc:
            last_exc = exc
            if attempt < total_attempts:
                delay = attempt * 2
                print(
                    f"  [retry {attempt}/{MAX_RETRIES}] {url} failed ({exc}); retrying in {delay}s...",
                    file=sys.stderr,
                )
                time.sleep(delay)
    raise RuntimeError(f"Failed to fetch {url} after {total_attempts} attempts: {last_exc}")


def convert_rules(
    raw_text: str,
    policy: str,
    strict: bool,
) -> tuple[list[str], list[str], int, dict[str, int], int]:
    """Convert upstream rule text to both QX native 3-part and Surge 2-part rules.

    Returns (qx_lines, surge_lines, upstream_active_lines, skipped_counts, deduped_count).
    Raises ValueError on strict-mode validation errors.
    """
    qx_lines: list[str] = []
    surge_lines: list[str] = []
    seen: set[str] = set()
    skipped: collections.Counter[str] = collections.Counter()
    upstream_active = 0
    deduped = 0

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.replace("\r", "").strip()
        if not line or line.startswith(("#", ";", "//")):
            continue

        # Strip inline comments (everything after // or #)
        cleaned = INLINE_COMMENT_RE.split(line, maxsplit=1)[0].strip()
        if not cleaned:
            continue

        upstream_active += 1

        parts = [part.strip() for part in cleaned.split(",")]
        if len(parts) < 2 or not parts[0] or not parts[1]:
            if strict:
                raise ValueError(f"Line {line_no}: malformed rule in strict mode: {cleaned!r}")
            skipped["MALFORMED"] += 1
            continue

        raw_type = parts[0].upper()
        value = parts[1]

        # Strip Surge-only trailing modifiers; policy is supplied per target format
        _ = [
            token
            for token in parts[2:]
            if token and token.lower() not in SURGE_TRAILING_OPTIONS
        ]

        qx_type = TYPE_MAP.get(raw_type)
        if qx_type is None:
            if strict:
                raise ValueError(
                    f"Line {line_no}: unsupported rule type {raw_type!r} in strict mode"
                )
            skipped[raw_type] += 1
            continue

        surge_type = QX_TO_SURGE_TYPE_MAP[qx_type]
        qx_rule = f"{qx_type},{value},{policy}"
        surge_rule = f"{surge_type},{value}"

        if strict:
            qx_lines.append(qx_rule)
            surge_lines.append(surge_rule)
        else:
            if qx_rule in seen:
                deduped += 1
                continue
            seen.add(qx_rule)
            qx_lines.append(qx_rule)
            surge_lines.append(surge_rule)

    if strict and (len(qx_lines) != upstream_active or len(surge_lines) != upstream_active):
        raise ValueError(
            "Strict mode line count mismatch: "
            f"qx={len(qx_lines)}, surge={len(surge_lines)}, upstream={upstream_active}"
        )

    return qx_lines, surge_lines, upstream_active, dict(skipped), deduped


def write_if_changed(target_path: pathlib.Path, content: str) -> bool:
    """Atomically write content only when changed; returns True if file was updated."""
    if target_path.exists():
        existing = target_path.read_text(encoding="utf-8")
        if existing == content:
            return False

    tmp_path = target_path.with_name(f".{target_path.name}.tmp")
    tmp_path.write_text(content, encoding="utf-8", newline="\n")
    tmp_path.replace(target_path)
    return True


def validate_entry(entry: dict[str, Any]) -> tuple[str, str, str, int, bool]:
    name = str(entry.get("name", "")).strip()
    url = str(entry.get("url", "")).strip()
    policy = str(entry.get("policy", "")).strip()
    min_lines = entry.get("min_lines", 1)
    strict = bool(entry.get("strict", False))

    if not name or not SAFE_NAME_RE.match(name) or name in {".", ".."}:
        raise ValueError(f"Invalid source name: {name!r}")
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"Invalid source url for {name!r}: {url!r}")
    if not policy or "," in policy:
        raise ValueError(f"Invalid policy for {name!r}: {policy!r}")
    if not isinstance(min_lines, int) or min_lines < 0:
        raise ValueError(f"Invalid min_lines for {name!r}: {min_lines!r}")

    return name, url, policy, min_lines, strict


def process_source(
    entry: dict[str, Any],
    qx_output_dir: pathlib.Path,
    surge_output_dir: pathlib.Path,
) -> BuildResult:
    raw_name = str(entry.get("name", "<unnamed>"))
    try:
        name, url, policy, min_lines, strict = validate_entry(entry)
    except ValueError as exc:
        return BuildResult(name=raw_name, ok=False, error=str(exc))

    try:
        raw_text = fetch_text(url)
        qx_lines, surge_lines, upstream_active, skipped, deduped = convert_rules(
            raw_text=raw_text,
            policy=policy,
            strict=strict,
        )
        if len(qx_lines) < min_lines or len(surge_lines) < min_lines:
            raise ValueError(
                f"Output line count (qx={len(qx_lines)}, surge={len(surge_lines)}) "
                f"is below min_lines={min_lines}"
            )
        if len(qx_lines) != len(surge_lines):
            raise ValueError(
                f"Dual-output line count mismatch: qx={len(qx_lines)} != surge={len(surge_lines)}"
            )

        qx_content = "\n".join(qx_lines) + "\n"
        surge_content = "\n".join(surge_lines) + "\n"

        qx_written = write_if_changed(qx_output_dir / f"{name}.list", qx_content)
        surge_written = write_if_changed(surge_output_dir / f"{name}.list", surge_content)

        return BuildResult(
            name=name,
            ok=True,
            upstream_lines=upstream_active,
            qx_lines=len(qx_lines),
            surge_lines=len(surge_lines),
            skipped=skipped,
            deduped=deduped,
            min_lines=min_lines,
            strict=strict,
            qx_written=qx_written,
            surge_written=surge_written,
        )
    except Exception as exc:
        return BuildResult(
            name=name,
            ok=False,
            min_lines=min_lines,
            strict=strict,
            error=str(exc),
        )


def print_summary(results: list[BuildResult]) -> None:
    print("\n=== Quantumult X & Surge Ruleset Build Summary ===")
    header = (
        f"{'NAME':<16} {'STATUS':<6} {'STRICT':<6} {'UPSTREAM':>9} "
        f"{'QX':>9} {'SURGE':>9} {'MIN':>6} {'DEDUP':>6} {'SKIPPED'}"
    )
    print(header)
    print("-" * len(header))
    for r in results:
        status = "OK" if r.ok else "FAIL"
        strict_str = "yes" if r.strict else "no"
        skipped_str = (
            ", ".join(f"{k}:{v}" for k, v in sorted(r.skipped.items()))
            if r.skipped
            else "-"
        )
        print(
            f"{r.name:<16} {status:<6} {strict_str:<6} {r.upstream_lines:>9} "
            f"{r.qx_lines:>9} {r.surge_lines:>9} {r.min_lines:>6} {r.deduped:>6} {skipped_str}"
        )
        if not r.ok:
            print(f"  -> ERROR: {r.error} (existing output files in ruleset/ & ruleset-surge/ preserved)")

    failed = [r for r in results if not r.ok]
    print("-" * len(header))
    print(f"Total: {len(results)} | Succeeded: {len(results) - len(failed)} | Failed: {len(failed)}")


def main(argv: list[str] | None = None) -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Build Quantumult X and Surge rulesets from sources.json"
    )
    parser.add_argument(
        "--sources",
        type=pathlib.Path,
        default=repo_root / "sources.json",
        help="Path to sources.json manifest",
    )
    parser.add_argument(
        "--output-dir",
        type=pathlib.Path,
        default=repo_root / "ruleset",
        help="Directory to write generated Quantumult X .list files",
    )
    parser.add_argument(
        "--surge-output-dir",
        type=pathlib.Path,
        default=repo_root / "ruleset-surge",
        help="Directory to write generated Surge RULE-SET .list files",
    )
    args = parser.parse_args(argv)

    if not args.sources.is_file():
        print(f"ERROR: Manifest file not found: {args.sources}", file=sys.stderr)
        return 1

    try:
        entries = json.loads(args.sources.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Failed to parse {args.sources}: {exc}", file=sys.stderr)
        return 1

    if not isinstance(entries, list) or not entries:
        print(f"ERROR: {args.sources} must be a non-empty JSON array", file=sys.stderr)
        return 1

    args.output_dir.mkdir(parents=True, exist_ok=True)
    args.surge_output_dir.mkdir(parents=True, exist_ok=True)

    results: list[BuildResult] = []
    seen_names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            results.append(BuildResult(name="<invalid>", ok=False, error="Entry must be a JSON object"))
            continue
        name = str(entry.get("name", "")).strip()
        if name in seen_names:
            results.append(BuildResult(name=name, ok=False, error=f"Duplicate entry name: {name!r}"))
            continue
        if name:
            seen_names.add(name)

        print(f"Processing [{name or '<unnamed>'}] ...")
        result = process_source(entry, args.output_dir, args.surge_output_dir)
        results.append(result)

    print_summary(results)
    return 1 if any(not r.ok for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
