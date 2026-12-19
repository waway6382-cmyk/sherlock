#!/usr/bin/env python3
"""Offline Blue Team log detector.

Reads newline-delimited JSON from a file or stdin and writes JSON alerts to
stdout or a file. It does not execute defensive actions or access networks.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Iterator, TextIO


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    title: str
    description: str
    timestamp: str
    evidence: dict[str, object]

    def as_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "timestamp": self.timestamp,
            "evidence": self.evidence,
        }


class BlueTeamDetector:
    """Stateful detector for a small set of high-value attack patterns."""

    def __init__(self, brute_force_threshold: int = 5, window_seconds: int = 300):
        self.brute_force_threshold = brute_force_threshold
        self.window_seconds = window_seconds
        self.failed_logins: dict[str, deque[dict[str, object]]] = defaultdict(deque)

    @staticmethod
    def _timestamp(event: dict[str, object]) -> str:
        value = event.get("timestamp")
        if isinstance(value, str) and value:
            return value
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _text(event: dict[str, object], *names: str) -> str:
        for name in names:
            value = event.get(name)
            if value is not None:
                return str(value).lower()
        return ""

    def _parse_timestamp(self, event: dict[str, object]) -> float:
        value = event.get("timestamp")
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
            except ValueError:
                pass
        return time.time()

    def detect(self, event: dict[str, object]) -> list[Alert]:
        alerts: list[Alert] = []
        event_type = self._text(event, "event_type", "type", "action")
        timestamp = self._timestamp(event)

        if event_type in {"failed_login", "authentication_failure", "login_failed"}:
            user = self._text(event, "user", "username", "account")
            source = self._text(event, "source_ip", "src_ip", "remote_ip")
            key = f"{user}@{source}" if source else user
            now = self._parse_timestamp(event)
            failures = self.failed_logins[key]
            failures.append(event)

            cutoff = now - self.window_seconds
            while failures and self._parse_timestamp(dict(failures[0])) < cutoff:
                failures.popleft()

            if len(failures) >= self.brute_force_threshold:
                alerts.append(
                    Alert(
                        rule_id="BT-001",
                        severity="high",
                        title="Possible brute-force authentication",
                        description=(
                            f"{len(failures)} failed logins for {user or 'unknown user'} "
                            f"from {source or 'unknown source'} within "
                            f"{self.window_seconds} seconds."
                        ),
                        timestamp=timestamp,
                        evidence={
                            "user": user,
                            "source_ip": source,
                            "failure_count": len(failures),
                            "window_seconds": self.window_seconds,
                        },
                    )
                )
                failures.clear()

        process = self._text(event, "process_path", "process", "image")
        if event_type in {"process_start", "process_created", "process_execution"}:
            normalized = process.replace("\\", "/")
            if "/tmp/" in f"/{normalized.strip('/')}" or "/temp/" in f"/{normalized.strip('/')}":
                alerts.append(
                    Alert(
                        rule_id="BT-002",
                        severity="medium",
                        title="Process executed from a temporary directory",
                        description="A process was launched from a commonly abused temporary location.",
                        timestamp=timestamp,
                        evidence={"process": process, "host": event.get("host")},
                    )
                )

        if event_type in {"persistence_created", "scheduled_task", "cron_created"}:
            alerts.append(
                Alert(
                    rule_id="BT-003",
                    severity="high",
                    title="Persistence mechanism created",
                    description="A scheduled task or cron-style persistence mechanism was created.",
                    timestamp=timestamp,
                    evidence={
                        "host": event.get("host"),
                        "user": event.get("user"),
                        "command": event.get("command"),
                    },
                )
            )

        if event_type in {"account_created", "user_created", "local_user_add"}:
            alerts.append(
                Alert(
                    rule_id="BT-004",
                    severity="high",
                    title="New account created",
                    description="A new identity was created and should be verified.",
                    timestamp=timestamp,
                    evidence={
                        "host": event.get("host"),
                        "user": event.get("user"),
                        "actor": event.get("actor"),
                    },
                )
            )

        return alerts


def read_json_lines(stream: Iterable[str]) -> Iterator[dict[str, object]]:
    for line_number, line in enumerate(stream, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            print(
                f"warning: invalid JSON at line {line_number}: {exc.msg}",
                file=sys.stderr,
            )
            continue
        if not isinstance(event, dict):
            print(
                f"warning: line {line_number} is not a JSON object",
                file=sys.stderr,
            )
            continue
        yield event


def run(
    input_stream: TextIO,
    output_stream: TextIO,
    brute_force_threshold: int = 5,
    window_seconds: int = 300,
) -> int:
    detector = BlueTeamDetector(
        brute_force_threshold=brute_force_threshold,
        window_seconds=window_seconds,
    )
    alert_count = 0
    for event in read_json_lines(input_stream):
        for alert in detector.detect(event):
            print(json.dumps(alert.as_dict()), file=output_stream)
            alert_count += 1
    return alert_count


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Detect high-value security patterns in newline-delimited JSON"
    )
    parser.add_argument(
        "input",
        nargs="?",
        help="JSONL input file (defaults to stdin)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="JSONL alert output file (defaults to stdout)",
    )
    parser.add_argument(
        "--brute-force-threshold",
        type=int,
        default=5,
        help="Failed-login count that triggers BT-001 (default: 5)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=300,
        help="Failed-login correlation window in seconds (default: 300)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.brute_force_threshold < 1:
        build_parser().error("--brute-force-threshold must be at least 1")
    if args.window < 1:
        build_parser().error("--window must be at least 1")

    input_stream: TextIO
    output_stream: TextIO
    if args.input:
        input_stream = open(args.input, "r", encoding="utf-8")
    else:
        input_stream = sys.stdin

    if args.output:
        output_stream = open(args.output, "w", encoding="utf-8")
    else:
        output_stream = sys.stdout

    try:
        alert_count = run(
            input_stream,
            output_stream,
            brute_force_threshold=args.brute_force_threshold,
            window_seconds=args.window,
        )
        return 0 if alert_count >= 0 else 1
    finally:
        if input_stream is not sys.stdin:
            input_stream.close()
        if output_stream is not sys.stdout:
            output_stream.close()


if __name__ == "__main__":
    raise SystemExit(main())
