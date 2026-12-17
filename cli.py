"""Command-line interface for AI DLP Guardrail."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from guardrail import RULES, append_audit_log, export_markdown_report, redact_text


def _print_rules() -> None:
    print(f"{'RULE ID':<14} {'SEVERITY':<10} {'CATEGORY':<22} {'LABEL'}")
    print("-" * 74)
    for rule in RULES:
        print(f"{rule.rule_id:<14} {rule.severity:<10} {rule.category:<22} {rule.label}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ai-dlp-guardrail",
        description="Detect and redact sensitive data before sending text to an AI assistant.",
    )
    input_group = parser.add_mutually_exclusive_group()
    input_group.add_argument("-t", "--text", help="Inline text string to scan.")
    input_group.add_argument("-f", "--file", type=Path, help="Path to a text file to scan.")
    input_group.add_argument("--list-rules", action="store_true", help="List all active detection rules.")

    parser.add_argument(
        "-m",
        "--mode",
        choices=("placeholder", "mask"),
        default="placeholder",
        help="Redaction style: typed placeholders or masked previews (default: placeholder).",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=None,
        help="Optional path to append a privacy-safe JSON audit log entry.",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional path to export a Markdown scan report.",
    )
    parser.add_argument(
        "--only-redacted",
        action="store_true",
        help="Print only the redacted text (useful for piping into other scripts).",
    )

    args = parser.parse_args(argv)

    if args.list_rules:
        _print_rules()
        return 0

    if args.file is not None:
        if not args.file.exists():
            print(f"Error: file not found: {args.file}", file=sys.stderr)
            return 2
        text = args.file.read_text(encoding="utf-8")
        source = str(args.file)
    elif args.text is not None:
        text = args.text
        source = "cli-text"
    else:
        if sys.stdin.isatty():
            parser.print_help()
            return 0
        text = sys.stdin.read()
        source = "stdin"

    result = redact_text(text, mode=args.mode)

    if args.log is not None:
        append_audit_log(result, log_path=args.log, source=source, mode=args.mode)

    if args.report is not None:
        export_markdown_report(result, report_path=args.report, source=source, mode=args.mode)

    if args.only_redacted:
        print(result.redacted_text)
        return 0

    counts = result.counts_by_severity()
    print("=" * 64)
    print(f"AI DLP Guardrail | Status: {'ALLOWED' if result.is_clean else 'REDACTED'}")
    print(f"Risk Score: {result.risk_score}/100 ({result.risk_level})")
    print(
        f"Findings: {len(result.findings)} "
        f"(Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, "
        f"Medium: {counts['MEDIUM']}, Low: {counts['LOW']})"
    )
    print("=" * 64)

    if result.findings:
        print("\nDetected Items (raw values hidden):")
        for f in result.findings:
            print(f"  - [{f.severity:<8}] {f.rule_id} | {f.label} ({f.owasp_ref}) -> {f.masked_preview}")

    print("\nRedacted Output:\n")
    print(result.redacted_text)

    if args.log is not None:
        print(f"\n[Audit log updated: {args.log}]")
    if args.report is not None:
        print(f"[Markdown report saved: {args.report}]")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
