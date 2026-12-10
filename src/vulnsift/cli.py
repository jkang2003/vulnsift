"""Command-line entry point for VulnSift."""

import argparse
import os
import subprocess
import sys

import anthropic
from dotenv import find_dotenv, load_dotenv

from vulnsift import __version__
from vulnsift.context import ContextError, get_context
from vulnsift.scanner import DEFAULT_CONFIGS, ScanError, find_semgrep, run_semgrep
from vulnsift.triage import DEFAULT_MODEL, needs_review, triage_finding


def check_setup() -> bool:
    """Report whether Semgrep and the API key are available. Returns True if both are."""
    ok = True

    semgrep_path = find_semgrep()
    if semgrep_path:
        result = subprocess.run(
            [semgrep_path, "--version"], capture_output=True, text=True
        )
        print(f"[ok]   Semgrep {result.stdout.strip()} found")
    else:
        print("[fail] Semgrep not found. Install it with: pip install semgrep")
        ok = False

    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if key.startswith("sk-ant-"):
        # Never print the key itself, only that it exists.
        print("[ok]   ANTHROPIC_API_KEY is set")
    elif key:
        print("[fail] ANTHROPIC_API_KEY is set but doesn't look like an Anthropic key (should start with sk-ant-)")
        ok = False
    else:
        print("[fail] ANTHROPIC_API_KEY not set. Add it to a .env file in this folder.")
        ok = False

    return ok


def scan(target: str, model: str, configs: tuple[str, ...], limit: int | None) -> int:
    """Run Semgrep on `target`, then have Claude triage each finding."""
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("Error: ANTHROPIC_API_KEY not set. Run `vulnsift check` for help.", file=sys.stderr)
        return 1

    print(f"Scanning {target} with Semgrep ({', '.join(configs)})...")
    try:
        findings = run_semgrep(target, configs)
    except ScanError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    rule_matches = sum(len(f.rule_ids) for f in findings)
    print(f"Semgrep flagged {len(findings)} locations ({rule_matches} rule matches).")
    if not findings:
        return 0
    if limit is not None and len(findings) > limit:
        print(f"Triaging only the first {limit} (--limit).")
        findings = findings[:limit]

    print(f"Asking {model} about each one...\n")
    client = anthropic.Anthropic()
    results = []
    for number, finding in enumerate(findings, start=1):
        print(f"[{number}/{len(findings)}] {finding.location} ... ", end="", flush=True)
        try:
            context = get_context(finding)
            result = triage_finding(client, finding, context, model)
        except ContextError as error:
            result = needs_review(finding, str(error))
        except anthropic.AuthenticationError:
            print("\nError: the API key was rejected. Check ANTHROPIC_API_KEY in .env.", file=sys.stderr)
            return 1
        results.append(result)
        print(result.verdict if result.severity in ("none", "unknown") else f"{result.verdict} ({result.severity})")

    for result in results:
        where = result.finding.location + (f" in {result.function_name}()" if result.function_name else "")
        print(f"\n{result.verdict.upper()}  {where}")
        print(f"  Why: {result.explanation}")
        print(f"  Fix: {result.fix}")

    known_costs = [r.cost_usd for r in results if r.cost_usd is not None]
    tokens_in = sum(r.input_tokens for r in results)
    tokens_out = sum(r.output_tokens for r in results)
    print(f"\nCost: ${sum(known_costs):.4f} ({tokens_in:,} tokens in, {tokens_out:,} out)")
    if len(known_costs) < len(results):
        print("  (Some calls used a model with no price on file, so the real cost is higher.)")
    return 0


def main(argv: list[str] | None = None) -> int:
    # Look for .env starting from the folder vulnsift is run in.
    load_dotenv(find_dotenv(usecwd=True))

    parser = argparse.ArgumentParser(
        prog="vulnsift",
        description="AI-powered triage for security scanner alerts.",
    )
    parser.add_argument("--version", action="version", version=f"vulnsift {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("check", help="Check that Semgrep and your API key are set up")

    scan_parser = subcommands.add_parser("scan", help="Scan code and triage the findings")
    scan_parser.add_argument("path", help="File or folder to scan")
    scan_parser.add_argument(
        "--model", default=DEFAULT_MODEL, help=f"Claude model to use (default: {DEFAULT_MODEL})"
    )
    scan_parser.add_argument(
        "--config",
        action="append",
        help="Semgrep rule set; repeat to use several (default: " + ", ".join(DEFAULT_CONFIGS) + ")",
    )
    scan_parser.add_argument(
        "--limit", type=int, help="Triage at most this many findings (caps the cost)"
    )

    args = parser.parse_args(argv)

    if args.command == "check":
        return 0 if check_setup() else 1
    if args.command == "scan":
        configs = tuple(args.config) if args.config else DEFAULT_CONFIGS
        return scan(args.path, args.model, configs, args.limit)

    return 1
