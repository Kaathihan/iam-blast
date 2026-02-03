"""Command-line interface for iam-blast."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from iam_blast import __version__
from iam_blast.auditor import audit_tenant, build_offboard_report, parse_iso_dt
from iam_blast.fixtures import generate_sample_tenant
from iam_blast.graph import IdentityGraph
from iam_blast.ingest import load_tenant, save_tenant
from iam_blast.report import (
    format_audit_json,
    format_audit_markdown,
    format_audit_text,
    format_offboard_markdown,
    format_offboard_text,
    format_path_json,
    format_path_text,
    write_text_file,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iam-blast",
        description="IAM & Tenant Blast-Radius Graph Explorer for MSPs (Entra ID / M365 & AD exports).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init-sample
    p_init = subparsers.add_parser(
        "init-sample",
        help="Generate a realistic multi-tier Entra ID / M365 sample tenant JSON export.",
    )
    p_init.add_argument(
        "--out",
        required=True,
        help="Output path for the generated tenant JSON file.",
    )

    # path
    p_path = subparsers.add_parser(
        "path",
        help="Find the shortest privilege escalation path from a user/guest/app to a target role.",
    )
    p_path.add_argument("--input", required=True, help="Path to tenant export JSON.")
    p_path.add_argument("--from", dest="source", required=True, help="Source UPN, display name, or ID.")
    p_path.add_argument("--to", dest="target", required=True, help="Target directory role (e.g. 'Global Administrator').")
    p_path.add_argument("--json", action="store_true", dest="as_json", help="Output result as JSON.")
    p_path.add_argument("--cache", help="Optional SQLite cache file path.")

    # offboard
    p_off = subparsers.add_parser(
        "offboard",
        help="Generate a prioritized MSP offboarding blast-radius checklist for a user.",
    )
    p_off.add_argument("--input", required=True, help="Path to tenant export JSON.")
    p_off.add_argument("--user", required=True, help="Target user UPN, display name, or ID.")
    p_off.add_argument("--md", help="Optional path to write Markdown offboarding checklist.")
    p_off.add_argument("--cache", help="Optional SQLite cache file path.")

    # audit
    p_audit = subparsers.add_parser(
        "audit",
        help="Run a tenant hygiene and shadow-admin blast-radius audit.",
    )
    p_audit.add_argument("--input", required=True, help="Path to tenant export JSON.")
    p_audit.add_argument("--md", help="Optional path to write Markdown audit report.")
    p_audit.add_argument("--json", dest="json_out", help="Optional path to write JSON audit report.")
    p_audit.add_argument("--as-of", help="Optional ISO-8601 reference timestamp for expiry/staleness checks.")
    p_audit.add_argument("--cache", help="Optional SQLite cache file path.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init-sample":
            tenant = generate_sample_tenant()
            out_path = save_tenant(tenant, args.out)
            print(f"Sample tenant written to {out_path} ({len(tenant.users)} users, {len(tenant.groups)} groups, {len(tenant.apps)} apps)")
            return 0

        if args.command == "path":
            tenant = load_tenant(args.input)
            graph = IdentityGraph.from_tenant(tenant, cache_path=args.cache)
            esc_path = graph.find_shortest_path(args.source, args.target)
            if args.as_json:
                print(format_path_json(esc_path, args.source, args.target))
            else:
                print(format_path_text(esc_path, args.source, args.target))
            return 0

        if args.command == "offboard":
            tenant = load_tenant(args.input)
            graph = IdentityGraph.from_tenant(tenant, cache_path=args.cache)
            report = build_offboard_report(tenant, args.user, graph=graph)
            print(format_offboard_text(report))
            if args.md:
                md_path = write_text_file(format_offboard_markdown(report), args.md)
                print(f"\nMarkdown checklist written to {md_path}")
            return 0

        if args.command == "audit":
            tenant = load_tenant(args.input)
            graph = IdentityGraph.from_tenant(tenant, cache_path=args.cache)
            as_of = parse_iso_dt(args.as_of) if args.as_of else None
            findings = audit_tenant(tenant, graph=graph, as_of=as_of)
            print(format_audit_text(findings, tenant.tenant_name))
            if args.md:
                md_path = write_text_file(format_audit_markdown(findings, tenant.tenant_name), args.md)
                print(f"\nMarkdown audit report written to {md_path}")
            if args.json_out:
                json_path = write_text_file(format_audit_json(findings, tenant.tenant_name), args.json_out)
                print(f"JSON audit report written to {json_path}")
            return 0

    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
