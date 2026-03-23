#!/usr/bin/env python3
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import sys
import traceback
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


PLACEHOLDER_RE = re.compile(r"\{\{([A-Z0-9_]+)\}\}")


@dataclass
class RequestResult:
    name: str
    category: str
    method: str
    url: str
    status: int | None
    ok: bool
    duration_ms: int | None
    reason: str
    response_preview: str
    error: str | None
    skipped: bool = False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Fosun UAT smoke tests from a manifest.")
    parser.add_argument("--env-file", default=".env", help="Path to the env file for the target account.")
    parser.add_argument("--manifest", default="endpoints.json", help="Path to the endpoint manifest JSON file.")
    parser.add_argument("--report-dir", default="reports", help="Directory for markdown/json reports.")
    parser.add_argument("--account-label", default=None, help="Override account label in reports.")
    parser.add_argument("--endpoint", action="append", default=[], help="Run only the named endpoint. Repeatable.")
    parser.add_argument("--category", action="append", default=[], help="Run only endpoints in the named category. Repeatable.")
    parser.add_argument("--include-disabled", action="store_true", help="Include manifest entries marked enabled=false.")
    parser.add_argument("--list", action="store_true", help="List selected endpoints and exit.")
    parser.add_argument("--dry-run", action="store_true", help="Render requests without sending them.")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout in seconds.")
    return parser.parse_args()


def load_env_file(path: Path) -> dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"env file not found: {path}")

    values: dict[str, str] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"invalid env line {line_no}: {raw}")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if value.startswith(("'", '"')) and value.endswith(("'", '"')) and len(value) >= 2:
            value = value[1:-1]
        values[key] = value
    return values


def merge_environment(file_env: dict[str, str]) -> dict[str, str]:
    merged = dict(os.environ)
    merged.update(file_env)
    if merged.get("FOSUN_API_KEY") and not merged.get("FOSUN_APP_KEY"):
        merged["FOSUN_APP_KEY"] = merged["FOSUN_API_KEY"]
    if merged.get("FOSUN_APP_KEY") and not merged.get("FOSUN_API_KEY"):
        merged["FOSUN_API_KEY"] = merged["FOSUN_APP_KEY"]
    return merged


def render_value(value: Any, variables: dict[str, str]) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            return variables.get(match.group(1), "")

        return PLACEHOLDER_RE.sub(replace, value)
    if isinstance(value, list):
        return [render_value(item, variables) for item in value]
    if isinstance(value, dict):
        return {key: render_value(item, variables) for key, item in value.items()}
    return value


def parse_json_object(raw: str | None, *, field_name: str) -> dict[str, str]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{field_name} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{field_name} must decode to a JSON object")
    return {str(key): str(value) for key, value in data.items()}


def load_manifest(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("manifest root must be a JSON array")
    return data


def select_endpoints(
    manifest: list[dict[str, Any]],
    *,
    endpoint_names: set[str],
    categories: set[str],
    include_disabled: bool,
) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for item in manifest:
        if not include_disabled and not item.get("enabled", True):
            continue
        if endpoint_names and item.get("name") not in endpoint_names:
            continue
        if categories and item.get("category") not in categories:
            continue
        selected.append(item)
    return selected


def ensure_required_env(endpoint: dict[str, Any], env: dict[str, str]) -> list[str]:
    missing: list[str] = []
    for key in endpoint.get("required_env", []):
        if not env.get(key):
            missing.append(key)
    return missing


def load_auth_hook(path: str | None):
    if not path:
        return None
    hook_path = Path(path)
    if not hook_path.exists():
        raise FileNotFoundError(f"auth hook not found: {hook_path}")
    spec = importlib.util.spec_from_file_location("fosun_auth_hook", hook_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load auth hook: {hook_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    func = getattr(module, "build_auth_headers", None)
    if func is None:
        raise AttributeError(f"{hook_path} does not define build_auth_headers(context)")
    return func


def make_request_context(endpoint: dict[str, Any], env: dict[str, str], base_headers: dict[str, str]) -> dict[str, Any]:
    method = str(endpoint.get("method", "GET")).upper()
    path = render_value(endpoint.get("path", "/"), env)
    query = render_value(endpoint.get("query", {}), env)
    headers = render_value(endpoint.get("headers", {}), env)
    body = render_value(endpoint.get("body"), env)

    host = env.get("FOSUN_API_HOST", "").rstrip("/")
    if not host:
        raise ValueError("FOSUN_API_HOST is required")

    query_pairs = [(key, str(value)) for key, value in query.items() if value not in ("", None)]
    query_string = urllib.parse.urlencode(query_pairs)
    url = f"{host}{path}"
    if query_string:
        url = f"{url}?{query_string}"

    merged_headers = dict(base_headers)
    merged_headers.update({str(key): str(value) for key, value in headers.items()})

    body_text = ""
    body_bytes: bytes | None = None
    if body is not None:
        if isinstance(body, (dict, list)):
            body_text = json.dumps(body, ensure_ascii=True, separators=(",", ":"))
            merged_headers.setdefault("Content-Type", "application/json")
        else:
            body_text = str(body)
        body_bytes = body_text.encode("utf-8")
        merged_headers.setdefault("Content-Length", str(len(body_bytes)))

    return {
        "endpoint": endpoint,
        "env": env,
        "method": method,
        "path": path,
        "query": query,
        "url": url,
        "headers": merged_headers,
        "body": body,
        "body_text": body_text,
        "body_bytes": body_bytes,
    }


def run_single_endpoint(
    endpoint: dict[str, Any],
    env: dict[str, str],
    auth_hook,
    timeout: float,
    dry_run: bool,
) -> RequestResult:
    missing = ensure_required_env(endpoint, env)
    if missing:
        return RequestResult(
            name=str(endpoint.get("name")),
            category=str(endpoint.get("category", "uncategorized")),
            method=str(endpoint.get("method", "GET")).upper(),
            url="",
            status=None,
            ok=False,
            duration_ms=None,
            reason=f"missing required env: {', '.join(missing)}",
            response_preview="",
            error=None,
            skipped=True,
        )

    default_headers = parse_json_object(
        render_value(env.get("FOSUN_DEFAULT_HEADERS_JSON", ""), env),
        field_name="FOSUN_DEFAULT_HEADERS_JSON",
    )
    auth_headers = parse_json_object(
        render_value(env.get("FOSUN_AUTH_HEADERS_JSON", ""), env),
        field_name="FOSUN_AUTH_HEADERS_JSON",
    )

    context = make_request_context(endpoint, env, default_headers)
    if endpoint.get("requires_auth", False):
        context["headers"].update(auth_headers)
        if auth_hook is not None:
            hook_headers = auth_hook(context)
            if not isinstance(hook_headers, dict):
                raise ValueError("build_auth_headers(context) must return a dict")
            context["headers"].update({str(key): str(value) for key, value in hook_headers.items()})

    if dry_run:
        preview = build_request_preview(context)
        return RequestResult(
            name=str(endpoint.get("name")),
            category=str(endpoint.get("category", "uncategorized")),
            method=context["method"],
            url=context["url"],
            status=None,
            ok=True,
            duration_ms=None,
            reason="dry-run",
            response_preview=preview,
            error=None,
        )

    started_at = datetime.now(UTC)
    try:
        request = urllib.request.Request(
            url=context["url"],
            data=context["body_bytes"],
            headers=context["headers"],
            method=context["method"],
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response_bytes = response.read()
            status = getattr(response, "status", response.getcode())
            response_text = response_bytes.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        response_text = exc.read().decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001
        return RequestResult(
            name=str(endpoint.get("name")),
            category=str(endpoint.get("category", "uncategorized")),
            method=context["method"],
            url=context["url"],
            status=None,
            ok=False,
            duration_ms=int((datetime.now(UTC) - started_at).total_seconds() * 1000),
            reason="request failed before HTTP response",
            response_preview="",
            error=f"{exc.__class__.__name__}: {exc}",
        )

    elapsed_ms = int((datetime.now(UTC) - started_at).total_seconds() * 1000)
    expected_statuses = endpoint.get("expected_statuses", [200])
    ok = status in expected_statuses
    response_preview = summarize_response(response_text)
    reason = "matched expected status" if ok else f"unexpected status {status}, expected {expected_statuses}"

    return RequestResult(
        name=str(endpoint.get("name")),
        category=str(endpoint.get("category", "uncategorized")),
        method=context["method"],
        url=context["url"],
        status=status,
        ok=ok,
        duration_ms=elapsed_ms,
        reason=reason,
        response_preview=response_preview,
        error=None,
    )


def build_request_preview(context: dict[str, Any]) -> str:
    lines = [
        f"{context['method']} {context['url']}",
        "Headers:",
    ]
    for key, value in sorted(context["headers"].items()):
        lines.append(f"  {key}: {value}")
    if context["body_text"]:
        lines.append("Body:")
        lines.append(context["body_text"])
    return "\n".join(lines)


def summarize_response(text: str, limit: int = 500) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."


def write_reports(
    results: list[RequestResult],
    report_dir: Path,
    *,
    account_label: str,
    manifest_path: Path,
    env_file: Path,
    dry_run: bool,
) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"{timestamp}-{account_label}"
    md_path = report_dir / f"{stem}.md"
    json_path = report_dir / f"{stem}.json"

    summary = {
        "generated_at": datetime.now(UTC).isoformat(),
        "account_label": account_label,
        "dry_run": dry_run,
        "manifest_path": str(manifest_path),
        "env_file": str(env_file),
        "results": [result.__dict__ for result in results],
    }
    json_path.write_text(json.dumps(summary, ensure_ascii=True, indent=2), encoding="utf-8")

    lines = [
        f"# Fosun Smoke Test Report: {account_label}",
        "",
        f"- Generated at: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- Env file: `{env_file}`",
        f"- Manifest: `{manifest_path}`",
        f"- Dry run: `{dry_run}`",
        "",
        "## Summary",
        "",
    ]
    passed = sum(1 for result in results if result.ok and not result.skipped)
    failed = sum(1 for result in results if not result.ok and not result.skipped)
    skipped = sum(1 for result in results if result.skipped)
    lines.extend(
        [
            f"- Passed: `{passed}`",
            f"- Failed: `{failed}`",
            f"- Skipped: `{skipped}`",
            "",
            "## Results",
            "",
            "| Endpoint | Category | Status | Outcome | Notes |",
            "| --- | --- | --- | --- | --- |",
        ]
    )

    for result in results:
        status = "-" if result.status is None else str(result.status)
        if result.skipped:
            outcome = "SKIPPED"
        elif result.ok:
            outcome = "PASS"
        else:
            outcome = "FAIL"
        notes = result.error or result.reason
        lines.append(f"| {result.name} | {result.category} | {status} | {outcome} | {notes} |")

    lines.extend(["", "## Details", ""])
    for result in results:
        lines.append(f"### {result.name}")
        lines.append("")
        lines.append(f"- Category: `{result.category}`")
        lines.append(f"- Method: `{result.method}`")
        lines.append(f"- URL: `{result.url or '-'}`")
        lines.append(f"- HTTP status: `{result.status if result.status is not None else '-'}`")
        lines.append(f"- Outcome: `{'SKIPPED' if result.skipped else 'PASS' if result.ok else 'FAIL'}`")
        lines.append(f"- Reason: `{result.reason}`")
        if result.duration_ms is not None:
            lines.append(f"- Duration: `{result.duration_ms} ms`")
        if result.error:
            lines.append(f"- Error: `{result.error}`")
        if result.response_preview:
            lines.append("")
            lines.append("```text")
            lines.append(result.response_preview)
            lines.append("```")
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path


def list_endpoints(endpoints: list[dict[str, Any]]) -> None:
    for endpoint in endpoints:
        enabled = endpoint.get("enabled", True)
        print(f"{endpoint.get('name')} [{endpoint.get('category', 'uncategorized')}] enabled={enabled}")


def main() -> int:
    args = parse_args()
    env_file = Path(args.env_file)
    manifest_path = Path(args.manifest)
    report_dir = Path(args.report_dir)

    try:
        file_env = load_env_file(env_file)
        env = merge_environment(file_env)
        manifest = load_manifest(manifest_path)
        endpoints = select_endpoints(
            manifest,
            endpoint_names=set(args.endpoint),
            categories=set(args.category),
            include_disabled=args.include_disabled,
        )
        if not endpoints:
            print("no endpoints selected", file=sys.stderr)
            return 2
        if args.list:
            list_endpoints(endpoints)
            return 0

        auth_hook = load_auth_hook(env.get("FOSUN_AUTH_HOOK"))
        account_label = args.account_label or env.get("FOSUN_ACCOUNT_LABEL") or env_file.stem

        results = [
            run_single_endpoint(
                endpoint=endpoint,
                env=env,
                auth_hook=auth_hook,
                timeout=args.timeout,
                dry_run=args.dry_run,
            )
            for endpoint in endpoints
        ]
        md_path, json_path = write_reports(
            results,
            report_dir,
            account_label=account_label,
            manifest_path=manifest_path,
            env_file=env_file,
            dry_run=args.dry_run,
        )

        failed = [result for result in results if not result.ok and not result.skipped]
        print(f"markdown report: {md_path}")
        print(f"json report: {json_path}")
        print(f"passed={sum(1 for r in results if r.ok and not r.skipped)} failed={len(failed)} skipped={sum(1 for r in results if r.skipped)}")
        return 1 if failed else 0
    except Exception as exc:  # noqa: BLE001
        print(f"fatal: {exc}", file=sys.stderr)
        traceback.print_exc()
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
