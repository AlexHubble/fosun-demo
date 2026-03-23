#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import time
import traceback
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass
class LiveResult:
    name: str
    category: str
    ok: bool
    status_code: int | None
    duration_ms: int | None
    reason: str
    preview: str
    error: str | None = None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Fosun UAT live smoke tests.")
    parser.add_argument("--env-file", default=".env", help="Path to the env file for the target account.")
    parser.add_argument("--report-dir", default="reports", help="Directory for markdown/json reports.")
    parser.add_argument(
        "--suite",
        choices=["market", "full", "trade"],
        default="full",
        help="Run market-only, full read-only, or guarded trade-write probes.",
    )
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds.")
    parser.add_argument("--dry-run", action="store_true", help="Render the selected suite without sending requests.")
    return parser.parse_args()


def load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def read_text_file(path: str) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


def truthy(value: str | None, *, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def preview_json(value: Any, limit: int = 500) -> str:
    text = json.dumps(value, ensure_ascii=True, separators=(",", ":"), default=str)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def normalize_test_instrument(env: dict[str, str]) -> dict[str, str]:
    code = env.get("FOSUN_TEST_CODE", "").strip()
    market_code = env.get("FOSUN_TEST_MARKET_CODE", "").strip().lower()
    stock_code = env.get("FOSUN_TEST_STOCK_CODE", "").strip()
    currency = env.get("FOSUN_TEST_CURRENCY", "").strip().upper()

    if code and (not market_code or not stock_code):
        lowered = code.lower()
        if lowered.startswith("hk") and len(code) > 2:
            market_code = market_code or "hk"
            stock_code = stock_code or code[2:]
            currency = currency or "HKD"
        elif lowered.startswith("us") and len(code) > 2:
            market_code = market_code or "us"
            stock_code = stock_code or code[2:]
            currency = currency or "USD"
        elif lowered.startswith("sh") and len(code) > 2:
            market_code = market_code or "sh"
            stock_code = stock_code or code[2:]
            currency = currency or "CNH"
        elif lowered.startswith("sz") and len(code) > 2:
            market_code = market_code or "sz"
            stock_code = stock_code or code[2:]
            currency = currency or "CNH"

    return {
        "code": code or f"{market_code}{stock_code}",
        "market_code": market_code,
        "stock_code": stock_code,
        "currency": currency,
    }


class FosunSession:
    def __init__(self, env: dict[str, str], *, timeout: float):
        self.env = env
        self.base_url = env["FOSUN_API_HOST"].rstrip("/")
        self.api_prefix = env.get("FOSUN_API_PREFIX", "/api").rstrip("/")
        self.api_key = env["FOSUN_API_KEY"]
        self.lang = env.get("FOSUN_LANG", "zh-CN")
        self.verify_tls = truthy(env.get("FOSUN_VERIFY_TLS"), default=True)
        self.timeout = timeout

        client_private_key = read_text_file(env["FOSUN_CLIENT_PRIVATE_KEY_FILE"])
        server_public_key = read_text_file(env["FOSUN_SERVER_PUBLIC_KEY_FILE"])
        self.identity_private_key = serialization.load_pem_private_key(client_private_key.encode("utf-8"), password=None)
        self.identity_public_key = serialization.load_pem_public_key(server_public_key.encode("utf-8"))

        self.session_id: str | None = None
        self.signing_key: bytes | None = None
        self.encryption_key: bytes | None = None
        self.expires_at: int = 0
        self.private_key = None
        self.client_nonce: str | None = None
        self.server_nonce: str | None = None
        self.server_temp_public_key: str | None = None

    def generate_ecdh_key_pair(self) -> tuple[Any, str]:
        private_key = ec.generate_private_key(ec.SECP384R1())
        public_key = private_key.public_key()
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        if len(public_bytes) == 96:
            public_bytes = b"\x04" + public_bytes
        elif len(public_bytes) > 97:
            public_bytes = public_bytes[-97:]
        return private_key, base64.b64encode(public_bytes).decode("utf-8")

    def sign_handshake(self, eph_pub_b64: str, nonce_b64: str) -> str:
        signature = self.identity_private_key.sign(
            base64.b64decode(eph_pub_b64) + base64.b64decode(nonce_b64),
            ec.ECDSA(hashes.SHA256()),
        )
        return base64.b64encode(signature).decode("utf-8")

    def verify_handshake(self, eph_pub_b64: str, nonce_b64: str, signature_b64: str) -> bool:
        try:
            self.identity_public_key.verify(
                base64.b64decode(signature_b64),
                base64.b64decode(eph_pub_b64) + base64.b64decode(nonce_b64),
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        except Exception:
            return False

    def derive_keys(self, private_key, server_public_key_b64: str, client_nonce_b64: str, server_nonce_b64: str) -> tuple[bytes, bytes]:
        server_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(),
            base64.b64decode(server_public_key_b64),
        )
        shared_key = private_key.exchange(ec.ECDH(), server_public_key)
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=base64.b64decode(client_nonce_b64) + base64.b64decode(server_nonce_b64),
            info=b"session-derivation",
        ).derive(shared_key)
        return derived[32:], derived[:32]

    def ensure_session(self) -> dict[str, Any]:
        if self.session_id and time.time() < self.expires_at - 60:
            return {
                "sessionId": self.session_id,
                "expiresAt": self.expires_at,
            }

        self.private_key, client_temp_public_key = self.generate_ecdh_key_pair()
        self.client_nonce = base64.b64encode(os.urandom(32)).decode("utf-8")
        signature = self.sign_handshake(client_temp_public_key, self.client_nonce)

        response = requests.post(
            f"{self.base_url}{self.api_prefix}/v1/auth/SessionCreate",
            json={
                "apiKey": self.api_key,
                "clientTempPublicKey": client_temp_public_key,
            },
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
                "X-Request-Id": str(uuid.uuid4()),
                "X-Timestamp": str(int(time.time() * 1000)),
                "X-Source": "fosun-demo-smoke",
                "X-Product": "fosun-demo",
                "X-lang": self.lang,
                "X-Nonce": self.client_nonce,
                "X-Signature": signature,
            },
            timeout=self.timeout,
            verify=self.verify_tls,
        )
        response.raise_for_status()
        payload = response.json()
        data = payload.get("content") if "encrypted" in payload else payload
        if not isinstance(data, dict) or data.get("code") != 0:
            raise RuntimeError(f"session create failed: {preview_json(data)}")

        session_data = data.get("data") or {}
        self.session_id = session_data.get("sessionId")
        self.expires_at = int(session_data.get("expiresAt", 0))
        self.server_temp_public_key = session_data.get("serverTempPublicKey")
        self.server_nonce = response.headers.get("X-Nonce")
        server_signature = response.headers.get("X-Signature")
        if not self.server_nonce or not server_signature or not self.server_temp_public_key:
            raise RuntimeError("session create response missing server nonce/signature/public key")
        if not self.verify_handshake(self.server_temp_public_key, self.server_nonce, server_signature):
            raise RuntimeError("server handshake signature verification failed")
        self.signing_key, self.encryption_key = self.derive_keys(
            self.private_key,
            self.server_temp_public_key,
            self.client_nonce,
            self.server_nonce,
        )
        return {
            "sessionId": self.session_id,
            "expiresAt": self.expires_at,
        }

    def encrypt_body(self, plaintext: bytes, *, timestamp: str, nonce: str) -> dict[str, Any]:
        assert self.encryption_key is not None
        aad = f"X-session:{self.session_id}|X-timestamp:{timestamp}|X-nonce:{nonce}".encode("utf-8")
        iv = os.urandom(12)
        ciphertext_with_tag = AESGCM(self.encryption_key).encrypt(iv, plaintext, aad)
        return {
            "encrypted": True,
            "iv": base64.b64encode(iv).decode("utf-8"),
            "tag": base64.b64encode(ciphertext_with_tag[-16:]).decode("utf-8"),
            "content": base64.b64encode(ciphertext_with_tag[:-16]).decode("utf-8"),
        }

    def decrypt_payload(self, payload: dict[str, Any], *, timestamp: str, nonce: str) -> Any:
        if not payload.get("encrypted"):
            return payload.get("content")
        assert self.encryption_key is not None
        aad = f"X-session:{self.session_id}|X-timestamp:{timestamp}|X-nonce:{nonce}".encode("utf-8")
        iv = base64.b64decode(payload["iv"])
        ciphertext = base64.b64decode(payload["content"])
        tag = base64.b64decode(payload["tag"])
        plain = AESGCM(self.encryption_key).decrypt(iv, ciphertext + tag, aad)
        return json.loads(plain.decode("utf-8"))

    def sign_request(self, *, method: str, path: str, query: str, timestamp: str, nonce: str, body: bytes) -> str:
        assert self.signing_key is not None
        body_sha = hashlib.sha256(body).hexdigest()
        canonical = f"{method.upper()}\n{path}\n{query}\n{timestamp}\n{nonce}\n{body_sha}"
        digest = hmac.new(self.signing_key, canonical.encode("utf-8"), hashlib.sha256).digest()
        return base64.b64encode(digest).decode("utf-8")

    def request(self, *, method: str, path: str, body: dict[str, Any] | None = None, params: dict[str, Any] | None = None, encrypt: bool) -> dict[str, Any]:
        self.ensure_session()
        assert self.session_id is not None
        full_path = f"{self.api_prefix}{path}"
        url = f"{self.base_url}{full_path}"
        timestamp = str(int(time.time() * 1000))
        nonce = uuid.uuid4().hex
        query_string = ""
        if params:
            query_string = "&".join(f"{key}={params[key]}" for key in sorted(params))
        body_payload: dict[str, Any]
        if encrypt:
            raw_body = json.dumps(body or {}, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
            body_payload = self.encrypt_body(raw_body, timestamp=timestamp, nonce=nonce)
        else:
            body_payload = {"encrypted": False, "content": body or {}}
        body_bytes = json.dumps(body_payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        signature = self.sign_request(
            method=method,
            path=full_path,
            query=query_string,
            timestamp=timestamp,
            nonce=nonce,
            body=body_bytes,
        )
        response = requests.request(
            method=method,
            url=url,
            params=params,
            data=body_bytes,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
                "X-Session": self.session_id,
                "X-Request-Id": str(uuid.uuid4()),
                "X-Timestamp": timestamp,
                "X-Nonce": nonce,
                "X-Signature": signature,
                "X-lang": self.lang,
            },
            timeout=self.timeout,
            verify=self.verify_tls,
        )
        response.raise_for_status()
        payload = response.json()
        data = self.decrypt_payload(payload, timestamp=timestamp, nonce=nonce) if isinstance(payload, dict) and "encrypted" in payload else payload
        if isinstance(data, dict) and data.get("code") != 0:
            raise RuntimeError(f"business error: {preview_json(data)}")
        return {
            "status_code": response.status_code,
            "data": data,
        }


def run_probe(name: str, category: str, fn) -> LiveResult:
    started = time.time()
    try:
        status_code, data = fn()
        return LiveResult(
            name=name,
            category=category,
            ok=True,
            status_code=status_code,
            duration_ms=int((time.time() - started) * 1000),
            reason="success",
            preview=preview_json(data),
        )
    except Exception as exc:  # noqa: BLE001
        return LiveResult(
            name=name,
            category=category,
            ok=False,
            status_code=None,
            duration_ms=int((time.time() - started) * 1000),
            reason="request failed",
            preview="",
            error=f"{exc.__class__.__name__}: {exc}",
        )


def run_trade_workflow(session: FosunSession, env: dict[str, str], instrument: dict[str, str]) -> list[LiveResult]:
    results: list[LiveResult] = []
    order_ctx: dict[str, Any] = {}
    sub_account_id = env["FOSUN_ACCOUNT_ID"]
    direction = int(env.get("FOSUN_TEST_DIRECTION", "1"))
    order_type = int(env.get("FOSUN_TEST_ORDER_TYPE", "3"))
    configured_qty = int(env.get("FOSUN_TEST_ORDER_QTY", "100"))
    configured_price = env.get("FOSUN_TEST_ORDER_PRICE", "").strip()
    today = datetime.now().strftime("%Y-%m-%d")

    def bid_ask() -> tuple[int, Any]:
        response = session.request(
            method="POST",
            path="/v1/trade/BidAskInfo",
            body={
                "subAccountId": sub_account_id,
                "stockCode": instrument["stock_code"],
                "orderType": order_type,
                "marketCode": instrument["market_code"],
                "direction": direction,
                "quantity": str(configured_qty),
                "price": configured_price or None,
            },
            encrypt=True,
        )
        status, data = _unwrap(response)
        body = data["data"]
        lot_size = int(body.get("lotSize") or configured_qty or 1)
        quantity = configured_qty if configured_qty > 0 else lot_size
        if lot_size > 0 and quantity % lot_size != 0:
            quantity = lot_size
        order_ctx["quantity"] = quantity
        order_ctx["bid_ask"] = body
        return status, data

    def create_order() -> tuple[int, Any]:
        quantity = int(order_ctx["quantity"])
        response = session.request(
            method="POST",
            path="/v1/trade/OrderCreate",
            body={
                "subAccountId": sub_account_id,
                "stockCode": instrument["stock_code"],
                "direction": direction,
                "orderType": order_type,
                "quantity": str(quantity),
                "price": configured_price,
                "marketCode": instrument["market_code"],
                "currency": instrument["currency"],
                "productType": 5 if instrument["market_code"] == "hk" else 6,
            },
            encrypt=True,
        )
        status, data = _unwrap(response)
        payload = data["data"]
        order_ctx["order_id"] = payload.get("orderId")
        order_ctx["created"] = payload
        return status, data

    def list_orders(name: str) -> LiveResult:
        def do_list() -> tuple[int, Any]:
            response = session.request(
                method="POST",
                path="/v1/trade/OrderList",
                body={
                    "subAccountId": sub_account_id,
                    "start": 0,
                    "count": 20,
                    "sort": "desc",
                    "fromDate": today,
                    "toDate": today,
                    "stockCode": instrument["stock_code"],
                    "market": [instrument["market_code"]],
                },
                encrypt=True,
            )
            status, data = _unwrap(response)
            order_id = order_ctx.get("order_id")
            if order_id:
                matched = next((item for item in data.get("data", {}).get("list", []) if item.get("orderId") == order_id), None)
                if matched is not None:
                    order_ctx["listed_order"] = matched
            return status, data

        return run_probe(name, "trade_write", do_list)

    def cancel_order() -> tuple[int, Any]:
        order_id = order_ctx.get("order_id")
        if not order_id:
            raise RuntimeError("order_create did not return orderId")
        response = session.request(
            method="POST",
            path="/v1/trade/OrderCancel",
            body={
                "orderId": str(order_id),
                "subAccountId": sub_account_id,
            },
            encrypt=True,
        )
        return _unwrap(response)

    results.append(run_probe("bid_ask_info", "trade_write", bid_ask))
    if not results[-1].ok:
        return results

    results.append(run_probe("order_create", "trade_write", create_order))
    if not results[-1].ok:
        return results

    results.append(list_orders("order_list_after_create"))
    results.append(run_probe("order_cancel", "trade_write", cancel_order))
    results.append(list_orders("order_list_after_cancel"))
    return results


def write_reports(results: list[LiveResult], report_dir: Path, *, account_label: str, env_file: Path, suite: str) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"{timestamp}-{account_label}-live"
    md_path = report_dir / f"{stem}.md"
    json_path = report_dir / f"{stem}.json"
    summary = {
        "generated_at": datetime.now(UTC).isoformat(),
        "account_label": account_label,
        "env_file": str(env_file),
        "suite": suite,
        "results": [result.__dict__ for result in results],
    }
    json_path.write_text(json.dumps(summary, ensure_ascii=True, indent=2), encoding="utf-8")

    lines = [
        f"# Fosun Live Smoke Report: {account_label}",
        "",
        f"- Generated at: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- Env file: `{env_file}`",
        f"- Suite: `{suite}`",
        "",
        "| Probe | Category | Status | Outcome | Notes |",
        "| --- | --- | --- | --- | --- |",
    ]
    for result in results:
        outcome = "PASS" if result.ok else "FAIL"
        status = "-" if result.status_code is None else str(result.status_code)
        lines.append(f"| {result.name} | {result.category} | {status} | {outcome} | {result.error or result.reason} |")

    lines.extend(["", "## Details", ""])
    for result in results:
        lines.append(f"### {result.name}")
        lines.append("")
        lines.append(f"- Category: `{result.category}`")
        lines.append(f"- Outcome: `{'PASS' if result.ok else 'FAIL'}`")
        lines.append(f"- HTTP status: `{result.status_code if result.status_code is not None else '-'}`")
        lines.append(f"- Duration: `{result.duration_ms if result.duration_ms is not None else '-'} ms`")
        lines.append(f"- Notes: `{result.error or result.reason}`")
        if result.preview:
            lines.append("")
            lines.append("```json")
            lines.append(result.preview)
            lines.append("```")
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path, json_path


def main() -> int:
    args = parse_args()
    env_file = Path(args.env_file)
    env = dict(os.environ)
    env.update(load_env_file(env_file))
    account_label = env.get("FOSUN_ACCOUNT_LABEL", env_file.stem)
    instrument = normalize_test_instrument(env)
    test_code = instrument["code"]

    if args.dry_run:
        probes = ["session_create", "accounts", "cash_summary", "holdings", "quote", "kline", "min", "orderbook", "tick"]
        if args.suite == "market":
            probes = ["quote", "kline", "min", "orderbook", "tick"]
        elif args.suite == "trade":
            probes = ["session_create", "bid_ask_info", "order_create", "order_list_after_create", "order_cancel", "order_list_after_cancel"]
        print(f"account={account_label} suite={args.suite} probes={','.join(probes)}")
        return 0

    session = FosunSession(env, timeout=args.timeout)

    results: list[LiveResult] = []
    if args.suite == "full":
        results.append(run_probe("session_create", "auth", lambda: (200, session.ensure_session())))
        results.append(run_probe("accounts", "account_read", lambda: _unwrap(session.request(method="POST", path="/v1/account/Accounts", body={}, encrypt=True))))
        results.append(
            run_probe(
                "cash_summary",
                "account_read",
                lambda: _unwrap(
                    session.request(
                        method="POST",
                        path="/v1/portfolio/CashSummary",
                        body={"subAccountId": env["FOSUN_ACCOUNT_ID"]},
                        encrypt=True,
                    )
                ),
            )
        )
        results.append(
            run_probe(
                "holdings",
                "account_read",
                lambda: _unwrap(
                    session.request(
                        method="POST",
                        path="/v1/portfolio/Holdings",
                        body={
                            "subAccountId": env["FOSUN_ACCOUNT_ID"],
                            "start": 0,
                            "count": 20,
                            "useUsPre": False,
                            "useUsPost": False,
                            "useUsNight": False,
                            "productTypes": [],
                            "currencies": [],
                            "symbols": [],
                        },
                        encrypt=True,
                    )
                ),
            )
        )

    if args.suite in {"market", "full"}:
        results.append(
            run_probe(
                "quote",
                "market_data",
                lambda: _unwrap(
                    session.request(
                        method="POST",
                        path="/v1/market/secu/quote",
                        body={"codes": [test_code]},
                        encrypt=False,
                    )
                ),
            )
        )
        results.append(
            run_probe(
                "kline",
                "market_data",
                lambda: _unwrap(
                    session.request(
                        method="POST",
                        path="/v1/market/kline",
                        body={"code": test_code, "ktype": "day", "num": 5},
                        encrypt=False,
                    )
                ),
            )
        )
        results.append(
            run_probe(
                "min",
                "market_data",
                lambda: _unwrap(
                    session.request(
                        method="GET",
                        path="/v1/market/min",
                        params={"code": test_code, "count": 5},
                        encrypt=False,
                    )
                ),
            )
        )
        results.append(
            run_probe(
                "orderbook",
                "market_data",
                lambda: _unwrap(
                    session.request(
                        method="GET",
                        path="/v1/market/secu/orderbook",
                        params={"code": test_code, "count": 5},
                        encrypt=False,
                    )
                ),
            )
        )
        results.append(
            run_probe(
                "tick",
                "market_data",
                lambda: _unwrap(
                    session.request(
                        method="GET",
                        path="/v1/market/secu/tick",
                        params={"code": test_code, "count": 20, "id": -1},
                        encrypt=False,
                    )
                ),
            )
        )

    if args.suite == "trade":
        results.append(run_probe("session_create", "auth", lambda: (200, session.ensure_session())))
        if results[-1].ok:
            results.extend(run_trade_workflow(session, env, instrument))

    md_path, json_path = write_reports(
        results,
        Path(args.report_dir),
        account_label=account_label,
        env_file=env_file,
        suite=args.suite,
    )
    failed = sum(1 for result in results if not result.ok)
    print(f"markdown report: {md_path}")
    print(f"json report: {json_path}")
    print(f"passed={len(results) - failed} failed={failed}")
    return 1 if failed else 0


def _unwrap(response: dict[str, Any]) -> tuple[int, Any]:
    return response["status_code"], response["data"]


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        print(f"fatal: {exc}")
        traceback.print_exc()
        raise SystemExit(2)
