#!/usr/bin/env python3
"""
Mail.ru Cloud Ring-Buffer Full-Duplex Soak Test for ANet (Cloud-Disk Transport Prototype)
========================================================================================
Тестирует пропускную способность, задержки, лимиты 429 / HTML-капчу и стабильность
Облака Mail.ru (OAuth `o2.mail.ru/token`, `client_id=cloud-win`, `dispatcher` + `/api/m1/`)
в режиме двустороннего кольцевого буфера (по умолчанию на 1 аккаунте, с поддержкой N>=1).

Важно про пароль:
  Нужен «Пароль для внешнего приложения» из настроек безопасности Mail.ru
  с правами **«Полный доступ к Почте, Облаку и Календарю»** (не только к Облаку/WebDAV!).

Архитектура на 1 аккаунте (N=1):
  - Папка `up/` (Client -> Server) и папка `dn/` (Server -> Client) внутри `--root-dir`.
  - Фиксированное кольцо из K слотов (`s00.txt .. s{K-1}.txt`) с `conflict=rewrite`.
  - Чтение через адаптивный поллинг `POST /api/m1/folder` с отслеживанием `(hash, mtime, size)`.
  - Zero-Overwrite управление окном через piggyback `ack_seq` в обратных чанках.

Запуск на 1 аккаунте:
  python3 contrib/scripts/mailru_cloud_soak_test.py --acc "user@mail.ru:app_password" --duration-mins 3
"""

import argparse
import asyncio
import http.client
import json
import logging
import os
import random
import re
import ssl
import struct
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

LOG_FILE = "mailru_cloud_soak_speed.log"
STATS_FILE = "mailru_cloud_soak_stats.json"

MAGIC = b"ANET"
HEADER_STRUCT = struct.Struct(">4sQQQI")

OAUTH_URL = "https://o2.mail.ru/token"
DISPATCHER_BASE = "https://dispatcher.cloud.mail.ru"
DEFAULT_META_BASE = "https://cloud.mail.ru/api/m1/"
CLIENT_ID = "cloud-win"

DEFAULT_USER_AGENT = "rclone/v1.68.0"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("MAILRU-CLOUD-SOAK")


def percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p))
    return sorted_vals[idx]


@dataclass
class MailruAccount:
    index: int
    email: str
    password: str


@dataclass
class PerAccountMetrics:
    index: int
    email: str

    cli_tx_batches: int = 0
    cli_tx_bytes: int = 0
    srv_rx_batches: int = 0
    srv_rx_bytes: int = 0
    srv_tx_batches: int = 0
    srv_tx_bytes: int = 0
    cli_rx_batches: int = 0
    cli_rx_bytes: int = 0

    put_upload_ms: List[float] = field(default_factory=list)
    put_mbps_samples: List[float] = field(default_factory=list)
    file_add_ms: List[float] = field(default_factory=list)
    poll_folder_ms: List[float] = field(default_factory=list)
    get_data_ms: List[float] = field(default_factory=list)
    get_mbps_samples: List[float] = field(default_factory=list)

    http_429_count: int = 0
    captcha_html_count: int = 0
    http_5xx_count: int = 0
    http_other_err_count: int = 0
    poll_requests: int = 0
    poll_hits: int = 0
    empty_polls: int = 0
    reconnects: int = 0
    retries: int = 0
    token_refreshes: int = 0


@dataclass
class SoakStats:
    num_accounts: int
    ring_slots: int
    batch_kb: int
    workers_per_dir: int
    payload_mode: str
    max_inflight: int = 8
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0
    accounts: Dict[int, PerAccountMetrics] = field(default_factory=dict)

    cli_tx_batches: int = 0
    cli_tx_bytes: int = 0
    srv_rx_batches: int = 0
    srv_rx_bytes: int = 0
    srv_tx_batches: int = 0
    srv_tx_bytes: int = 0
    cli_rx_batches: int = 0
    cli_rx_bytes: int = 0

    rtt_samples_ms: List[float] = field(default_factory=list)
    out_of_order: int = 0
    max_seq_seen: int = 0
    errors: List[str] = field(default_factory=list)

    def mark_finished(self):
        self.end_time = time.time()

    def elapsed(self) -> float:
        end = self.end_time if self.end_time > 0 else time.time()
        return max(0.1, end - self.start_time)

    def aggregate_latencies(self):
        put_ms, put_mbps, add_ms, poll_ms, get_ms, get_mbps = [], [], [], [], [], []
        c429 = cap = c5xx = cerr = polls = hits = empty = recon = retries = refs = 0
        for m in self.accounts.values():
            put_ms.extend(m.put_upload_ms)
            put_mbps.extend(m.put_mbps_samples)
            add_ms.extend(m.file_add_ms)
            poll_ms.extend(m.poll_folder_ms)
            get_ms.extend(m.get_data_ms)
            get_mbps.extend(m.get_mbps_samples)
            c429 += m.http_429_count
            cap += m.captcha_html_count
            c5xx += m.http_5xx_count
            cerr += m.http_other_err_count
            polls += m.poll_requests
            hits += m.poll_hits
            empty += m.empty_polls
            recon += m.reconnects
            retries += m.retries
            refs += m.token_refreshes
        return {
            "put_ms": sorted(put_ms),
            "put_mbps": sorted(put_mbps),
            "add_ms": sorted(add_ms),
            "poll_ms": sorted(poll_ms),
            "get_ms": sorted(get_ms),
            "get_mbps": sorted(get_mbps),
            "http_429": c429,
            "captcha_html": cap,
            "http_5xx": c5xx,
            "http_other_err": cerr,
            "polls": polls,
            "poll_hits": hits,
            "empty_polls": empty,
            "reconnects": recon,
            "retries": retries,
            "token_refreshes": refs,
        }

    def to_summary_dict(self) -> dict:
        elapsed = self.elapsed()
        agg = self.aggregate_latencies()
        rtt_s = sorted(self.rtt_samples_ms)
        up_mbps = (self.cli_tx_bytes * 8) / (elapsed * 1_000_000)
        dn_mbps = (self.cli_rx_bytes * 8) / (elapsed * 1_000_000)
        total_rps = (
            len(agg["put_ms"]) + len(agg["add_ms"]) + agg["polls"] + len(agg["get_ms"])
        ) / elapsed
        return {
            "provider": "mailru_cloud",
            "num_accounts": self.num_accounts,
            "ring_slots": self.ring_slots,
            "batch_kb": self.batch_kb,
            "workers_per_dir": self.workers_per_dir,
            "max_inflight": self.max_inflight,
            "payload_mode": self.payload_mode,
            "elapsed_secs": round(elapsed, 2),
            "cli_tx_batches": self.cli_tx_batches,
            "cli_tx_bytes": self.cli_tx_bytes,
            "uplink_mbps": round(up_mbps, 4),
            "srv_rx_batches": self.srv_rx_batches,
            "srv_tx_batches": self.srv_tx_batches,
            "cli_rx_batches": self.cli_rx_batches,
            "cli_rx_bytes": self.cli_rx_bytes,
            "downlink_mbps": round(dn_mbps, 4),
            "rtt_p50_ms": round(percentile(rtt_s, 0.50), 2),
            "rtt_p95_ms": round(percentile(rtt_s, 0.95), 2),
            "rtt_p99_ms": round(percentile(rtt_s, 0.99), 2),
            "rtt_max_ms": round(rtt_s[-1], 2) if rtt_s else 0.0,
            "put_upload_p50_ms": round(percentile(agg["put_ms"], 0.50), 2),
            "put_single_stream_p50_mbps": round(percentile(agg["put_mbps"], 0.50), 3),
            "file_add_p50_ms": round(percentile(agg["add_ms"], 0.50), 2),
            "poll_folder_p50_ms": round(percentile(agg["poll_ms"], 0.50), 2),
            "get_data_p50_ms": round(percentile(agg["get_ms"], 0.50), 2),
            "get_single_stream_p50_mbps": round(percentile(agg["get_mbps"], 0.50), 3),
            "total_rps_avg": round(total_rps, 2),
            "http_429": agg["http_429"],
            "captcha_html": agg["captcha_html"],
            "http_5xx": agg["http_5xx"],
            "http_other_err": agg["http_other_err"],
            "poll_requests": agg["polls"],
            "poll_hits": agg["poll_hits"],
            "empty_polls": agg["empty_polls"],
            "reconnects": agg["reconnects"],
            "retries": agg["retries"],
            "token_refreshes": agg["token_refreshes"],
            "out_of_order": self.out_of_order,
            "errors_sample": self.errors[:15],
        }

    def format_report(self) -> str:
        d = self.to_summary_dict()
        agg = self.aggregate_latencies()
        rtt_s = sorted(self.rtt_samples_ms)
        return f"""
================================================================================
  ИТОГОВЫЙ ОТЧЕТ SOAK-ТЕСТА: MAIL.RU CLOUD (N={self.num_accounts}, Ring K={self.ring_slots})
================================================================================
Конфигурация:     Батч={self.batch_kb} KiB | Воркеров/напр={self.workers_per_dir} | Режим={self.payload_mode}
Время теста:      {d['elapsed_secs']:.1f} сек ({d['elapsed_secs'] / 60.0:.2f} мин)
Суммарный RPS:    {d['total_rps_avg']:.2f} req/s (m1 meta + uploader + oauth-get)

ТРАФИК (Goodput):
- Uplink  (CLI -> Cloud): {self.cli_tx_batches} чанков ({self.cli_tx_bytes / (1024*1024):.2f} MiB | {d['uplink_mbps']:.3f} Mbps)
- Server RX:              {self.srv_rx_batches} чанков ({self.srv_rx_bytes / (1024*1024):.2f} MiB)
- Server TX (Downlink):   {self.srv_tx_batches} чанков ({self.srv_tx_bytes / (1024*1024):.2f} MiB)
- Downlink(Cloud -> CLI): {self.cli_rx_batches} чанков ({self.cli_rx_bytes / (1024*1024):.2f} MiB | {d['downlink_mbps']:.3f} Mbps)
- Недоставлено за тест:   Uplink={max(0, self.cli_tx_batches - self.srv_rx_batches)}, Downlink={max(0, self.srv_tx_batches - self.cli_rx_batches)}

ЗАДЕРЖКИ DATA PLANE (мс):
- End-to-End RTT (Echo):  p50={d['rtt_p50_ms']:.1f} | p95={d['rtt_p95_ms']:.1f} | p99={d['rtt_p99_ms']:.1f} | max={d['rtt_max_ms']:.1f} (N={len(rtt_s)})
- 1) PUT upload shard:    p50={d['put_upload_p50_ms']:.1f} | p95={percentile(agg['put_ms'], 0.95):.1f} (поток p50={d['put_single_stream_p50_mbps']:.2f} Mbps)
- 2) POST /file/add:      p50={d['file_add_p50_ms']:.1f} | p95={percentile(agg['add_ms'], 0.95):.1f}
- 3) POST /folder (poll): p50={d['poll_folder_p50_ms']:.1f} | p95={percentile(agg['poll_ms'], 0.95):.1f}
- 4) GET /oauth-get:      p50={d['get_data_p50_ms']:.1f} | p95={percentile(agg['get_ms'], 0.95):.1f} (поток p50={d['get_single_stream_p50_mbps']:.2f} Mbps)

ЛИМИТЫ, КАПЧА, ПОЛЛИНГ И ОШИБКИ:
- Поллинг (листинги):     всего={d['poll_requests']} | с новыми чанками={d['poll_hits']} | пустых={d['empty_polls']}
- HTTP 429 (Throttle):    {d['http_429']}
- HTML Captcha/WAF блок:  {d['captcha_html']}
- HTTP 5xx ошибки:        {d['http_5xx']}
- Прочие HTTP/TLS сбои:   {d['http_other_err']} (переподключений: {d['reconnects']}, ретраев: {d['retries']}, refresh={d['token_refreshes']})
- Out-of-order чанков:    {d['out_of_order']}
================================================================================
"""


class HttpApiError(RuntimeError):
    def __init__(self, status: int, message: str, retry_after: float = 0.0, is_captcha: bool = False):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.retry_after = retry_after
        self.is_captcha = is_captcha


class KeepAliveHostPool:
    """Потокобезопасный пул keep-alive HTTPSConnection (по одному на поток/роль)."""

    def __init__(self, timeout: float = 20.0, user_agent: str = DEFAULT_USER_AGENT):
        self.timeout = timeout
        self.user_agent = user_agent
        self._tls_ctx = ssl.create_default_context()
        self._local = threading.local()

    def _get_conns(self) -> Dict[Tuple[str, int], http.client.HTTPSConnection]:
        conns = getattr(self._local, "conns", None)
        if conns is None:
            conns = {}
            self._local.conns = conns
        return conns

    def _drop_conn(self, key: Tuple[str, int]):
        conns = self._get_conns()
        conn = conns.pop(key, None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        max_redirects: int = 4,
    ) -> Tuple[int, Dict[str, str], bytes]:
        cur_url = url
        for _ in range(max_redirects + 1):
            parsed = urllib.parse.urlsplit(cur_url)
            host = parsed.hostname
            if not host:
                raise ValueError(f"Invalid URL: {cur_url}")
            port = parsed.port or 443
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"

            key = (host, port)
            conns = self._get_conns()
            req_headers = {"User-Agent": self.user_agent, "Connection": "keep-alive"}
            if headers:
                req_headers.update(headers)

            for attempt in range(2):
                conn = conns.get(key)
                if conn is None:
                    conn = http.client.HTTPSConnection(
                        host, port, timeout=self.timeout, context=self._tls_ctx
                    )
                    conns[key] = conn
                try:
                    conn.request(method, path, body=body, headers=req_headers)
                    resp = conn.getresponse()
                    raw = resp.read()
                    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                    status = resp.status
                    if resp_headers.get("connection", "").lower() == "close":
                        self._drop_conn(key)
                    if status in (301, 302, 303, 307, 308) and "location" in resp_headers:
                        cur_url = urllib.parse.urljoin(cur_url, resp_headers["location"])
                        break
                    return status, resp_headers, raw
                except (
                    http.client.HTTPException,
                    OSError,
                    ssl.SSLError,
                    TimeoutError,
                ):
                    self._drop_conn(key)
                    if attempt == 0:
                        continue
                    raise
        raise RuntimeError(f"Too many redirects for {url}")


class SharedMailruSession:
    """Общая OAuth2 + Dispatcher сессия на аккаунт (потокобезопасный refresh)."""

    def __init__(self, account: MailruAccount, metrics: PerAccountMetrics, user_agent: str):
        self.account = account
        self.metrics = metrics
        self.http = KeepAliveHostPool(timeout=20.0, user_agent=user_agent)
        self._lock = threading.Lock()
        self.access_token: str = ""
        self.refresh_token: str = ""
        self.expires_at: float = 0.0

        self.meta_base: str = DEFAULT_META_BASE
        self.upload_base: str = ""
        self.download_base: str = ""
        self.shards_fetched_at: float = 0.0

        # Режим авторизации на upload/download шардах (подбирается на preflight)
        self.upload_mode: str = "put_bearer"  # put_bearer | put_query_token
        self.download_mode: str = "bearer"    # bearer | query_token | query_access_token

    def get_token(self, force_refresh: bool = False) -> str:
        with self._lock:
            now = time.time()
            if not force_refresh and self.access_token and now < self.expires_at - 90:
                return self.access_token

            if self.refresh_token and not force_refresh:
                form = urllib.parse.urlencode(
                    {
                        "client_id": CLIENT_ID,
                        "grant_type": "refresh_token",
                        "refresh_token": self.refresh_token,
                    }
                ).encode("utf-8")
                self.metrics.token_refreshes += 1
            else:
                form = urllib.parse.urlencode(
                    {
                        "client_id": CLIENT_ID,
                        "grant_type": "password",
                        "username": self.account.email,
                        "password": self.account.password,
                    }
                ).encode("utf-8")

            status, _, body = self.http.request(
                "POST",
                OAUTH_URL,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=form,
            )
            txt = body.decode("utf-8", errors="replace")
            try:
                data = json.loads(txt)
            except json.JSONDecodeError:
                raise RuntimeError(
                    f"OAuth {OAUTH_URL} вернул не-JSON (HTTP {status}): {txt[:200]}"
                )

            if "access_token" not in data:
                # Если refresh_token протух — делаем чистый password login
                if self.refresh_token and not force_refresh:
                    self.refresh_token = ""
                    return self.get_token(force_refresh=True)
                err = data.get("error_description") or data.get("error") or txt[:200]
                raise RuntimeError(
                    f"Ошибка OAuth для {self.account.email}: {err}. "
                    f"Убедитесь, что используется пароль внешнего приложения с правами "
                    f"'Полный доступ к Почте, Облаку и Календарю'!"
                )

            self.access_token = data["access_token"]
            self.refresh_token = data.get("refresh_token", self.refresh_token)
            ttl = float(data.get("expires_in", 3600))
            self.expires_at = time.time() + max(120.0, ttl)
            return self.access_token

    def get_shards(self, force: bool = False) -> Tuple[str, str, str]:
        with self._lock:
            now = time.time()
            if (
                not force
                and self.upload_base
                and self.download_base
                and (now - self.shards_fetched_at) < 300.0
            ):
                return self.meta_base, self.upload_base, self.download_base

            def _fetch_shard(endpoint: str) -> str:
                st, _, raw = self.http.request("GET", f"{DISPATCHER_BASE}/{endpoint}")
                s = raw.decode("utf-8", errors="replace").strip()
                if st >= 400:
                    raise HttpApiError(st, f"dispatcher/{endpoint}: {s[:160]}")
                m = re.search(r"https?://[^\s'\"]+", s)
                if not m:
                    raise RuntimeError(f"dispatcher/{endpoint} unexpected body: {s[:200]}")
                u = m.group(0)
                return u if u.endswith("/") else (u + "/")

            self.upload_base = _fetch_shard("u")
            self.download_base = _fetch_shard("d")
            try:
                m_url = _fetch_shard("m")
                if "/api/" in m_url:
                    self.meta_base = m_url
            except Exception:
                self.meta_base = DEFAULT_META_BASE
            self.shards_fetched_at = time.time()
            return self.meta_base, self.upload_base, self.download_base


class MailruSyncWorkerClient:
    def __init__(self, session: SharedMailruSession, metrics: PerAccountMetrics, user_agent: str):
        self.session = session
        self.metrics = metrics
        self.http = KeepAliveHostPool(timeout=25.0, user_agent=user_agent)

    def _parse_json_or_detect_captcha(
        self, status: int, headers: Dict[str, str], raw: bytes, context: str
    ) -> dict:
        txt = raw.decode("utf-8", errors="replace")
        ctype = headers.get("content-type", "").lower()
        stripped = txt.lstrip()
        is_html = "text/html" in ctype or stripped.startswith("<")
        if is_html:
            self.metrics.captcha_html_count += 1
            raise HttpApiError(
                status or 429,
                f"{context}: HTML/Captcha challenge detected ({txt[:140]})",
                retry_after=2.0,
                is_captcha=True,
            )
        if status == 429:
            self.metrics.http_429_count += 1
            raise HttpApiError(429, f"{context}: HTTP 429 {txt[:160]}", retry_after=1.5)
        if 500 <= status < 600:
            self.metrics.http_5xx_count += 1
            raise HttpApiError(status, f"{context}: HTTP {status} {txt[:160]}")
        if status == 401 or status == 403:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(status, f"{context}: Auth {status} {txt[:160]}")

        try:
            data = json.loads(txt) if txt else {}
        except json.JSONDecodeError:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(status, f"{context}: invalid JSON: {txt[:160]}")

        api_status = data.get("status", status)
        if api_status == 429:
            self.metrics.http_429_count += 1
            raise HttpApiError(429, f"{context}: API status 429 {txt[:160]}", retry_after=1.5)
        if api_status == 401:
            self.session.get_token(force_refresh=True)
            raise HttpApiError(401, f"{context}: API token expired, refreshed")
        if api_status >= 400:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(api_status, f"{context}: {txt[:200]}")
        return data

    def _m1_post(self, method: str, params: Dict[str, str], allow_exists: bool = False) -> dict:
        meta_base, _, _ = self.session.get_shards()
        token = self.session.get_token()
        url = f"{meta_base}{method}?{urllib.parse.urlencode({'access_token': token})}"
        body = urllib.parse.urlencode(params).encode("utf-8")
        status, headers, raw = self.http.request(
            "POST",
            url,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            body=body,
        )
        if status == 401:
            token = self.session.get_token(force_refresh=True)
            url = f"{meta_base}{method}?{urllib.parse.urlencode({'access_token': token})}"
            status, headers, raw = self.http.request(
                "POST",
                url,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                },
                body=body,
            )
        if allow_exists and status in (200, 400):
            txt = raw.decode("utf-8", errors="replace")
            if "exists" in txt.lower():
                return {"status": 200}
        return self._parse_json_or_detect_captcha(status, headers, raw, method)

    def ensure_dir(self, remote_path: str):
        try:
            self._m1_post("folder/add", {"home": remote_path, "conflict": "strict"}, allow_exists=True)
        except HttpApiError as e:
            if e.status == 400 and "exists" in str(e).lower():
                return
            raise

    def delete_path(self, remote_path: str):
        try:
            self._m1_post("file/remove", {"home": remote_path})
        except HttpApiError as e:
            if e.status in (400, 404) and "not_exists" in str(e).lower():
                return
            raise

    def list_dir(self, remote_path: str) -> List[dict]:
        t0 = time.perf_counter()
        data = self._m1_post("folder", {"home": remote_path, "offset": "0", "limit": "500"})
        ms = (time.perf_counter() - t0) * 1000.0
        self.metrics.poll_folder_ms.append(ms)
        return data.get("body", {}).get("list", [])

    def _do_upload_put(self, upload_base: str, payload: bytes, mode: str) -> Tuple[int, Dict[str, str], bytes]:
        token = self.session.get_token()
        if mode == "put_query_token":
            url = f"{upload_base}?{urllib.parse.urlencode({'client_id': CLIENT_ID, 'token': token})}"
            headers = {
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(payload)),
            }
        elif mode == "put_query_access_token":
            url = f"{upload_base}?{urllib.parse.urlencode({'access_token': token})}"
            headers = {
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(payload)),
            }
        elif mode == "put_plain":
            url = upload_base
            headers = {
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(payload)),
            }
        else:
            url = f"{upload_base}?{urllib.parse.urlencode({'client_id': CLIENT_ID})}"
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(payload)),
            }
        return self.http.request("PUT", url, headers=headers, body=payload)

    def upload_bytes(self, remote_path: str, payload: bytes) -> Tuple[float, float]:
        _, upload_base, _ = self.session.get_shards()
        t0 = time.perf_counter()
        st, hdr, raw = self._do_upload_put(upload_base, payload, self.session.upload_mode)
        if st == 401:
            self.session.get_token(force_refresh=True)
            st, hdr, raw = self._do_upload_put(upload_base, payload, self.session.upload_mode)

        txt = raw.decode("utf-8", errors="replace").strip()
        if "text/html" in hdr.get("content-type", "").lower() or txt.lstrip().startswith("<"):
            self.metrics.captcha_html_count += 1
            raise HttpApiError(st or 429, f"upload HTML block: {txt[:140]}", retry_after=2.0, is_captcha=True)
        if st == 429:
            self.metrics.http_429_count += 1
            raise HttpApiError(429, f"upload HTTP 429: {txt[:160]}", retry_after=1.5)
        if 500 <= st < 600:
            self.metrics.http_5xx_count += 1
            raise HttpApiError(st, f"upload HTTP {st}: {txt[:160]}")
        if st >= 400:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(st, f"upload HTTP {st}: {txt[:160]}")

        m_hash = re.search(r"([0-9A-Fa-f]{40})", txt)
        if not m_hash:
            raise RuntimeError(f"Upload shard did not return 40-hex hash: HTTP {st} body={txt[:200]}")
        file_hash = m_hash.group(1).upper()

        dt_put = max(1e-4, time.perf_counter() - t0)
        put_ms = dt_put * 1000.0
        self.metrics.put_upload_ms.append(put_ms)
        self.metrics.put_mbps_samples.append((len(payload) * 8) / (dt_put * 1_000_000))

        t1 = time.perf_counter()
        self._m1_post(
            "file/add",
            {
                "home": remote_path,
                "hash": file_hash,
                "size": str(len(payload)),
                "conflict": "rewrite",
            },
        )
        add_ms = (time.perf_counter() - t1) * 1000.0
        self.metrics.file_add_ms.append(add_ms)
        return put_ms, add_ms

    def _do_download_get(self, download_base: str, remote_path: str, mode: str) -> Tuple[int, Dict[str, str], bytes]:
        token = self.session.get_token()
        rel = urllib.parse.quote(remote_path.lstrip("/"), safe="/")
        base_url = f"{download_base}{rel}"
        if mode == "query_token":
            return self.http.request("GET", f"{base_url}?{urllib.parse.urlencode({'token': token})}", headers={})
        if mode == "query_access_token":
            return self.http.request("GET", f"{base_url}?{urllib.parse.urlencode({'access_token': token})}", headers={})
        return self.http.request("GET", base_url, headers={"Authorization": f"Bearer {token}"})

    def download_bytes(self, remote_path: str) -> bytes:
        _, _, download_base = self.session.get_shards()
        t0 = time.perf_counter()
        st, hdr, raw = self._do_download_get(download_base, remote_path, self.session.download_mode)
        if st == 401:
            self.session.get_token(force_refresh=True)
            st, hdr, raw = self._do_download_get(download_base, remote_path, self.session.download_mode)
        if "text/html" in hdr.get("content-type", "").lower() or raw.lstrip().startswith(b"<"):
            self.metrics.captcha_html_count += 1
            raise HttpApiError(
                st or 429,
                f"download HTML block: {raw[:140].decode('utf-8', errors='replace')}",
                retry_after=2.0,
                is_captcha=True,
            )
        if st == 429:
            self.metrics.http_429_count += 1
            raise HttpApiError(429, "download HTTP 429", retry_after=1.5)
        if 500 <= st < 600:
            self.metrics.http_5xx_count += 1
            raise HttpApiError(st, f"download HTTP {st}")
        if st >= 400:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(st, f"download HTTP {st}: {raw[:160].decode('utf-8', errors='replace')}")

        dt = max(1e-4, time.perf_counter() - t0)
        self.metrics.get_data_ms.append(dt * 1000.0)
        self.metrics.get_mbps_samples.append((len(raw) * 8) / (dt * 1_000_000))
        return raw

    def probe_auth_modes(self, probe_path: str, probe_payload: bytes) -> Tuple[float, float, int]:
        """Подбирает рабочий вариант auth на upload и download шардах и проверяет roundtrip."""
        _, upload_base, download_base = self.session.get_shards()
        upload_ok = False
        put_ms = 0.0
        add_ms = 0.0
        upload_errors = []
        for u_mode in ("put_bearer", "put_query_token", "put_query_access_token", "put_plain"):
            self.session.upload_mode = u_mode
            try:
                put_ms, add_ms = self.upload_bytes(probe_path, probe_payload)
                upload_ok = True
                break
            except HttpApiError as e:
                upload_errors.append(f"{u_mode}: {e}")
                if e.status in (400, 401, 403):
                    continue
                raise
        if not upload_ok:
            raise RuntimeError(f"Не удалось подобрать метод upload для Mail.ru uploader shard ({'; '.join(upload_errors)})")

        items = self.list_dir(os.path.dirname(probe_path))

        dl_ok = False
        dl_errors = []
        for d_mode in ("bearer", "query_token", "query_access_token"):
            self.session.download_mode = d_mode
            try:
                got = self.download_bytes(probe_path)
                if got != probe_payload:
                    raise RuntimeError(f"Preflight payload mismatch: sent={len(probe_payload)}, got={len(got)}")
                dl_ok = True
                break
            except HttpApiError as e:
                dl_errors.append(f"{d_mode}: {e}")
                if e.status in (400, 401, 403):
                    continue
                raise
        if not dl_ok:
            raise RuntimeError(f"Не удалось подобрать метод download для Mail.ru oauth-get shard ({'; '.join(dl_errors)})")

        return put_ms, add_ms, len(items)


def make_padding(size_bytes: int, mode: str) -> bytes:
    if size_bytes <= 0:
        return b""
    if mode == "ascii":
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        block = bytes(alphabet[i % len(alphabet)] for i in range(min(4096, size_bytes)))
        reps = (size_bytes // len(block)) + 1
        return (block * reps)[:size_bytes]
    rng = random.Random(42)
    block = rng.randbytes(min(4096, size_bytes))
    reps = (size_bytes // len(block)) + 1
    return (block * reps)[:size_bytes]


def pack_chunk(seq: int, tx_us: int, ack_seq: int, padding: bytes) -> bytes:
    return HEADER_STRUCT.pack(MAGIC, seq, tx_us, ack_seq, len(padding)) + padding


def unpack_chunk(data: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(data) < HEADER_STRUCT.size:
        return None
    magic, seq, tx_us, ack_seq, plen = HEADER_STRUCT.unpack_from(data, 0)
    if magic != MAGIC or len(data) < HEADER_STRUCT.size + plen:
        return None
    return seq, tx_us, ack_seq, plen


@dataclass
class RingController:
    ring_slots: int
    ack_seq: int = 0
    in_flight: Dict[int, float] = field(default_factory=dict)
    ack_event: asyncio.Event = field(default_factory=asyncio.Event)

    def can_send(self, next_seq: int, max_inflight: int) -> bool:
        unacked = next_seq - self.ack_seq
        return unacked <= min(max_inflight, self.ring_slots - 2)

    def update_ack(self, ack_seq: int):
        if ack_seq > self.ack_seq:
            self.ack_seq = ack_seq
            self.ack_event.set()


async def call_blocking(executor: ThreadPoolExecutor, fn, *args):
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(executor, fn, *args)


async def run_with_retry(
    executor: ThreadPoolExecutor,
    metrics: PerAccountMetrics,
    stop_event: asyncio.Event,
    fn,
    *args,
):
    backoff = 0.35
    while not stop_event.is_set():
        try:
            return await call_blocking(executor, fn, *args)
        except HttpApiError as e:
            metrics.retries += 1
            wait = max(backoff, e.retry_after)
            if e.is_captcha:
                logger.warning(f"[Acc#{metrics.index}] Captcha/HTML block, sleep {wait:.2f}s")
            elif e.status == 429:
                logger.warning(f"[Acc#{metrics.index}] HTTP 429 throttle, sleep {wait:.2f}s")
            else:
                logger.warning(f"[Acc#{metrics.index}] {e}, retry in {wait:.2f}s")
            await asyncio.sleep(min(wait, 8.0))
            backoff = min(backoff * 2.0, 6.0)
        except Exception as e:
            metrics.retries += 1
            metrics.reconnects += 1
            logger.warning(f"[Acc#{metrics.index}] Network error: {e}, retry in {backoff:.2f}s")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2.0, 6.0)
    return None


async def run_account_pair(
    acc: MailruAccount,
    root_dir: str,
    ext: str,
    ring_slots: int,
    batch_kb: int,
    workers_per_dir: int,
    max_inflight: int,
    poll_active_ms: int,
    poll_quiet_ms: int,
    payload_mode: str,
    cleanup: bool,
    user_agent: str,
    stats: SoakStats,
    duration_secs: float,
):
    metrics = stats.accounts[acc.index]
    executor = ThreadPoolExecutor(
        max_workers=max(6, workers_per_dir * 4 + 4), thread_name_prefix=f"mailru{acc.index}"
    )
    session = SharedMailruSession(acc, metrics, user_agent)
    client_up_w = MailruSyncWorkerClient(session, metrics, user_agent)
    client_srv_poll = MailruSyncWorkerClient(session, metrics, user_agent)
    client_srv_r = MailruSyncWorkerClient(session, metrics, user_agent)
    client_cli_poll = MailruSyncWorkerClient(session, metrics, user_agent)
    client_cli_r = MailruSyncWorkerClient(session, metrics, user_agent)

    acc_root = f"{root_dir}/acc_{acc.index}"
    up_dir = f"{acc_root}/up"
    dn_dir = f"{acc_root}/dn"

    logger.info(f"[Acc#{acc.index}] Preflight OAuth + dispatcher + m1 ({acc.email})...")
    await call_blocking(executor, session.get_token)
    meta_u, up_u, dl_u = await call_blocking(executor, session.get_shards)
    logger.info(
        f"[Acc#{acc.index}] Shards OK | meta={meta_u} | up={up_u} | dl={dl_u}"
    )

    try:
        await call_blocking(executor, client_up_w.delete_path, acc_root)
    except Exception:
        pass
    await call_blocking(executor, client_up_w.ensure_dir, root_dir)
    await call_blocking(executor, client_up_w.ensure_dir, acc_root)
    await call_blocking(executor, client_up_w.ensure_dir, up_dir)
    await call_blocking(executor, client_up_w.ensure_dir, dn_dir)

    probe_payload = pack_chunk(0, int(time.time() * 1_000_000), 0, make_padding(4096, payload_mode))
    probe_path = f"{up_dir}/probe{ext}"
    put_ms, add_ms, items_cnt = await call_blocking(
        executor, client_up_w.probe_auth_modes, probe_path, probe_payload
    )
    await call_blocking(executor, client_up_w.delete_path, probe_path)
    logger.info(
        f"[Acc#{acc.index}] Preflight PASS (up_mode={session.upload_mode}, dl_mode={session.download_mode}) | "
        f"list_items={items_cnt} | PUT 4KiB={put_ms:.1f}ms | file/add={add_ms:.1f}ms"
    )

    # Сброс preflight-статистики перед началом чистого замера
    metrics.put_upload_ms.clear()
    metrics.put_mbps_samples.clear()
    metrics.file_add_ms.clear()
    metrics.poll_folder_ms.clear()
    metrics.get_data_ms.clear()
    metrics.get_mbps_samples.clear()
    metrics.http_other_err_count = 0

    stop_event = asyncio.Event()
    payload_size = max(64, batch_kb * 1024 - HEADER_STRUCT.size)
    padding = make_padding(payload_size, payload_mode)

    up_ring = RingController(ring_slots=ring_slots)
    srv_ack_up_seq = 0
    cli_ack_dn_seq = 0
    up_queue: asyncio.Queue[Tuple[int, int, bytes]] = asyncio.Queue(maxsize=workers_per_dir * 2)
    dn_queue: asyncio.Queue[Tuple[int, int, bytes]] = asyncio.Queue(maxsize=workers_per_dir * 2)

    async def client_generator():
        seq = 0
        while not stop_event.is_set():
            if not up_ring.can_send(seq + 1, max_inflight):
                up_ring.ack_event.clear()
                try:
                    await asyncio.wait_for(up_ring.ack_event.wait(), timeout=0.05)
                except asyncio.TimeoutError:
                    pass
                continue
            seq += 1
            now = time.time()
            tx_us = int(now * 1_000_000)
            up_ring.in_flight[seq] = now
            chunk = pack_chunk(seq, tx_us, cli_ack_dn_seq, padding)
            await up_queue.put((seq, tx_us, chunk))

    async def uploader_worker(queue: asyncio.Queue, target_dir: str, is_client: bool):
        cl = MailruSyncWorkerClient(session, metrics, user_agent)
        while not stop_event.is_set():
            try:
                seq, _, chunk = await asyncio.wait_for(queue.get(), timeout=0.1)
            except asyncio.TimeoutError:
                continue
            slot_name = f"s{seq % ring_slots:02d}{ext}"
            ok = await run_with_retry(
                executor, metrics, stop_event, cl.upload_bytes, f"{target_dir}/{slot_name}", chunk
            )
            if ok is not None:
                if is_client:
                    metrics.cli_tx_batches += 1
                    metrics.cli_tx_bytes += len(chunk)
                    stats.cli_tx_batches += 1
                    stats.cli_tx_bytes += len(chunk)
                else:
                    metrics.srv_tx_batches += 1
                    metrics.srv_tx_bytes += len(chunk)
                    stats.srv_tx_batches += 1
                    stats.srv_tx_bytes += len(chunk)

    async def poller_downloader(is_client: bool):
        nonlocal srv_ack_up_seq, cli_ack_dn_seq
        target_dir = dn_dir if is_client else up_dir
        poller = client_cli_poll if is_client else client_srv_poll
        reader = client_cli_r if is_client else client_srv_r
        seen_sig: Dict[str, Tuple[str, int, int]] = {}
        seen_seqs: set = set()
        contig_seq = 0
        last_hit = time.time()

        while not stop_event.is_set():
            items = await run_with_retry(executor, metrics, stop_event, poller.list_dir, target_dir)
            if items is None:
                break
            metrics.poll_requests += 1
            changed: List[str] = []
            for it in items:
                if it.get("kind") != "file" and it.get("type") != "file":
                    continue
                name = it.get("name", "")
                if not name.startswith("s") or not name.endswith(ext):
                    continue
                sig = (
                    str(it.get("hash", "")),
                    int(it.get("mtime", 0)),
                    int(it.get("size", 0)),
                )
                if seen_sig.get(name) != sig:
                    seen_sig[name] = sig
                    changed.append(name)

            if not changed:
                metrics.empty_polls += 1
                idle_active = (time.time() - last_hit) < 3.0
                sleep_s = (poll_active_ms if idle_active else poll_quiet_ms) / 1000.0
                await asyncio.sleep(sleep_s)
                continue

            metrics.poll_hits += 1
            last_hit = time.time()
            dl_tasks = [
                run_with_retry(executor, metrics, stop_event, reader.download_bytes, f"{target_dir}/{name}")
                for name in sorted(changed)
            ]
            blobs = await asyncio.gather(*dl_tasks, return_exceptions=True)
            decoded = []
            for b in blobs:
                if isinstance(b, bytes):
                    parsed = unpack_chunk(b)
                    if parsed is not None:
                        decoded.append((parsed[0], parsed[1], parsed[2], b))
            decoded.sort(key=lambda x: x[0])

            for seq, tx_us, ack_in_hdr, raw in decoded:
                if seq <= contig_seq or seq in seen_seqs:
                    continue
                seen_seqs.add(seq)
                while (contig_seq + 1) in seen_seqs:
                    contig_seq += 1
                    seen_seqs.discard(contig_seq)

                if is_client:
                    cli_ack_dn_seq = contig_seq
                    up_ring.update_ack(ack_in_hdr)
                    metrics.cli_rx_batches += 1
                    metrics.cli_rx_bytes += len(raw)
                    stats.cli_rx_batches += 1
                    stats.cli_rx_bytes += len(raw)

                    if seq < stats.max_seq_seen:
                        stats.out_of_order += 1
                    else:
                        stats.max_seq_seen = seq

                    sent_t = up_ring.in_flight.pop(seq, None)
                    if sent_t is not None:
                        rtt_ms = (time.time() - sent_t) * 1000.0
                        stats.rtt_samples_ms.append(rtt_ms)
                        if stats.cli_rx_batches == 1 or stats.cli_rx_batches % 10 == 0:
                            elapsed = max(0.1, time.time() - stats.start_time)
                            mbps = (stats.cli_rx_bytes * 8) / (elapsed * 1_000_000)
                            logger.info(
                                f"[ECHO #{seq} Acc#{acc.index}] RTT={rtt_ms:.1f}ms | "
                                f"RX={stats.cli_rx_bytes / (1024*1024):.2f} MiB ({mbps:.2f} Mbps) | "
                                f"InFlight={len(up_ring.in_flight)}"
                            )
                else:
                    srv_ack_up_seq = contig_seq
                    metrics.srv_rx_batches += 1
                    metrics.srv_rx_bytes += len(raw)
                    stats.srv_rx_batches += 1
                    stats.srv_rx_bytes += len(raw)
                    echo_chunk = pack_chunk(seq, tx_us, srv_ack_up_seq, padding)
                    await dn_queue.put((seq, tx_us, echo_chunk))

    tasks = [
        asyncio.create_task(client_generator()),
        asyncio.create_task(poller_downloader(is_client=False)),
        asyncio.create_task(poller_downloader(is_client=True)),
    ]
    for _ in range(workers_per_dir):
        tasks.append(asyncio.create_task(uploader_worker(up_queue, up_dir, is_client=True)))
        tasks.append(asyncio.create_task(uploader_worker(dn_queue, dn_dir, is_client=False)))

    async def progress_reporter():
        while not stop_event.is_set():
            await asyncio.sleep(15.0)
            elapsed = max(0.1, time.time() - stats.start_time)
            up_mbps = (stats.cli_tx_bytes * 8) / (elapsed * 1_000_000)
            dn_mbps = (stats.cli_rx_bytes * 8) / (elapsed * 1_000_000)
            logger.info(
                f"[Acc#{acc.index} @ {elapsed:.0f}/{duration_secs:.0f}s] "
                f"Up={up_mbps:.2f} Mbps ({stats.cli_tx_batches}) | "
                f"Dn={dn_mbps:.2f} Mbps ({stats.cli_rx_batches}) | "
                f"429={metrics.http_429_count} | Captcha={metrics.captcha_html_count} | "
                f"Polls={metrics.poll_requests} (hits={metrics.poll_hits})"
            )

    rep = asyncio.create_task(progress_reporter())
    try:
        await asyncio.sleep(duration_secs)
    finally:
        stop_event.set()
        rep.cancel()
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if cleanup:
            try:
                await call_blocking(executor, client_up_w.delete_path, acc_root)
                logger.info(f"[Acc#{acc.index}] Cleaned up {acc_root}")
            except Exception as e:
                logger.warning(f"[Acc#{acc.index}] Cleanup warning: {e}")
        executor.shutdown(wait=False)


def parse_accounts(args: argparse.Namespace) -> List[MailruAccount]:
    raw: List[Tuple[str, str]] = []
    if args.acc:
        for item in args.acc:
            if ":" not in item:
                raise ValueError(f"Неверный формат --acc '{item}', ожидается email:app_password")
            email, pwd = item.split(":", 1)
            raw.append((email.strip(), pwd.strip()))
    if args.email:
        pwd = args.password or os.getenv("ANET_MAILRU_PASS", "")
        if not pwd:
            raise ValueError("Для --email необходимо указать --pass (или ANET_MAILRU_PASS)")
        raw.append((args.email.strip(), pwd.strip()))
    env_acc = os.getenv("ANET_MAILRU_ACC", "").strip()
    if env_acc and not raw:
        for item in env_acc.split(","):
            if ":" in item:
                e, p = item.split(":", 1)
                raw.append((e.strip(), p.strip()))
    if not raw:
        raise ValueError(
            'Укажите хотя бы 1 аккаунт: --acc "user@mail.ru:app_password" '
            'или --email user@mail.ru --pass app_password'
        )
    return [MailruAccount(index=i, email=e, password=p) for i, (e, p) in enumerate(raw)]


async def main():
    parser = argparse.ArgumentParser(
        description="ANet Mail.ru Cloud Ring-Buffer Soak Test (1 or N accounts)"
    )
    parser.add_argument(
        "--acc",
        action="append",
        help='Аккаунт в формате "email@mail.ru:app_password" (можно указать 1 раз для N=1 или несколько)',
    )
    parser.add_argument("--email", default=os.getenv("ANET_MAILRU_EMAIL"), help="Email аккаунта")
    parser.add_argument("--pass", dest="password", help="Пароль внешнего приложения (Полный доступ!)")
    parser.add_argument("--root-dir", default="/anet_soak", help="Рабочая папка в Облаке Mail.ru")
    parser.add_argument("--ext", default=".txt", help="Расширение файлов слотов (по умолчанию: .txt)")
    parser.add_argument("--ring-slots", type=int, default=16, help="Количество слотов в кольцевом буфере (K)")
    parser.add_argument("--batch-kb", type=int, default=96, help="Размер чанка в KiB (как в IMAP тесте: 96)")
    parser.add_argument("--workers", type=int, default=2, help="Параллельных воркеров на направление")
    parser.add_argument("--max-inflight", type=int, default=8, help="Макс. неподтверждённых чанков в кольце")
    parser.add_argument("--poll-active-ms", type=int, default=100, help="Интервал поллинга в активном окне (мс)")
    parser.add_argument("--poll-quiet-ms", type=int, default=800, help="Интервал поллинга в простое (мс)")
    parser.add_argument(
        "--payload-mode",
        choices=["raw", "ascii"],
        default="raw",
        help="Тип содержимого: raw (бинарный шифротекст-имитация) или ascii",
    )
    parser.add_argument("--duration-mins", type=float, default=2.0, help="Длительность теста в минутах")
    parser.add_argument("--no-cleanup", action="store_true", help="Не удалять тестовую папку после завершения")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help="HTTP User-Agent")
    parser.add_argument("--log-file", default=LOG_FILE, help="Путь к файлу лога")
    parser.add_argument("--stats-file", default=STATS_FILE, help="Путь к JSON-файлу метрик")
    args = parser.parse_args()

    try:
        accounts = parse_accounts(args)
    except ValueError as e:
        parser.error(str(e))
        return

    if args.log_file:
        log_dir = os.path.dirname(args.log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        fh = logging.FileHandler(args.log_file, mode="w", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s] %(message)s"))
        logging.getLogger().addHandler(fh)

    duration_secs = max(15.0, args.duration_mins * 60.0)
    eff_inflight = max(1, args.max_inflight)
    stats = SoakStats(
        num_accounts=len(accounts),
        ring_slots=max(4, args.ring_slots),
        batch_kb=args.batch_kb,
        workers_per_dir=max(1, args.workers),
        payload_mode=args.payload_mode,
        max_inflight=eff_inflight,
        start_time=time.time(),
    )
    for acc in accounts:
        stats.accounts[acc.index] = PerAccountMetrics(index=acc.index, email=acc.email)

    root_norm = "/" + args.root_dir.strip("/")
    logger.info(
        f"Запуск Mail.ru Cloud Soak Test | Аккаунтов N={len(accounts)} | Ring K={stats.ring_slots} | "
        f"Чанк={args.batch_kb} KiB | Воркеров/напр={args.workers} | max-inflight={eff_inflight} | {duration_secs:.0f}s"
    )

    try:
        await asyncio.gather(
            *[
                run_account_pair(
                    acc=acc,
                    root_dir=root_norm,
                    ext=args.ext,
                    ring_slots=stats.ring_slots,
                    batch_kb=args.batch_kb,
                    workers_per_dir=stats.workers_per_dir,
                    max_inflight=eff_inflight,
                    poll_active_ms=args.poll_active_ms,
                    poll_quiet_ms=args.poll_quiet_ms,
                    payload_mode=args.payload_mode,
                    cleanup=not args.no_cleanup,
                    user_agent=args.user_agent,
                    stats=stats,
                    duration_secs=duration_secs,
                )
                for acc in accounts
            ]
        )
    finally:
        stats.mark_finished()
        logger.info(stats.format_report())
        if args.stats_file:
            stats_dir = os.path.dirname(args.stats_file)
            if stats_dir:
                os.makedirs(stats_dir, exist_ok=True)
            with open(args.stats_file, "w", encoding="utf-8") as f:
                json.dump(stats.to_summary_dict(), f, indent=2, ensure_ascii=False)
            logger.info(f"JSON-метрики сохранены в {args.stats_file}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.warning("Прервано пользователем.")
