#!/usr/bin/env python3
"""
Yandex Disk Ring-Buffer Full-Duplex Soak Test for ANet (Cloud-Disk Transport Prototype)
======================================================================================
Тестирует пропускную способность, задержки, лимиты 429 и тихий троттлинг (128 KiB/s)
Яндекс.Диска (REST API cloud-api.yandex.net/v1/disk) в режиме двустороннего
кольцевого буфера (по умолчанию на 1 аккаунте, с поддержкой пула N>=1 аккаунтов).

Архитектура на 1 аккаунте (N=1):
  - Папка `up/` (Client -> Server) и папка `dn/` (Server -> Client) внутри `--root-dir`.
  - Фиксированное кольцо из K слотов (`s00.txt .. s{K-1}.txt`) с перезаписью (`overwrite=true`)
    и расширением `.txt` (плюс браузерный User-Agent для снижения риска троттлинга по расширению).
  - Без `IDLE`: чтение работает через адаптивный поллинг `GET /v1/disk/resources`
    с отслеживанием изменений `(md5, modified, size)` без лишних запросов stat по файлам.
  - Zero-Overwrite управление окном: клиент не перезаписывает слот `seq`, пока сервер не
    подтвердит приём через piggyback `ack_seq` в обратных чанках (или лимит окна <= K - 2).

Запуск на 1 аккаунте:
  python3 contrib/scripts/ydisk_soak_test.py --token "y0_AgAAAA..." --duration-mins 3
"""

import argparse
import asyncio
import http.client
import json
import logging
import os
import random
import ssl
import struct
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

LOG_FILE = "ydisk_soak_speed.log"
STATS_FILE = "ydisk_soak_stats.json"

MAGIC = b"ANET"
# [4B magic][8B seq][8B tx_us][8B ack_seq][4B payload_len] = 32 bytes
HEADER_STRUCT = struct.Struct(">4sQQQI")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("YDISK-SOAK")


def percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p))
    return sorted_vals[idx]


@dataclass
class AccountConfig:
    index: int
    token: str
    masked: str


@dataclass
class PerAccountMetrics:
    index: int
    masked: str

    cli_tx_batches: int = 0
    cli_tx_bytes: int = 0
    srv_rx_batches: int = 0
    srv_rx_bytes: int = 0
    srv_tx_batches: int = 0
    srv_tx_bytes: int = 0
    cli_rx_batches: int = 0
    cli_rx_bytes: int = 0

    get_upload_url_ms: List[float] = field(default_factory=list)
    put_data_ms: List[float] = field(default_factory=list)
    put_mbps_samples: List[float] = field(default_factory=list)
    poll_list_ms: List[float] = field(default_factory=list)
    get_download_url_ms: List[float] = field(default_factory=list)
    get_data_ms: List[float] = field(default_factory=list)
    get_mbps_samples: List[float] = field(default_factory=list)

    http_429_count: int = 0
    http_5xx_count: int = 0
    http_other_err_count: int = 0
    poll_requests: int = 0
    poll_hits: int = 0
    empty_polls: int = 0
    reconnects: int = 0
    retries: int = 0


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
        up_url, put_ms, put_mbps = [], [], []
        poll_ms, dn_url, get_ms, get_mbps = [], [], [], []
        c429 = c5xx = c_err = polls = hits = empty = recon = retries = 0
        for m in self.accounts.values():
            up_url.extend(m.get_upload_url_ms)
            put_ms.extend(m.put_data_ms)
            put_mbps.extend(m.put_mbps_samples)
            poll_ms.extend(m.poll_list_ms)
            dn_url.extend(m.get_download_url_ms)
            get_ms.extend(m.get_data_ms)
            get_mbps.extend(m.get_mbps_samples)
            c429 += m.http_429_count
            c5xx += m.http_5xx_count
            c_err += m.http_other_err_count
            polls += m.poll_requests
            hits += m.poll_hits
            empty += m.empty_polls
            recon += m.reconnects
            retries += m.retries
        return {
            "up_url": sorted(up_url),
            "put_ms": sorted(put_ms),
            "put_mbps": sorted(put_mbps),
            "poll_ms": sorted(poll_ms),
            "dn_url": sorted(dn_url),
            "get_ms": sorted(get_ms),
            "get_mbps": sorted(get_mbps),
            "http_429": c429,
            "http_5xx": c5xx,
            "http_other_err": c_err,
            "polls": polls,
            "poll_hits": hits,
            "empty_polls": empty,
            "reconnects": recon,
            "retries": retries,
        }

    def to_summary_dict(self) -> dict:
        elapsed = self.elapsed()
        agg = self.aggregate_latencies()
        rtt_s = sorted(self.rtt_samples_ms)
        up_mbps = (self.cli_tx_bytes * 8) / (elapsed * 1_000_000)
        dn_mbps = (self.cli_rx_bytes * 8) / (elapsed * 1_000_000)
        total_rps = (
            len(agg["up_url"]) + len(agg["put_ms"]) + agg["polls"] + len(agg["dn_url"]) + len(agg["get_ms"])
        ) / elapsed
        return {
            "provider": "yandex_disk",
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
            "get_upload_url_p50_ms": round(percentile(agg["up_url"], 0.50), 2),
            "put_data_p50_ms": round(percentile(agg["put_ms"], 0.50), 2),
            "put_single_stream_p50_mbps": round(percentile(agg["put_mbps"], 0.50), 3),
            "poll_list_p50_ms": round(percentile(agg["poll_ms"], 0.50), 2),
            "get_download_url_p50_ms": round(percentile(agg["dn_url"], 0.50), 2),
            "get_data_p50_ms": round(percentile(agg["get_ms"], 0.50), 2),
            "get_single_stream_p50_mbps": round(percentile(agg["get_mbps"], 0.50), 3),
            "total_rps_avg": round(total_rps, 2),
            "http_429": agg["http_429"],
            "http_5xx": agg["http_5xx"],
            "http_other_err": agg["http_other_err"],
            "poll_requests": agg["polls"],
            "poll_hits": agg["poll_hits"],
            "empty_polls": agg["empty_polls"],
            "reconnects": agg["reconnects"],
            "retries": agg["retries"],
            "out_of_order": self.out_of_order,
            "errors_sample": self.errors[:15],
        }

    def format_report(self) -> str:
        d = self.to_summary_dict()
        agg = self.aggregate_latencies()
        rtt_s = sorted(self.rtt_samples_ms)
        return f"""
================================================================================
  ИТОГОВЫЙ ОТЧЕТ SOAK-ТЕСТА: YANDEX DISK (N={self.num_accounts}, Ring K={self.ring_slots})
================================================================================
Конфигурация:     Батч={self.batch_kb} KiB | Воркеров/напр={self.workers_per_dir} | Режим={self.payload_mode}
Время теста:      {d['elapsed_secs']:.1f} сек ({d['elapsed_secs'] / 60.0:.2f} мин)
Суммарный RPS:    {d['total_rps_avg']:.2f} req/s (API + uploader + downloader)

ТРАФИК (Goodput):
- Uplink  (CLI -> Disk): {self.cli_tx_batches} чанков ({self.cli_tx_bytes / (1024*1024):.2f} MiB | {d['uplink_mbps']:.3f} Mbps)
- Server RX:             {self.srv_rx_batches} чанков ({self.srv_rx_bytes / (1024*1024):.2f} MiB)
- Server TX (Downlink):  {self.srv_tx_batches} чанков ({self.srv_tx_bytes / (1024*1024):.2f} MiB)
- Downlink(Disk -> CLI): {self.cli_rx_batches} чанков ({self.cli_rx_bytes / (1024*1024):.2f} MiB | {d['downlink_mbps']:.3f} Mbps)
- Недоставлено за тест:  Uplink={max(0, self.cli_tx_batches - self.srv_rx_batches)}, Downlink={max(0, self.srv_tx_batches - self.cli_rx_batches)}

ЗАДЕРЖКИ DATA PLANE (мс):
- End-to-End RTT (Echo):  p50={d['rtt_p50_ms']:.1f} | p95={d['rtt_p95_ms']:.1f} | p99={d['rtt_p99_ms']:.1f} | max={d['rtt_max_ms']:.1f} (N={len(rtt_s)})
- 1) GET /upload link:    p50={d['get_upload_url_p50_ms']:.1f} | p95={percentile(agg['up_url'], 0.95):.1f}
- 2) PUT payload:         p50={d['put_data_p50_ms']:.1f} | p95={percentile(agg['put_ms'], 0.95):.1f} (поток p50={d['put_single_stream_p50_mbps']:.2f} Mbps)
- 3) GET list (poll):     p50={d['poll_list_p50_ms']:.1f} | p95={percentile(agg['poll_ms'], 0.95):.1f}
- 4) GET /download link:  p50={d['get_download_url_p50_ms']:.1f} | p95={percentile(agg['dn_url'], 0.95):.1f}
- 5) GET payload:         p50={d['get_data_p50_ms']:.1f} | p95={percentile(agg['get_ms'], 0.95):.1f} (поток p50={d['get_single_stream_p50_mbps']:.2f} Mbps)

ЛИМИТЫ, ПОЛЛИНГ И ОШИБКИ:
- Поллинг (листинги):     всего={d['poll_requests']} | с новыми чанками={d['poll_hits']} | пустых={d['empty_polls']}
- HTTP 429 (Throttle):    {d['http_429']}
- HTTP 5xx ошибки:        {d['http_5xx']}
- Прочие HTTP/TLS сбои:   {d['http_other_err']} (переподключений: {d['reconnects']}, ретраев: {d['retries']})
- Out-of-order чанков:    {d['out_of_order']}
================================================================================
"""


class HttpApiError(RuntimeError):
    def __init__(self, status: int, message: str, retry_after: float = 0.0):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.retry_after = retry_after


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

    def close_thread_conns(self):
        conns = self._get_conns()
        for conn in list(conns.values()):
            try:
                conn.close()
            except Exception:
                pass
        conns.clear()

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

            last_exc: Optional[Exception] = None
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
                        # На CDN redirect Authorization на Yandex downloader не нужен
                        if headers and "Authorization" in headers and host == "cloud-api.yandex.net":
                            req_headers.pop("Authorization", None)
                        break
                    return status, resp_headers, raw
                except (
                    http.client.HTTPException,
                    OSError,
                    ssl.SSLError,
                    TimeoutError,
                ) as e:
                    last_exc = e
                    self._drop_conn(key)
                    if attempt == 0:
                        continue
                    raise
            else:
                if last_exc:
                    raise last_exc
        raise RuntimeError(f"Too many redirects for {url}")


class YDiskSyncClient:
    API_BASE = "https://cloud-api.yandex.net/v1/disk"

    def __init__(self, account: AccountConfig, metrics: PerAccountMetrics, user_agent: str):
        self.account = account
        self.metrics = metrics
        self.http = KeepAliveHostPool(timeout=25.0, user_agent=user_agent)
        self.auth_headers = {
            "Authorization": f"OAuth {account.token}",
            "Accept": "application/json",
        }

    def _check_resp(self, status: int, headers: Dict[str, str], body: bytes) -> dict:
        if status == 429:
            self.metrics.http_429_count += 1
            ra = 1.0
            if "retry-after" in headers:
                try:
                    ra = max(0.2, float(headers["retry-after"]))
                except ValueError:
                    pass
            raise HttpApiError(429, body.decode("utf-8", errors="replace")[:200], retry_after=ra)
        if 500 <= status < 600:
            self.metrics.http_5xx_count += 1
            raise HttpApiError(status, body.decode("utf-8", errors="replace")[:200])
        if status >= 400:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(status, body.decode("utf-8", errors="replace")[:200])
        if not body:
            return {}
        return json.loads(body.decode("utf-8"))

    def ensure_dir(self, remote_path: str):
        q = urllib.parse.urlencode({"path": remote_path})
        status, headers, body = self.http.request(
            "PUT", f"{self.API_BASE}/resources?{q}", headers=self.auth_headers
        )
        if status in (200, 201, 409):
            return
        self._check_resp(status, headers, body)

    def delete_path(self, remote_path: str, permanently: bool = True):
        q = urllib.parse.urlencode(
            {"path": remote_path, "permanently": "true" if permanently else "false"}
        )
        status, headers, body = self.http.request(
            "DELETE", f"{self.API_BASE}/resources?{q}", headers=self.auth_headers
        )
        if status in (200, 202, 204, 404):
            return
        self._check_resp(status, headers, body)

    def list_dir(self, remote_path: str) -> List[dict]:
        t0 = time.perf_counter()
        q = urllib.parse.urlencode(
            {
                "path": remote_path,
                "limit": 200,
                "fields": "_embedded.items.name,_embedded.items.type,_embedded.items.md5,_embedded.items.size,_embedded.items.modified",
            }
        )
        status, headers, body = self.http.request(
            "GET", f"{self.API_BASE}/resources?{q}", headers=self.auth_headers
        )
        data = self._check_resp(status, headers, body)
        ms = (time.perf_counter() - t0) * 1000.0
        self.metrics.poll_list_ms.append(ms)
        return data.get("_embedded", {}).get("items", [])

    def upload_bytes(self, remote_path: str, payload: bytes) -> Tuple[float, float]:
        t0 = time.perf_counter()
        q = urllib.parse.urlencode({"path": remote_path, "overwrite": "true"})
        status, headers, body = self.http.request(
            "GET", f"{self.API_BASE}/resources/upload?{q}", headers=self.auth_headers
        )
        data = self._check_resp(status, headers, body)
        href = data["href"]
        t_link_ms = (time.perf_counter() - t0) * 1000.0
        self.metrics.get_upload_url_ms.append(t_link_ms)

        t1 = time.perf_counter()
        st2, hdr2, b2 = self.http.request(
            "PUT",
            href,
            headers={"Content-Type": "text/plain; charset=utf-8", "Content-Length": str(len(payload))},
            body=payload,
        )
        if st2 == 429:
            self.metrics.http_429_count += 1
            raise HttpApiError(429, b2.decode("utf-8", errors="replace")[:200], retry_after=1.0)
        if 500 <= st2 < 600:
            self.metrics.http_5xx_count += 1
            raise HttpApiError(st2, b2.decode("utf-8", errors="replace")[:200])
        if st2 >= 400:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(st2, b2.decode("utf-8", errors="replace")[:200])
        dt_put = max(1e-4, time.perf_counter() - t1)
        t_put_ms = dt_put * 1000.0
        self.metrics.put_data_ms.append(t_put_ms)
        self.metrics.put_mbps_samples.append((len(payload) * 8) / (dt_put * 1_000_000))
        return t_link_ms, t_put_ms

    def download_bytes(self, remote_path: str) -> bytes:
        t0 = time.perf_counter()
        q = urllib.parse.urlencode({"path": remote_path})
        status, headers, body = self.http.request(
            "GET", f"{self.API_BASE}/resources/download?{q}", headers=self.auth_headers
        )
        data = self._check_resp(status, headers, body)
        href = data["href"]
        self.metrics.get_download_url_ms.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        st2, hdr2, raw = self.http.request("GET", href, headers={})
        if st2 == 429:
            self.metrics.http_429_count += 1
            raise HttpApiError(429, raw.decode("utf-8", errors="replace")[:200], retry_after=1.0)
        if 500 <= st2 < 600:
            self.metrics.http_5xx_count += 1
            raise HttpApiError(st2, raw.decode("utf-8", errors="replace")[:200])
        if st2 >= 400:
            self.metrics.http_other_err_count += 1
            raise HttpApiError(st2, raw.decode("utf-8", errors="replace")[:200])
        dt_get = max(1e-4, time.perf_counter() - t1)
        self.metrics.get_data_ms.append(dt_get * 1000.0)
        self.metrics.get_mbps_samples.append((len(raw) * 8) / (dt_get * 1_000_000))
        return raw

    def check_quota(self) -> dict:
        status, headers, body = self.http.request("GET", f"{self.API_BASE}/", headers=self.auth_headers)
        return self._check_resp(status, headers, body)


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
    hdr = HEADER_STRUCT.pack(MAGIC, seq, tx_us, ack_seq, len(padding))
    return hdr + padding


def unpack_chunk(data: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(data) < HEADER_STRUCT.size:
        return None
    magic, seq, tx_us, ack_seq, plen = HEADER_STRUCT.unpack_from(data, 0)
    if magic != MAGIC:
        return None
    if len(data) < HEADER_STRUCT.size + plen:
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
    backoff = 0.25
    while not stop_event.is_set():
        try:
            return await call_blocking(executor, fn, *args)
        except HttpApiError as e:
            metrics.retries += 1
            wait = max(backoff, e.retry_after)
            if e.status == 429:
                logger.warning(f"[Acc#{metrics.index}] HTTP 429 throttle, sleep {wait:.2f}s")
            else:
                logger.warning(f"[Acc#{metrics.index}] {e}, retry in {wait:.2f}s")
            await asyncio.sleep(min(wait, 5.0))
            backoff = min(backoff * 2.0, 4.0)
        except Exception as e:
            metrics.retries += 1
            metrics.reconnects += 1
            logger.warning(f"[Acc#{metrics.index}] Network error: {e}, retry in {backoff:.2f}s")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2.0, 4.0)
    return None


async def run_account_pair(
    acc: AccountConfig,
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
    executor = ThreadPoolExecutor(max_workers=max(6, workers_per_dir * 4 + 4), thread_name_prefix=f"ydisk{acc.index}")
    client_up_w = YDiskSyncClient(acc, metrics, user_agent)
    client_srv_poll = YDiskSyncClient(acc, metrics, user_agent)
    client_srv_r = YDiskSyncClient(acc, metrics, user_agent)
    client_srv_w = YDiskSyncClient(acc, metrics, user_agent)
    client_cli_poll = YDiskSyncClient(acc, metrics, user_agent)
    client_cli_r = YDiskSyncClient(acc, metrics, user_agent)

    acc_root = f"{root_dir}/acc_{acc.index}"
    up_dir = f"{acc_root}/up"
    dn_dir = f"{acc_root}/dn"

    # Preflight self-test: проверка прав, квоты, записи/листинга/чтения 1 тестового чанка
    logger.info(f"[Acc#{acc.index}] Preflight check ({acc.masked})...")
    quota = await call_blocking(executor, client_up_w.check_quota)
    free_gb = (quota.get("total_space", 0) - quota.get("used_space", 0)) / (1024**3)
    logger.info(f"[Acc#{acc.index}] Yandex Disk OK | Free space: {free_gb:.2f} GiB | Root: {acc_root}")

    await call_blocking(executor, client_up_w.delete_path, acc_root, True)
    await call_blocking(executor, client_up_w.ensure_dir, root_dir)
    await call_blocking(executor, client_up_w.ensure_dir, acc_root)
    await call_blocking(executor, client_up_w.ensure_dir, up_dir)
    await call_blocking(executor, client_up_w.ensure_dir, dn_dir)

    probe_payload = pack_chunk(0, int(time.time() * 1_000_000), 0, make_padding(4096, payload_mode))
    probe_path = f"{up_dir}/probe{ext}"
    link_ms, put_ms = await call_blocking(executor, client_up_w.upload_bytes, probe_path, probe_payload)
    items = await call_blocking(executor, client_srv_poll.list_dir, up_dir)
    got_probe = await call_blocking(executor, client_srv_r.download_bytes, probe_path)
    if got_probe != probe_payload:
        raise RuntimeError(f"Preflight payload mismatch! sent={len(probe_payload)}, got={len(got_probe)}")
    await call_blocking(executor, client_up_w.delete_path, probe_path, True)
    logger.info(
        f"[Acc#{acc.index}] Preflight PASS | list_items={len(items)} | "
        f"get_upload_url={link_ms:.1f}ms | PUT 4KiB={put_ms:.1f}ms"
    )
    # Сбрасываем preflight-замеры перед стартом чистого окна
    metrics.get_upload_url_ms.clear()
    metrics.put_data_ms.clear()
    metrics.put_mbps_samples.clear()
    metrics.poll_list_ms.clear()
    metrics.get_download_url_ms.clear()
    metrics.get_data_ms.clear()
    metrics.get_mbps_samples.clear()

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

    async def uploader_worker(wid: int, queue: asyncio.Queue, target_dir: str, is_client: bool):
        cl = YDiskSyncClient(acc, metrics, user_agent)
        while not stop_event.is_set():
            try:
                seq, _, chunk = await asyncio.wait_for(queue.get(), timeout=0.1)
            except asyncio.TimeoutError:
                continue
            slot_name = f"s{seq % ring_slots:02d}{ext}"
            ok = await run_with_retry(executor, metrics, stop_event, cl.upload_bytes, f"{target_dir}/{slot_name}", chunk)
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
        seen_sig: Dict[str, Tuple[str, str, int]] = {}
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
                if it.get("type") != "file":
                    continue
                name = it.get("name", "")
                if not name.startswith("s") or not name.endswith(ext):
                    continue
                sig = (it.get("md5", ""), it.get("modified", ""), int(it.get("size", 0)))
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
            # Скачиваем изменившиеся слоты (параллельно до workers_per_dir)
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

    tasks = [asyncio.create_task(client_generator())]
    tasks.append(asyncio.create_task(poller_downloader(is_client=False)))
    tasks.append(asyncio.create_task(poller_downloader(is_client=True)))
    for w in range(workers_per_dir):
        tasks.append(asyncio.create_task(uploader_worker(w, up_queue, up_dir, is_client=True)))
        tasks.append(asyncio.create_task(uploader_worker(w, dn_queue, dn_dir, is_client=False)))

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
                f"429={metrics.http_429_count} | Polls={metrics.poll_requests} (hits={metrics.poll_hits})"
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
                await call_blocking(executor, client_up_w.delete_path, acc_root, True)
                logger.info(f"[Acc#{acc.index}] Cleaned up {acc_root}")
            except Exception as e:
                logger.warning(f"[Acc#{acc.index}] Cleanup warning: {e}")
        executor.shutdown(wait=False)


async def main():
    parser = argparse.ArgumentParser(
        description="ANet Yandex Disk Ring-Buffer Soak Test (1 or N accounts)"
    )
    parser.add_argument(
        "--token",
        action="append",
        help="OAuth-токен Яндекс.Диска (можно указать 1 раз для N=1 или несколько раз). Также читается ANET_YDISK_TOKEN",
    )
    parser.add_argument("--root-dir", default="disk:/anet_soak", help="Рабочая папка на Яндекс.Диске")
    parser.add_argument("--ext", default=".txt", help="Расширение файлов слотов (по умолчанию: .txt)")
    parser.add_argument("--ring-slots", type=int, default=16, help="Количество слотов в кольцевом буфере (K)")
    parser.add_argument("--batch-kb", type=int, default=96, help="Размер чанка в KiB (как в IMAP тесте: 96)")
    parser.add_argument("--workers", type=int, default=2, help="Параллельных воркеров на направление (PUT/GET)")
    parser.add_argument("--max-inflight", type=int, default=8, help="Макс. неподтверждённых чанков в кольце")
    parser.add_argument("--poll-active-ms", type=int, default=100, help="Интервал поллинга в активном окне (мс)")
    parser.add_argument("--poll-quiet-ms", type=int, default=800, help="Интервал поллинга в простое (мс)")
    parser.add_argument(
        "--payload-mode",
        choices=["raw", "ascii"],
        default="raw",
        help="Тип содержимого: raw (бинарный шифротекст-имитация) или ascii (A/B проверка заголовка)",
    )
    parser.add_argument("--duration-mins", type=float, default=2.0, help="Длительность теста в минутах")
    parser.add_argument("--no-cleanup", action="store_true", help="Не удалять тестовую папку после завершения")
    parser.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help="HTTP User-Agent")
    parser.add_argument("--log-file", default=LOG_FILE, help="Путь к файлу лога")
    parser.add_argument("--stats-file", default=STATS_FILE, help="Путь к JSON-файлу метрик")
    args = parser.parse_args()

    raw_tokens: List[str] = []
    if args.token:
        raw_tokens.extend([t.strip() for t in args.token if t.strip()])
    env_tok = os.getenv("ANET_YDISK_TOKEN", "").strip()
    if env_tok and not raw_tokens:
        raw_tokens.extend([t.strip() for t in env_tok.split(",") if t.strip()])

    if not raw_tokens:
        parser.error("Не передан OAuth-токен! Используйте --token 'y0_...' или переменную ANET_YDISK_TOKEN.")

    if args.log_file:
        log_dir = os.path.dirname(args.log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        fh = logging.FileHandler(args.log_file, mode="w", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] [%(name)s] %(message)s"))
        logging.getLogger().addHandler(fh)

    accounts = [
        AccountConfig(
            index=i,
            token=tok,
            masked=f"{tok[:6]}...{tok[-4:]}" if len(tok) > 12 else "***",
        )
        for i, tok in enumerate(raw_tokens)
    ]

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
        stats.accounts[acc.index] = PerAccountMetrics(index=acc.index, masked=acc.masked)

    logger.info(
        f"Запуск Yandex Disk Soak Test | Аккаунтов N={len(accounts)} | Ring K={stats.ring_slots} | "
        f"Чанк={args.batch_kb} KiB | Воркеров/напр={args.workers} | max-inflight={eff_inflight} | {duration_secs:.0f}s"
    )

    try:
        await asyncio.gather(
            *[
                run_account_pair(
                    acc=acc,
                    root_dir=args.root_dir.rstrip("/"),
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
