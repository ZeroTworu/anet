#!/usr/bin/env python3
import argparse
import asyncio
import ipaddress
import re
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

try:
    import resource
except ImportError:
    resource = None

TLS_PORTS = {443, 8443, 4443, 7443, 9443}
DEFAULT_PORTS = "443,8443,4443,7443,9443,5280,80"

WS_HEADERS = (
    "Connection: Upgrade\r\n"
    "Upgrade: websocket\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
)


def make_ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


SSL_CTX = make_ssl_ctx()


def bump_nofile(workers: int):
    if resource is None:
        return
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = min(hard, max(soft, workers * 2 + 512))
        if want > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception:
        pass


def parse_line_range(spec: str | None, total: int) -> tuple[int, int]:
    if not spec:
        return 1, total
    s = spec.strip().replace("-", ":")
    if ":" not in s:
        n = max(1, int(s))
        return n, min(total, n)
    left, right = s.split(":", 1)
    start = int(left) if left.strip() else 1
    end = int(right) if right.strip() else total
    return max(1, start), min(total, end)


def parse_cert_domains(der: bytes) -> list[str]:
    if not der:
        return []
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-ext", "subjectAltName"],
            input=der,
            stderr=subprocess.DEVNULL,
            timeout=2,
        ).decode("utf-8", errors="ignore")
    except Exception:
        return []
    raw = re.findall(r"(?:DNS:|CN\s*=\s*)([a-zA-Z0-9*._-]+)", out)
    domains = []
    for d in raw:
        d = d.strip().lower()
        if "." in d and not d.startswith("*.") and d not in domains:
            domains.append(d)
    return domains


async def tcp_open(ip: str, port: int, sem: asyncio.Semaphore, timeout: float) -> bool:
    async with sem:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            return False


async def http_req(
    ip: str,
    port: int,
    path: str,
    host: str | None = None,
    use_tls: bool = True,
    sni: str | None = None,
    extra_headers: str = "",
    timeout: float = 2.5,
) -> tuple[int, dict[str, str], bytes]:
    host_hdr = host or ip
    if port not in (80, 443):
        host_hdr = f"{host_hdr}:{port}"
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"User-Agent: Mozilla/5.0\r\n"
        f"Accept-Encoding: identity\r\n"
        f"{extra_headers}"
        f"Connection: close\r\n\r\n"
    ).encode()

    w = None
    try:
        kwargs = {"ssl": SSL_CTX, "server_hostname": sni} if use_tls else {}
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, **kwargs), timeout=timeout)
        w.write(req)
        await asyncio.wait_for(w.drain(), timeout=timeout)

        buf = bytearray()
        deadline = asyncio.get_running_loop().time() + timeout
        while len(buf) < 65536:
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(r.read(8192), timeout=rem)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\r\n\r\n" in buf and path.startswith("/xmpp-websocket"):
                break
        raw = bytes(buf)
    except Exception:
        return 0, {}, b""
    finally:
        if w is not None:
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass

    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin1", errors="ignore").split("\r\n")
    if not lines:
        return 0, {}, b""
    m = re.match(r"HTTP/\S+\s+(\d+)", lines[0])
    code = int(m.group(1)) if m else 0
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return code, hdrs, body


async def grab_cert_domains(ip: str, port: int, timeout: float) -> tuple[bool, list[str]]:
    w = None
    try:
        _, w = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=SSL_CTX, server_hostname=None),
            timeout=timeout,
        )
        ssl_obj = w.get_extra_info("ssl_object")
        der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else b""
        return True, parse_cert_domains(der)
    except Exception:
        return False, []
    finally:
        if w is not None:
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass


def extract_title(body: bytes) -> str:
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if not m:
        return ""
    t = re.sub(rb"\s+", b" ", m.group(1)).strip()
    return t.decode("utf-8", errors="replace")[:55]


class Stats:
    def __init__(self, total_ips: int):
        self.total = total_ips
        self.done = 0
        self.failed = 0
        self.open_hosts = 0
        self.ok_443 = 0
        self.jitsi = 0
        self.live: list[str] = []
        self.start = time.monotonic()

    def render(self) -> str:
        pct = (self.done * 100.0 / self.total) if self.total else 100.0
        width = 20
        filled = int(width * pct / 100.0)
        bar = "=" * max(0, filled - 1) + (">" if filled > 0 and self.done < self.total else ("=" if filled > 0 else ""))
        bar = bar.ljust(width)
        elapsed = max(0.001, time.monotonic() - self.start)
        speed = self.done / elapsed
        eta = int((self.total - self.done) / speed) if speed > 0 and self.done < self.total else 0
        return (
            f"[{bar}] {pct:5.1f}% | {self.done}/{self.total} | "
            f"443 OK: {self.ok_443} | OPEN: {self.open_hosts} | FAIL: {self.failed} | "
            f"JITSI: {self.jitsi} | {speed:4.0f} ip/s | ETA {eta}s"
        )


def log_hit(line: str, out_file: Path | None):
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()
    print(line, flush=True)
    if out_file is not None:
        with out_file.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


async def inspect_ip(
    ip: str,
    ports: list[int],
    timeout: float,
    jitsi_only: bool,
    stats: Stats,
    out_file: Path | None,
):
    loop = asyncio.get_running_loop()
    domains: list[str] = []

    try:
        ptr = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), timeout=1.0)
        if ptr and ptr[0] and "." in ptr[0]:
            domains.append(ptr[0].lower().rstrip("."))
    except Exception:
        pass

    notes = []
    jitsi_hits = []

    if 80 in ports:
        c80, h80, b80 = await http_req(ip, 80, "/", use_tls=False, timeout=timeout)
        loc = h80.get("location", "")
        if loc:
            m = re.search(r"https?://([^/:]+)", loc)
            if m and not re.match(r"^\d+\.\d+\.\d+\.\d+$", m.group(1)):
                d = m.group(1).lower()
                if d not in domains:
                    domains.append(d)
        srv = h80.get("server", "")
        ttl = extract_title(b80)
        if c80:
            notes.append(f"80:{c80}({srv or ttl})")

    for port in ports:
        if port == 80:
            continue
        is_tls = port in TLS_PORTS
        if is_tls:
            _, cert_doms = await grab_cert_domains(ip, port, timeout)
            for d in cert_doms:
                if d not in domains:
                    domains.append(d)

        targets = domains[:] if domains else [None]
        if None not in targets:
            targets.append(None)

        for host in targets:
            sni = host if is_tls else None
            c_cfg, _, b_cfg = await http_req(ip, port, "/config.js", host=host, use_tls=is_tls, sni=sni, timeout=timeout)
            cfg_txt = b_cfg.decode("utf-8", errors="ignore")
            is_jitsi = c_cfg == 200 and any(k in cfg_txt for k in ("config.hosts", "xmpp-websocket", "http-bind", "Jitsi"))

            if is_jitsi:
                auth = "AUTH" if re.search(r"tokenAuthUrl|enableUserRolesBasedOnToken\s*:\s*true|disableAnonymous\s*:\s*true", cfg_txt, re.I) else "OPEN"
                ws_cfg = re.search(r"websocket\s*:\s*['\"]([^'\"]+)", cfg_txt)
                ws_url = ws_cfg.group(1) if ws_cfg else ""
                ws_code, _, _ = await http_req(
                    ip, port, "/xmpp-websocket?room=testcheck123",
                    host=host, use_tls=is_tls, sni=sni, extra_headers=WS_HEADERS, timeout=timeout
                )
                jitsi_hits.append(f"JITSI [{auth}] {host or ip}:{port} WS:{ws_code} cfg_ws={ws_url}")
                break

            c_root, h_root, b_root = await http_req(ip, port, "/", host=host, use_tls=is_tls, sni=sni, timeout=timeout)
            if c_root:
                ttl = extract_title(b_root)
                srv = h_root.get("server", "")
                tag = "[VKS?]" if re.search(r"jitsi|ktalk|толк|контур|meet|livekit|bbb|bigblue", ttl + cfg_txt, re.I) else ""
                if not jitsi_only or tag:
                    notes.append(f"{port}/{host or ip}:{c_root}({srv}{'|' + ttl if ttl else ''}) {tag}".strip())
                break

        dom_str = ",".join(domains[:2]) if domains else "-"
        if jitsi_hits:
            stats.jitsi += len(jitsi_hits)
            for h in jitsi_hits:
                line = f"[+] {ip:15s} | ports={ports} | {h}"
                stats.live.append(line)
                log_hit(line, out_file)
        else:
            detail = " ; ".join(notes) if notes else f"ports={ports} (TCP open, no HTTP / TLS requires SNI)"
            line = f"    {ip:15s} | ports={ports} | dom={dom_str} | {detail}"
            stats.live.append(line)
            if not jitsi_only or any("[VKS?]" in n for n in notes):
                log_hit(line, out_file)


def load_networks(targets: list[str], lines_spec: str | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw_items: list[str] = []
    for t in targets:
        p = Path(t)
        if p.is_file():
            file_lines = [
                x.strip()
                for x in p.read_text(encoding="utf-8", errors="ignore").splitlines()
                if x.strip() and not x.strip().startswith("#")
            ]
            s, e = parse_line_range(lines_spec, len(file_lines))
            selected = file_lines[s - 1 : e]
            print(f"[*] Файл {p.name}: всего {len(file_lines)} строк, взято [{s}:{e}] -> {len(selected)} CIDR", file=sys.stderr)
            raw_items.extend(selected)
        else:
            raw_items.append(t)

    nets = []
    for item in raw_items:
        nets.append(ipaddress.ip_network(item, strict=False))
    return nets


async def run(targets: list[str], lines_spec: str | None, ports: list[int], workers: int, timeout: float, jitsi_only: bool, out_path: str | None):
    bump_nofile(workers)
    nets = load_networks(targets, lines_spec)
    total_ips = sum((n.num_addresses - 2 if n.num_addresses > 2 else n.num_addresses) for n in nets)
    if total_ips == 0:
        print("[!] Пустой диапазон.", file=sys.stderr)
        return

    out_file = Path(out_path) if out_path else None
    print(f"[*] Подсетей: {len(nets)} | IP: {total_ips} | порты: {ports} | потоков: {workers}", file=sys.stderr)

    stats = Stats(total_ips)
    sem = asyncio.Semaphore(workers)
    num_workers = max(16, min(total_ips, workers // max(1, min(len(ports), 3))))
    queue: asyncio.Queue[str | None] = asyncio.Queue(maxsize=num_workers * 2)
    stop_event = asyncio.Event()

    async def producer():
        for net in nets:
            it = net.hosts() if net.num_addresses > 2 else [net.network_address]
            for ip in it:
                await queue.put(str(ip))
        for _ in range(num_workers):
            await queue.put(None)

    async def worker():
        while True:
            ip = await queue.get()
            try:
                if ip is None:
                    return
                res = await asyncio.gather(*(tcp_open(ip, p, sem, timeout) for p in ports))
                open_ports = [p for p, ok in zip(ports, res) if ok]
                if open_ports:
                    stats.open_hosts += 1
                    if 443 in open_ports:
                        stats.ok_443 += 1
                    await inspect_ip(ip, open_ports, max(timeout, 2.5), jitsi_only, stats, out_file)
                else:
                    stats.failed += 1
                stats.done += 1
            finally:
                queue.task_done()

    async def progress_loop():
        while not stop_event.is_set():
            sys.stderr.write(f"\r\033[K{stats.render()}")
            sys.stderr.flush()
            await asyncio.sleep(0.25)

    prog_task = asyncio.create_task(progress_loop())
    try:
        prod_task = asyncio.create_task(producer())
        worker_tasks = [asyncio.create_task(worker()) for _ in range(num_workers)]
        await prod_task
        await asyncio.gather(*worker_tasks)
    finally:
        stop_event.set()
        prog_task.cancel()
        try:
            await prog_task
        except asyncio.CancelledError:
            pass
        sys.stderr.write(f"\r\033[K{stats.render()}\n")
        sys.stderr.flush()
    if stats.live:
        print(f"\n=== Сводка по живым хостам ({len(stats.live)}) ===", flush=True)
        for row in stats.live:
            print(row, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Fast async WRTC/Jitsi subnet scanner")
    ap.add_argument("targets", nargs="+", help="CIDR (напр. 95.167.57.0/24) или файл со списком CIDR")
    ap.add_argument("-L", "--lines", default=None, help="Диапазон строк из файла CIDR (напр. 1:50, 51:100, 101:)")
    ap.add_argument("-p", "--ports", default=DEFAULT_PORTS, help=f"Порты через запятую (default: {DEFAULT_PORTS})")
    ap.add_argument("-w", "--workers", type=int, default=400, help="Макс. одновременных коннектов (default: 400)")
    ap.add_argument("-t", "--timeout", type=float, default=1.2, help="TCP таймаут в сек (default: 1.2)")
    ap.add_argument("--jitsi", action="store_true", help="Печатать только Jitsi / ВКС кандидатов")
    ap.add_argument("-o", "--out", default=None, help="Сохранять найденное в файл")
    args = ap.parse_args()

    ports = [int(x.strip()) for x in args.ports.split(",") if x.strip()]
    try:
        asyncio.run(run(args.targets, args.lines, ports, args.workers, args.timeout, args.jitsi, args.out))
    except KeyboardInterrupt:
        print("\n[!] Остановлено пользователем.", file=sys.stderr)