#!/usr/bin/env python3
"""
ANet Cloud-Disk Matrix Soak Runner
===================================
Автоматический ~2-часовой матричный прогон комбинаций:
  - размер чанка (`--batch-kb`)
  - количество параллельных воркеров на направление (`--workers`)
  - размер окна неподтверждённых чанков (`--max-inflight`)
  - интервал поллинга (`--poll-active-ms`)

Для каждого кейса запускает `mailru_cloud_soak_test.py` или `ydisk_soak_test.py`
в отдельном подпроцессе с изолированными `--stats-file`, `--log-file` и рабочей папкой,
делает паузу cooldown между прогонами (чтобы сбросить rate-limit окна облака),
после каждого шага обновляет сводный JSON и печатает сравнительную таблицу.

Примеры запуска:
  # Стандартный ~2-часовой комплексный прогон на Mail.ru (15 кейсов x 8 мин + паузы):
  python3 contrib/scripts/cloud_matrix_soak.py --provider mailru --acc "user@mail.ru:app_password"

  # Проверить расписание без запуска:
  python3 contrib/scripts/cloud_matrix_soak.py --provider mailru --acc "user@mail.ru:pass" --dry-run

  # Прогон на Яндекс.Диске:
  python3 contrib/scripts/cloud_matrix_soak.py --provider ydisk --token "y0_..." --preset 1h
"""

import argparse
import datetime
import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MAILRU_SCRIPT = os.path.join(SCRIPT_DIR, "mailru_cloud_soak_test.py")
YDISK_SCRIPT = os.path.join(SCRIPT_DIR, "ydisk_soak_test.py")


@dataclass
class MatrixCase:
    cid: str
    group: str
    batch_kb: int
    workers: int
    max_inflight: int
    ring_slots: int
    poll_active_ms: int = 100
    poll_quiet_ms: int = 800
    note: str = ""


def auto_ring_slots(max_inflight: int) -> int:
    # Держим K >= 16 и >= 2 * max_inflight, чтобы пишущие воркеры никогда не упирались
    # в невычитанные слоты при локальных перекосах OOO.
    return max(16, max_inflight * 2)


def build_preset(name: str) -> List[MatrixCase]:
    cases_2h = [
        # --- Группа A: влияние размера батча при w=2, плотном окне inflight=4 ---
        MatrixCase("c01_b96_w2_i4", "batch_sweep", 96, 2, 4, auto_ring_slots(4), 100, 800, "Baseline 96 KiB (w=2, inf=4)"),
        MatrixCase("c02_b256_w2_i4", "batch_sweep", 256, 2, 4, auto_ring_slots(4), 100, 800, "256 KiB (w=2, inf=4)"),
        MatrixCase("c03_b512_w2_i4", "batch_sweep", 512, 2, 4, auto_ring_slots(4), 100, 800, "512 KiB (w=2, inf=4)"),
        MatrixCase("c04_b1024_w2_i4", "batch_sweep", 1024, 2, 4, auto_ring_slots(4), 100, 800, "1 MiB (w=2, inf=4)"),

        # --- Группа B: кривая max-inflight при 256 KiB, w=4 (пайплайн vs bufferbloat) ---
        MatrixCase("c05_b256_w4_i4", "inflight_sweep", 256, 4, 4, auto_ring_slots(4), 100, 800, "inf=1.0x workers (min RTT)"),
        MatrixCase("c06_b256_w4_i6", "inflight_sweep", 256, 4, 6, auto_ring_slots(6), 100, 800, "inf=1.5x workers (balanced)"),
        MatrixCase("c07_b256_w4_i8", "inflight_sweep", 256, 4, 8, auto_ring_slots(8), 100, 800, "inf=2.0x workers"),
        MatrixCase("c08_b256_w4_i12", "inflight_sweep", 256, 4, 12, auto_ring_slots(12), 100, 800, "inf=3.0x workers (bufferbloat check)"),

        # --- Группа C: крупные батчи при w=4 ---
        MatrixCase("c09_b512_w4_i6", "high_throughput", 512, 4, 6, auto_ring_slots(6), 100, 800, "512 KiB (w=4, inf=6)"),
        MatrixCase("c10_b512_w4_i8", "high_throughput", 512, 4, 8, auto_ring_slots(8), 100, 800, "512 KiB (w=4, inf=8)"),
        MatrixCase("c11_b1024_w4_i6", "high_throughput", 1024, 4, 6, auto_ring_slots(6), 100, 800, "1 MiB (w=4, inf=6)"),
        MatrixCase("c12_b1024_w4_i8", "high_throughput", 1024, 4, 8, auto_ring_slots(8), 100, 800, "1 MiB (w=4, inf=8)"),

        # --- Группа D: высокая конкурентность (w=6) и агрессивный поллинг ---
        MatrixCase("c13_b256_w6_i9", "concurrency_stress", 256, 6, 9, auto_ring_slots(9), 100, 800, "w=6 stress 256 KiB (inf=9)"),
        MatrixCase("c14_b512_w6_i9", "concurrency_stress", 512, 6, 9, auto_ring_slots(9), 100, 800, "w=6 stress 512 KiB (inf=9)"),
        MatrixCase("c15_b256_w4_i6_p50", "poll_tuning", 256, 4, 6, auto_ring_slots(6), 50, 500, "Fast poll 50ms check"),
    ]

    if name == "2h":
        return cases_2h
    if name == "1h":
        wanted = {
            "c01_b96_w2_i4",
            "c02_b256_w2_i4",
            "c05_b256_w4_i4",
            "c06_b256_w4_i6",
            "c08_b256_w4_i12",
            "c09_b512_w4_i6",
            "c11_b1024_w4_i6",
            "c13_b256_w6_i9",
        }
        return [c for c in cases_2h if c.cid in wanted]
    if name == "quick":
        wanted = {
            "c01_b96_w2_i4",
            "c02_b256_w2_i4",
            "c06_b256_w4_i6",
            "c09_b512_w4_i6",
            "c11_b1024_w4_i6",
            "c13_b256_w6_i9",
        }
        return [c for c in cases_2h if c.cid in wanted]
    raise ValueError(f"Unknown preset: {name}")


def fmt_duration(seconds: float) -> str:
    s = max(0, int(round(seconds)))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    if h > 0:
        return f"{h}h {m:02d}m {sec:02d}s"
    return f"{m}m {sec:02d}s"


def render_table(results: List[dict]) -> str:
    if not results:
        return "(пока нет завершённых кейсов)"

    header = (
        f"{'Case':<20} {'St':<4} {'KiB':>5} {'W':>2} {'Inf':>3} {'K':>2} {'Poll':>4} | "
        f"{'Up Mbps':>7} {'Dn Mbps':>7} {'SumMbps':>7} | "
        f"{'RTT p50':>7} {'RTT p95':>7} | {'RPS':>5} {'429':>3} {'Cap':>3} {'5xx':>3} {'Loss':>4}"
    )
    sep = "-" * len(header)
    lines = [sep, header, sep]

    def sort_key(r: dict):
        summary = r.get("summary") or {}
        up = float(summary.get("uplink_mbps", 0.0))
        dn = float(summary.get("downlink_mbps", 0.0))
        ok = 1 if r.get("status") == "OK" else 0
        return (ok, up + dn)

    for r in sorted(results, key=sort_key, reverse=True):
        c = r["case"]
        s = r.get("summary") or {}
        up = float(s.get("uplink_mbps", 0.0))
        dn = float(s.get("downlink_mbps", 0.0))
        rtt50 = float(s.get("rtt_p50_ms", 0.0)) / 1000.0
        rtt95 = float(s.get("rtt_p95_ms", 0.0)) / 1000.0
        rps = float(s.get("total_rps_avg", 0.0))
        c429 = int(s.get("http_429", 0))
        cap = int(s.get("captcha_html", 0))
        c5xx = int(s.get("http_5xx", 0))
        loss = max(0, int(s.get("cli_tx_batches", 0)) - int(s.get("srv_rx_batches", 0))) + max(
            0, int(s.get("srv_tx_batches", 0)) - int(s.get("cli_rx_batches", 0))
        )
        lines.append(
            f"{c['cid']:<20} {r['status']:<4} {c['batch_kb']:>5} {c['workers']:>2} {c['max_inflight']:>3} "
            f"{c['ring_slots']:>2} {c['poll_active_ms']:>4} | "
            f"{up:>7.3f} {dn:>7.3f} {up + dn:>7.3f} | "
            f"{rtt50:>6.2f}s {rtt95:>6.2f}s | {rps:>5.1f} {c429:>3} {cap:>3} {c5xx:>3} {loss:>4}"
        )
    lines.append(sep)
    return "\n".join(lines)


def save_summary(path: str, meta: dict, results: List[dict]):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = {
        "meta": meta,
        "completed_cases": len(results),
        "results": results,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser(
        description="ANet Cloud-Disk Matrix Soak Runner (комбинации batch_kb x workers x max_inflight)"
    )
    parser.add_argument(
        "--provider",
        choices=["mailru", "ydisk"],
        default="mailru",
        help="Облако для прогона: mailru или ydisk (по умолчанию: mailru)",
    )
    parser.add_argument(
        "--acc",
        action="append",
        help='Для --provider mailru: "email@mail.ru:app_password" (можно указать несколько)',
    )
    parser.add_argument(
        "--token",
        action="append",
        help='Для --provider ydisk: OAuth-токен "y0_..." (можно указать несколько)',
    )
    parser.add_argument(
        "--preset",
        choices=["2h", "1h", "quick"],
        default="2h",
        help="Набор кейсов: 2h (15 кейсов), 1h (8 кейсов), quick (6 кейсов)",
    )
    parser.add_argument(
        "--mins-per-case",
        type=float,
        default=None,
        help="Длительность каждого кейса в минутах (по умолчанию: 8.0 для 2h, 7.5 для 1h, 2.0 для quick)",
    )
    parser.add_argument(
        "--cooldown-secs",
        type=int,
        default=15,
        help="Пауза между кейсами в секундах (по умолчанию: 15)",
    )
    parser.add_argument("--ext", default=".txt", help="Расширение файлов слотов (.txt)")
    parser.add_argument(
        "--payload-mode",
        choices=["raw", "ascii"],
        default="raw",
        help="Тип содержимого: raw или ascii",
    )
    parser.add_argument(
        "--root-dir",
        default=None,
        help="Базовая папка в облаке (по умолчанию: /anet_matrix для mailru, disk:/anet_matrix для ydisk)",
    )
    parser.add_argument(
        "--out-dir",
        default="matrix_results",
        help="Папка для логов, JSON-метрик каждого кейса и общей сводки",
    )
    parser.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Остановить матрицу при первом падении кейса (по умолчанию продолжает остальные)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Показать план матрицы, параметры и расчётное время без реального запуска",
    )
    args = parser.parse_args()

    default_mins = {"2h": 8.0, "1h": 7.5, "quick": 2.0}[args.preset]
    mins_per_case = args.mins_per_case if args.mins_per_case is not None else default_mins
    mins_per_case = max(0.3, mins_per_case)

    if args.provider == "mailru":
        if not args.acc and not os.getenv("ANET_MAILRU_ACC") and not os.getenv("ANET_MAILRU_EMAIL"):
            if not args.dry_run:
                parser.error('Для --provider mailru укажите --acc "email@mail.ru:app_password" (или ANET_MAILRU_ACC)')
        base_root = (args.root_dir or "/anet_matrix").rstrip("/")
        script_path = MAILRU_SCRIPT
    else:
        if not args.token and not os.getenv("ANET_YDISK_TOKEN"):
            if not args.dry_run:
                parser.error('Для --provider ydisk укажите --token "y0_..." (или ANET_YDISK_TOKEN)')
        base_root = (args.root_dir or "disk:/anet_matrix").rstrip("/")
        script_path = YDISK_SCRIPT

    cases = build_preset(args.preset)
    n_cases = len(cases)
    total_run_secs = n_cases * mins_per_case * 60.0 + max(0, n_cases - 1) * max(0, args.cooldown_secs)
    eta_finish = datetime.datetime.now() + datetime.timedelta(seconds=total_run_secs)

    print("=" * 96)
    print(
        f"ANet Cloud Matrix Soak | provider={args.provider} | preset={args.preset} | "
        f"cases={n_cases} x {mins_per_case:.1f}m + cooldown {args.cooldown_secs}s"
    )
    print(
        f"Расчётная длительность: {fmt_duration(total_run_secs)} "
        f"(ориентировочное завершение: {eta_finish.strftime('%Y-%m-%d %H:%M:%S')})"
    )
    print(f"Результаты и логи будут сохраняться в: {os.path.abspath(args.out_dir)}")
    print("=" * 96)
    for idx, c in enumerate(cases, 1):
        print(
            f"  [{idx:02d}/{n_cases:02d}] {c.cid:<20} | batch={c.batch_kb:>4} KiB | "
            f"w={c.workers} | inf={c.max_inflight:>2} | K={c.ring_slots:>2} | "
            f"poll={c.poll_active_ms}/{c.poll_quiet_ms}ms | {c.note}"
        )
    print("=" * 96)

    if args.dry_run:
        return

    run_ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(args.out_dir, f"{args.provider}_{args.preset}_{run_ts}")
    os.makedirs(run_dir, exist_ok=True)
    summary_path = os.path.join(run_dir, "cloud_matrix_summary.json")

    meta = {
        "provider": args.provider,
        "preset": args.preset,
        "mins_per_case": mins_per_case,
        "cooldown_secs": args.cooldown_secs,
        "payload_mode": args.payload_mode,
        "ext": args.ext,
        "started_at": datetime.datetime.now().isoformat(),
        "total_planned_cases": n_cases,
    }

    results: List[dict] = []
    interrupted = False

    for idx, c in enumerate(cases, 1):
        stats_file = os.path.join(run_dir, f"{c.cid}_stats.json")
        log_file = os.path.join(run_dir, f"{c.cid}.log")
        case_root = f"{base_root}/{c.cid}"

        cmd = [
            sys.executable,
            script_path,
            "--root-dir",
            case_root,
            "--ext",
            args.ext,
            "--ring-slots",
            str(c.ring_slots),
            "--batch-kb",
            str(c.batch_kb),
            "--workers",
            str(c.workers),
            "--max-inflight",
            str(c.max_inflight),
            "--poll-active-ms",
            str(c.poll_active_ms),
            "--poll-quiet-ms",
            str(c.poll_quiet_ms),
            "--payload-mode",
            args.payload_mode,
            "--duration-mins",
            f"{mins_per_case:.2f}",
            "--log-file",
            log_file,
            "--stats-file",
            stats_file,
        ]
        if args.provider == "mailru" and args.acc:
            for acc in args.acc:
                cmd.extend(["--acc", acc])
        elif args.provider == "ydisk" and args.token:
            for tok in args.token:
                cmd.extend(["--token", tok])

        print(
            f"\n>>> [{idx}/{n_cases}] СТАРТ {c.cid}: batch={c.batch_kb} KiB, "
            f"workers={c.workers}, max-inflight={c.max_inflight}, K={c.ring_slots}, "
            f"poll={c.poll_active_ms}ms ({c.note})"
        )

        t0 = time.time()
        rc = -1
        proc = None
        try:
            proc = subprocess.Popen(cmd)
            rc = proc.wait()
        except KeyboardInterrupt:
            interrupted = True
            print("\n[MATRIX] Получен Ctrl+C — останавливаю текущий кейс...")
            if proc is not None and proc.poll() is None:
                try:
                    proc.send_signal(signal.SIGINT)
                    proc.wait(timeout=12)
                except Exception:
                    proc.kill()
                    proc.wait()
            rc = proc.returncode if proc is not None and proc.returncode is not None else -2

        elapsed = time.time() - t0
        summary: Optional[dict] = None
        if os.path.exists(stats_file):
            try:
                with open(stats_file, "r", encoding="utf-8") as f:
                    summary = json.load(f)
            except Exception as e:
                print(f"[MATRIX] Не удалось прочитать {stats_file}: {e}")

        status = "OK" if (rc == 0 and summary is not None) else ("INT" if interrupted else "ERR")
        results.append(
            {
                "index": idx,
                "status": status,
                "return_code": rc,
                "wall_secs": round(elapsed, 2),
                "case": asdict(c),
                "stats_file": stats_file,
                "log_file": log_file,
                "summary": summary,
            }
        )
        meta["updated_at"] = datetime.datetime.now().isoformat()
        save_summary(summary_path, meta, results)

        print(f"\n[MATRIX] Промежуточная таблица после {idx}/{n_cases} (сводка: {summary_path}):")
        print(render_table(results))

        if interrupted:
            break
        if status != "OK" and args.stop_on_error:
            print("[MATRIX] Остановка из-за --stop-on-error.")
            break

        if idx < n_cases and args.cooldown_secs > 0:
            print(f"[MATRIX] Cooldown {args.cooldown_secs}s перед следующим кейсом...")
            try:
                time.sleep(args.cooldown_secs)
            except KeyboardInterrupt:
                interrupted = True
                print("\n[MATRIX] Прервано во время cooldown.")
                break

    meta["finished_at"] = datetime.datetime.now().isoformat()
    meta["interrupted"] = interrupted
    save_summary(summary_path, meta, results)

    print("\n" + "=" * 96)
    print(f"ИТОГИ МАТРИЧНОГО ПРОГОНА ({len(results)}/{n_cases} кейсов) | Сводка: {summary_path}")
    print("=" * 96)
    print(render_table(results))


if __name__ == "__main__":
    main()
