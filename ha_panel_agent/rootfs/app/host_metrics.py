"""Read-only host telemetry collector for HA Panel Agent Add-on (no elevated privileges required).

Reads standard Linux sysfs/procfs interfaces exposed read-only inside the add-on container:
- CPU / SoC temperature from `/sys/class/thermal/thermal_zone*/temp` and `/sys/class/hwmon/hwmon*/temp*_input`
- CPU usage from `/proc/stat`, load averages from `/proc/loadavg`
- Memory usage from `/proc/meminfo`, disk usage via `shutil.disk_usage`, uptime from `/proc/uptime`
- Network RX/TX totals from `/proc/net/dev`

If the host hardware or container does not expose a thermal sensor, reports
`temperature_available=False` with an explicit explanation instead of fabricating data.
"""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

_PREFERRED_THERMAL_HINTS = (
    "x86_pkg_temp",
    "coretemp",
    "cpu-thermal",
    "cpu_thermal",
    "soc_thermal",
    "soc-thermal",
    "k10temp",
    "zenpower",
    "bcm2835_thermal",
    "package id",
    "tctl",
    "tdie",
    "cpu",
    "acpitz",
)

_PREV_CPU_SAMPLE: tuple[int, int] | None = None


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return None


def _parse_temp_celsius(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError:
        return None
    if val > 200.0:
        val = val / 1000.0
    if -20.0 <= val <= 125.0:
        return round(val, 1)
    return None


def _priority_rank(label: str) -> int:
    low = (label or "").lower()
    for idx, hint in enumerate(_PREFERRED_THERMAL_HINTS):
        if hint in low:
            return idx
    return len(_PREFERRED_THERMAL_HINTS) + 1


def read_cpu_temperature(sysfs_root: Path | str = "/sys") -> tuple[float | None, str | None, str | None]:
    """Return `(temperature_c, sensor_label, unavailable_reason)` without elevated privileges."""
    root = Path(sysfs_root)
    candidates: list[tuple[int, str, float]] = []

    thermal_dir = root / "class" / "thermal"
    if thermal_dir.is_dir():
        for zone in sorted(thermal_dir.glob("thermal_zone*")):
            temp_val = _parse_temp_celsius(_read_text(zone / "temp"))
            if temp_val is None:
                continue
            ztype = _read_text(zone / "type") or zone.name
            candidates.append((_priority_rank(ztype), ztype, temp_val))

    hwmon_dir = root / "class" / "hwmon"
    if hwmon_dir.is_dir():
        for mon in sorted(hwmon_dir.glob("hwmon*")):
            mon_name = _read_text(mon / "name") or mon.name
            for temp_file in sorted(mon.glob("temp*_input")):
                temp_val = _parse_temp_celsius(_read_text(temp_file))
                if temp_val is None:
                    continue
                prefix = temp_file.name.removesuffix("_input")
                sub_label = _read_text(mon / f"{prefix}_label")
                full_label = f"{mon_name}:{sub_label}" if sub_label else mon_name
                candidates.append((_priority_rank(full_label), full_label, temp_val))

    if candidates:
        candidates.sort(key=lambda item: (item[0], item[1]))
        _, sensor_label, temp_c = candidates[0]
        return temp_c, sensor_label, None

    return (
        None,
        None,
        "Sprzęt lub kontener dodatku nie udostępnia czujnika temperatury (/sys/class/thermal, /sys/class/hwmon).",
    )


def _read_proc_stat_sample(procfs: Path) -> tuple[int, int] | None:
    raw = _read_text(procfs / "stat")
    if not raw:
        return None
    for line in raw.splitlines():
        if line.startswith("cpu "):
            parts = line.split()[1:]
            nums: list[int] = []
            for p in parts[:8]:
                try:
                    nums.append(int(p))
                except ValueError:
                    return None
            if len(nums) >= 4:
                idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
                total = sum(nums)
                return idle, total
    return None


def _read_cpu_percent(procfs: Path) -> float | None:
    global _PREV_CPU_SAMPLE
    sample1 = _read_proc_stat_sample(procfs)
    if sample1 is None:
        return None
    prev = _PREV_CPU_SAMPLE
    _PREV_CPU_SAMPLE = sample1
    if prev is None:
        time.sleep(0.05)
        sample2 = _read_proc_stat_sample(procfs)
        if sample2 is None:
            return None
        _PREV_CPU_SAMPLE = sample2
        prev, sample1 = sample1, sample2
    idle_delta = sample1[0] - prev[0]
    total_delta = sample1[1] - prev[1]
    if total_delta <= 0:
        return None
    busy = max(0.0, min(100.0, (1.0 - (idle_delta / total_delta)) * 100.0))
    return round(busy, 1)


def _read_meminfo(procfs: Path) -> tuple[float | None, float | None, float | None]:
    raw = _read_text(procfs / "meminfo")
    if not raw:
        return None, None, None
    values: dict[str, int] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        parts = rest.strip().split()
        if parts and parts[0].isdigit():
            values[k.strip()] = int(parts[0])  # KiB
    total_kb = values.get("MemTotal")
    avail_kb = values.get("MemAvailable")
    if avail_kb is None and "MemFree" in values:
        avail_kb = values.get("MemFree", 0) + values.get("Buffers", 0) + values.get("Cached", 0)
    if not total_kb or total_kb <= 0 or avail_kb is None:
        return None, None, None
    used_kb = max(0, total_kb - avail_kb)
    total_mb = round(total_kb / 1024.0, 1)
    used_mb = round(used_kb / 1024.0, 1)
    pct = round((used_kb / total_kb) * 100.0, 1)
    return pct, used_mb, total_mb


def _read_loadavg(procfs: Path) -> tuple[float | None, float | None, float | None]:
    raw = _read_text(procfs / "loadavg")
    if not raw:
        return None, None, None
    parts = raw.split()
    if len(parts) < 3:
        return None, None, None
    try:
        return round(float(parts[0]), 2), round(float(parts[1]), 2), round(float(parts[2]), 2)
    except ValueError:
        return None, None, None


def _read_uptime_text(procfs: Path) -> str | None:
    raw = _read_text(procfs / "uptime")
    if not raw:
        return None
    try:
        secs = int(float(raw.split()[0]))
    except (IndexError, ValueError):
        return None
    total_mins = max(0, secs // 60)
    days, rem = divmod(total_mins, 60 * 24)
    hours, mins = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days} d")
    if hours or days:
        parts.append(f"{hours} godz.")
    parts.append(f"{mins} min")
    return " ".join(parts)


def _read_net_dev_mb(procfs: Path) -> tuple[float | None, float | None]:
    raw = _read_text(procfs / "net" / "dev")
    if not raw:
        return None, None
    rx_total = 0
    tx_total = 0
    found = False
    for line in raw.splitlines()[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        if iface.strip() == "lo":
            continue
        cols = rest.split()
        if len(cols) >= 9 and cols[0].isdigit() and cols[8].isdigit():
            rx_total += int(cols[0])
            tx_total += int(cols[8])
            found = True
    if not found:
        return None, None
    return round(rx_total / (1024 * 1024), 1), round(tx_total / (1024 * 1024), 1)


def _read_disk_usage(disk_path: Path | str = "/") -> tuple[float | None, float | None, float | None]:
    try:
        usage = shutil.disk_usage(str(disk_path))
        if usage.total <= 0:
            return None, None, None
        total_gb = round(usage.total / (1024**3), 2)
        used_gb = round(usage.used / (1024**3), 2)
        pct = round((usage.used / usage.total) * 100.0, 1)
        return pct, used_gb, total_gb
    except OSError:
        return None, None, None


def collect_host_metrics(
    *,
    sysfs_root: Path | str = "/sys",
    procfs_root: Path | str = "/proc",
    disk_path: Path | str = "/",
) -> dict[str, Any]:
    """Collect read-only host metrics safely inside the add-on container."""
    procfs = Path(procfs_root)
    temp_c, temp_sensor, temp_reason = read_cpu_temperature(sysfs_root)
    cpu_pct = _read_cpu_percent(procfs)
    mem_pct, mem_used_mb, mem_total_mb = _read_meminfo(procfs)
    disk_pct, disk_used_gb, disk_total_gb = _read_disk_usage(disk_path)
    load_1m, load_5m, load_15m = _read_loadavg(procfs)
    rx_mb, tx_mb = _read_net_dev_mb(procfs)
    uptime_text = _read_uptime_text(procfs)

    return {
        "source": "addon_host",
        "temperature_c": temp_c,
        "temperature_sensor": temp_sensor,
        "temperature_available": temp_c is not None,
        "temperature_unavailable_reason": temp_reason,
        "cpu_percent": cpu_pct,
        "memory_percent": mem_pct,
        "memory_used_mb": mem_used_mb,
        "memory_total_mb": mem_total_mb,
        "disk_percent": disk_pct,
        "disk_used_gb": disk_used_gb,
        "disk_total_gb": disk_total_gb,
        "load_1m": load_1m,
        "load_5m": load_5m,
        "load_15m": load_15m,
        "network_rx_mb": rx_mb,
        "network_tx_mb": tx_mb,
        "uptime_text": uptime_text,
    }
