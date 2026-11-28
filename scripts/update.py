#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
import urllib.request
from bisect import bisect_right
from datetime import datetime, timezone
from pathlib import Path


USTC_URLS = [
    "https://blackip.ustc.edu.cn/list.php?txt",
    "https://blackip.ustc.edu.cn/txt.php",
]

APNIC_URL = (
    "https://ftp.apnic.net/stats/apnic/"
    "delegated-apnic-latest"
)

REGIONS = {"CN", "HK", "MO", "TW"}

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "output"

USER_AGENT = (
    "ustc-china-blacklist/1.0 "
    "(GitHub Actions; contact repository owner)"
)


def download(url: str, timeout: int = 90) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/plain,*/*",
        },
    )

    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read()

    if not data:
        raise RuntimeError(f"下载内容为空：{url}")

    return data


def download_ustc() -> tuple[bytes, str]:
    errors = []

    for url in USTC_URLS:
        try:
            data = download(url)

            text = data.decode("utf-8", errors="ignore")

            if not re.search(
                r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}",
                text,
            ):
                raise RuntimeError("内容中没有检测到 IPv4 地址")

            return data, url

        except Exception as exc:
            errors.append(f"{url}: {exc}")

    raise RuntimeError(
        "全部 USTC 下载地址均失败：\n" + "\n".join(errors)
    )


def parse_ustc(data: bytes):
    text = data.decode("utf-8", errors="ignore")

    ipv4_networks = []
    ipv6_networks = []
    invalid_lines = []

    for line_number, original_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = original_line.strip()

        if not line:
            continue

        if line.startswith(("#", ";", "//")):
            continue

        # 去除行尾注释和一些常见分隔符
        line = line.split("#", 1)[0].strip()
        token = re.split(r"[\s,;]+", line)[0].strip()

        if not token:
            continue

        try:
            network = ipaddress.ip_network(
                token,
                strict=False,
            )
        except ValueError:
            invalid_lines.append(
                {
                    "line": line_number,
                    "value": original_line,
                }
            )
            continue

        if not network.is_global:
            continue

        if network.version == 4:
            ipv4_networks.append(network)
        else:
            ipv6_networks.append(network)

    ipv4_networks = list(
        ipaddress.collapse_addresses(ipv4_networks)
    )
    ipv6_networks = list(
        ipaddress.collapse_addresses(ipv6_networks)
    )

    if not ipv4_networks and not ipv6_networks:
        raise RuntimeError("USTC 黑名单解析后没有有效公网地址")

    return ipv4_networks, ipv6_networks, invalid_lines


def parse_apnic(data: bytes):
    text = data.decode("utf-8", errors="replace")

    ipv4_networks = []
    ipv6_networks = []
    report_date = None
    accepted_records = 0

    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue

        parts = line.strip().split("|")

        # 文件头通常包含报告日期
        if (
            len(parts) >= 3
            and parts[0] == "2"
            and parts[1] == "apnic"
        ):
            report_date = parts[2]
            continue

        if len(parts) < 7:
            continue

        registry, region, resource_type = parts[0:3]

        if registry != "apnic":
            continue

        if region not in REGIONS:
            continue

        status = parts[6].lower()

        if status not in {"allocated", "assigned"}:
            continue

        start = parts[3]
        value = parts[4]

        try:
            if resource_type == "ipv4":
                count = int(value)

                if count <= 0:
                    continue

                first = ipaddress.IPv4Address(start)
                last = ipaddress.IPv4Address(
                    int(first) + count - 1
                )

                ipv4_networks.extend(
                    ipaddress.summarize_address_range(
                        first,
                        last,
                    )
                )

                accepted_records += 1

            elif resource_type == "ipv6":
                prefix_length = int(value)

                network = ipaddress.IPv6Network(
                    f"{start}/{prefix_length}",
                    strict=False,
                )

                ipv6_networks.append(network)
                accepted_records += 1

        except (ValueError, ipaddress.AddressValueError):
            continue

    if not ipv4_networks:
        raise RuntimeError(
            "未能从 APNIC 数据提取 CN/HK/MO/TW IPv4 网段"
        )

    ipv4_networks = list(
        ipaddress.collapse_addresses(ipv4_networks)
    )
    ipv6_networks = list(
        ipaddress.collapse_addresses(ipv6_networks)
    )

    return (
        ipv4_networks,
        ipv6_networks,
        report_date,
        accepted_records,
    )


class NetworkIndex:
    def __init__(self, networks):
        ranges = sorted(
            (
                int(network.network_address),
                int(network.broadcast_address),
            )
            for network in networks
        )

        merged = []

        for start, end in ranges:
            if not merged or start > merged[-1][1] + 1:
                merged.append([start, end])
            else:
                merged[-1][1] = max(
                    merged[-1][1],
                    end,
                )

        self.ranges = merged
        self.starts = [item[0] for item in merged]

    def intersections(self, network):
        network_start = int(network.network_address)
        network_end = int(network.broadcast_address)

        position = bisect_right(
            self.starts,
            network_start,
        ) - 1

        if position < 0:
            position = 0

        while position < len(self.ranges):
            range_start, range_end = self.ranges[position]

            if range_start > network_end:
                break

            overlap_start = max(network_start, range_start)
            overlap_end = min(network_end, range_end)

            if overlap_start <= overlap_end:
                address_class = (
                    ipaddress.IPv4Address
                    if network.version == 4
                    else ipaddress.IPv6Address
                )

                yield from ipaddress.summarize_address_range(
                    address_class(overlap_start),
                    address_class(overlap_end),
                )

            position += 1


def intersect_networks(blacklist, regional_networks):
    index = NetworkIndex(regional_networks)
    result = []

    for network in blacklist:
        result.extend(index.intersections(network))

    return list(ipaddress.collapse_addresses(result))


def network_sort_key(network):
    return (
        network.version,
        int(network.network_address),
        network.prefixlen,
    )


def write_text(path: Path, networks):
    ordered = sorted(networks, key=network_sort_key)

    content = "".join(
        f"{network}\n"
        for network in ordered
    )

    path.write_text(content, encoding="utf-8")


def routeros_escape(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
    )


def write_routeros_ipv4(path: Path, networks):
    list_name = "ustc_china_ipv4"

    lines = [
        "# Generated automatically by GitHub Actions",
        "# Regions: CN, HK, MO, TW",
        "# Source: USTC blacklist intersected with APNIC data",
        "",
        f'/ip firewall address-list remove '
        f'[find where list="{list_name}"]',
        "",
    ]

    for network in sorted(networks, key=network_sort_key):
        lines.append(
            "/ip firewall address-list add "
            f'list="{routeros_escape(list_name)}" '
            f"address={network} "
            'comment="USTC CN-HK-MO-TW"'
        )

    lines.append("")

    path.write_text(
        "\n".join(lines),
        encoding="utf-8",
    )


def write_routeros_ipv6(path: Path, networks):
    list_name = "ustc_china_ipv6"

    lines = [
        "# Generated automatically by GitHub Actions",
        "# Regions: CN, HK, MO, TW",
        "# Source: USTC blacklist intersected with APNIC data",
        "",
        f'/ipv6 firewall address-list remove '
        f'[find where list="{list_name}"]',
        "",
    ]

    for network in sorted(networks, key=network_sort_key):
        lines.append(
            "/ipv6 firewall address-list add "
            f'list="{routeros_escape(list_name)}" '
            f"address={network} "
            'comment="USTC CN-HK-MO-TW"'
        )

    lines.append("")

    path.write_text(
        "\n".join(lines),
        encoding="utf-8",
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)

    return digest.hexdigest()


def validate_result(
    ustc_v4,
    ustc_v6,
    result_v4,
    result_v6,
):
    total_source = len(ustc_v4) + len(ustc_v6)
    total_result = len(result_v4) + len(result_v6)

    if total_source == 0:
        raise RuntimeError("USTC 原始有效地址数量为 0")

    if total_result == 0:
        raise RuntimeError(
            "过滤结果为空，拒绝覆盖上一版本"
        )

    # 防止上游异常页面被当成有效结果
    if total_result > 500000:
        raise RuntimeError(
            f"过滤结果异常过大：{total_result}"
        )


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("下载 USTC 黑名单……")
    ustc_data, ustc_url = download_ustc()

    print(f"使用 USTC 数据源：{ustc_url}")
    ustc_v4, ustc_v6, invalid_lines = parse_ustc(
        ustc_data
    )

    print("下载 APNIC delegated 数据……")
    apnic_data = download(APNIC_URL)

    (
        china_v4,
        china_v6,
        apnic_report_date,
        apnic_record_count,
    ) = parse_apnic(apnic_data)

    print("计算 IPv4 交集……")
    result_v4 = intersect_networks(
        ustc_v4,
        china_v4,
    )

    print("计算 IPv6 交集……")
    result_v6 = intersect_networks(
        ustc_v6,
        china_v6,
    )

    validate_result(
        ustc_v4,
        ustc_v6,
        result_v4,
        result_v6,
    )

    txt_v4_path = OUTPUT_DIR / "ustc_china_ipv4.txt"
    txt_v6_path = OUTPUT_DIR / "ustc_china_ipv6.txt"
    rsc_v4_path = OUTPUT_DIR / "ustc_china_ipv4.rsc"
    rsc_v6_path = OUTPUT_DIR / "ustc_china_ipv6.rsc"

    write_text(txt_v4_path, result_v4)
    write_text(txt_v6_path, result_v6)
    write_routeros_ipv4(rsc_v4_path, result_v4)
    write_routeros_ipv6(rsc_v6_path, result_v6)

    generated_files = [
        txt_v4_path,
        txt_v6_path,
        rsc_v4_path,
        rsc_v6_path,
    ]

    metadata = {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "regions": ["CN", "HK", "MO", "TW"],
        "region_definition": (
            "APNIC registration/delegation economy code"
        ),
        "ustc_source": ustc_url,
        "apnic_source": APNIC_URL,
        "apnic_report_date": apnic_report_date,
        "apnic_accepted_records": apnic_record_count,
        "ustc_ipv4_networks": len(ustc_v4),
        "ustc_ipv6_networks": len(ustc_v6),
        "china_ipv4_networks": len(china_v4),
        "china_ipv6_networks": len(china_v6),
        "result_ipv4_networks": len(result_v4),
        "result_ipv6_networks": len(result_v6),
        "ignored_ustc_lines": len(invalid_lines),
        "files": {
            path.name: {
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
            for path in generated_files
        },
    }

    metadata_path = OUTPUT_DIR / "metadata.json"
    metadata_path.write_text(
        json.dumps(
            metadata,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    if invalid_lines:
        invalid_path = OUTPUT_DIR / "ignored-lines.json"
        invalid_path.write_text(
            json.dumps(
                invalid_lines[:1000],
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    else:
        invalid_path = OUTPUT_DIR / "ignored-lines.json"

        if invalid_path.exists():
            invalid_path.unlink()

    print(
        f"USTC IPv4：{len(ustc_v4)} 个网段"
    )
    print(
        f"USTC IPv6：{len(ustc_v6)} 个网段"
    )
    print(
        f"CN/HK/MO/TW IPv4：{len(china_v4)} 个网段"
    )
    print(
        f"CN/HK/MO/TW IPv6：{len(china_v6)} 个网段"
    )
    print(
        f"交集 IPv4：{len(result_v4)} 个网段"
    )
    print(
        f"交集 IPv6：{len(result_v6)} 个网段"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            f"更新失败：{exc}",
            file=sys.stderr,
        )
        sys.exit(1)
