#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sys
import urllib.request
from bisect import bisect_right
from datetime import datetime, timezone
from pathlib import Path


# USTC 黑名单下载地址。第一个失败时自动尝试下一个。
USTC_URLS = [
    "https://blackip.ustc.edu.cn/list.php?txt",
    "https://blackip.ustc.edu.cn/txt.php",
]

# APNIC 地址资源分配数据
APNIC_URL = (
    "https://ftp.apnic.net/stats/apnic/"
    "delegated-apnic-latest"
)

# 中国大陆、香港、澳门、台湾
REGIONS = {"CN", "HK", "MO", "TW"}

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "output"

USER_AGENT = (
    "blacklist/1.0 "
    "(GitHub Actions; contact repository owner)"
)


def download(url: str, timeout: int = 90) -> bytes:
    """下载指定 URL，并确保返回内容不为空。"""

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/plain,*/*",
        },
    )

    with urllib.request.urlopen(
        request,
        timeout=timeout,
    ) as response:
        data = response.read()

    if not data:
        raise RuntimeError(f"下载内容为空：{url}")

    return data


def download_ustc() -> tuple[bytes, str]:
    """
    尝试多个 USTC 下载地址。

    返回：
        (下载内容, 实际使用的 URL)
    """

    errors = []

    for url in USTC_URLS:
        try:
            data = download(url)
            text = data.decode("utf-8", errors="ignore")

            # 防止上游返回错误页面或验证页面
            has_ipv4 = re.search(
                r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}",
                text,
            )

            has_ipv6 = re.search(
                r"(?i)(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}",
                text,
            )

            if not has_ipv4 and not has_ipv6:
                raise RuntimeError(
                    "下载内容中没有检测到 IP 地址"
                )

            return data, url

        except Exception as exc:
            errors.append(f"{url}: {exc}")

    raise RuntimeError(
        "全部 USTC 下载地址均失败：\n"
        + "\n".join(errors)
    )


def parse_ustc(data: bytes):
    """
    解析 USTC 黑名单。

    结果会：
    - 忽略注释和空行
    - 过滤非公网地址
    - 将单个 IPv4 标准化为 /32
    - 将单个 IPv6 标准化为 /128
    - 合并重复、包含、相邻和重叠网段
    """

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

        # 去除 # 后面的行尾注释
        line = line.split("#", 1)[0].strip()

        # 提取第一个以空格、逗号或分号分隔的字段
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

        # 忽略私网、回环、链路本地、保留地址等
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
        raise RuntimeError(
            "USTC 黑名单解析后没有有效公网地址"
        )

    return ipv4_networks, ipv6_networks, invalid_lines


def parse_apnic(data: bytes):
    """
    从 APNIC delegated 数据提取 CN/HK/MO/TW 的 IPv4 和 IPv6。

    注意：
    这里的国家或地区代码代表地址资源的注册或分配地区，
    并不保证 IP 当前物理位置位于对应地区。
    """

    text = data.decode("utf-8", errors="replace")

    ipv4_networks = []
    ipv6_networks = []

    report_date = None
    accepted_records = 0

    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue

        parts = line.strip().split("|")

        # APNIC 文件头通常含有报告日期
        if (
            len(parts) >= 3
            and parts[0] == "2"
            and parts[1] == "apnic"
        ):
            report_date = parts[2]
            continue

        if len(parts) < 7:
            continue

        registry = parts[0]
        region = parts[1]
        resource_type = parts[2]
        start = parts[3]
        value = parts[4]
        status = parts[6].lower()

        if registry != "apnic":
            continue

        if region not in REGIONS:
            continue

        if status not in {"allocated", "assigned"}:
            continue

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

        except (
            ValueError,
            ipaddress.AddressValueError,
            ipaddress.NetmaskValueError,
        ):
            continue

    if not ipv4_networks:
        raise RuntimeError(
            "未能从 APNIC 数据提取 "
            "CN/HK/MO/TW IPv4 网段"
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
    """
    将大量 CIDR 转换成已合并的整数范围，
    用于高效率计算黑名单与地区地址范围的交集。
    """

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
            if (
                not merged
                or start > merged[-1][1] + 1
            ):
                merged.append([start, end])
            else:
                merged[-1][1] = max(
                    merged[-1][1],
                    end,
                )

        self.ranges = merged
        self.starts = [
            item[0]
            for item in merged
        ]

    def intersections(self, network):
        """返回指定 CIDR 与索引地址范围的所有交集。"""

        network_start = int(network.network_address)
        network_end = int(network.broadcast_address)

        position = (
            bisect_right(
                self.starts,
                network_start,
            )
            - 1
        )

        if position < 0:
            position = 0

        while position < len(self.ranges):
            range_start, range_end = self.ranges[position]

            if range_start > network_end:
                break

            overlap_start = max(
                network_start,
                range_start,
            )

            overlap_end = min(
                network_end,
                range_end,
            )

            if overlap_start <= overlap_end:
                if network.version == 4:
                    address_class = ipaddress.IPv4Address
                else:
                    address_class = ipaddress.IPv6Address

                yield from ipaddress.summarize_address_range(
                    address_class(overlap_start),
                    address_class(overlap_end),
                )

            position += 1


def intersect_networks(
    blacklist,
    regional_networks,
):
    """计算黑名单与地区地址范围的精确交集。"""

    if not blacklist or not regional_networks:
        return []

    index = NetworkIndex(regional_networks)
    result = []

    for network in blacklist:
        result.extend(
            index.intersections(network)
        )

    return list(
        ipaddress.collapse_addresses(result)
    )


def network_sort_key(network):
    """IPv4 优先，然后按地址及前缀长度排序。"""

    return (
        network.version,
        int(network.network_address),
        network.prefixlen,
    )


def write_text(
    path: Path,
    networks,
):
    """输出标准 CIDR 纯文本，每行一个地址或网段。"""

    ordered = sorted(
        networks,
        key=network_sort_key,
    )

    content = "".join(
        f"{network}\n"
        for network in ordered
    )

    path.write_text(
        content,
        encoding="utf-8",
    )


def routeros_escape(value: str) -> str:
    """转义 RouterOS 字符串中的反斜线和双引号。"""

    return (
        value
        .replace("\\", "\\\\")
        .replace('"', '\\"')
    )


def write_routeros_ipv4(
    path: Path,
    networks,
    list_name: str,
    comment: str,
):
    """生成 RouterOS IPv4 address-list 导入脚本。"""

    safe_list_name = routeros_escape(list_name)
    safe_comment = routeros_escape(comment)

    lines = [
        "# Generated automatically by GitHub Actions",
        "# Source: IP blacklist",
        "",
        "/ip firewall address-list remove "
        f'[find where list="{safe_list_name}"]',
        "",
    ]

    for network in sorted(
        networks,
        key=network_sort_key,
    ):
        lines.append(
            "/ip firewall address-list add "
            f'list="{safe_list_name}" '
            f"address={network} "
            f'comment="{safe_comment}"'
        )

    lines.append("")

    path.write_text(
        "\n".join(lines),
        encoding="utf-8",
    )


def write_routeros_ipv6(
    path: Path,
    networks,
    list_name: str,
    comment: str,
):
    """生成 RouterOS IPv6 address-list 导入脚本。"""

    safe_list_name = routeros_escape(list_name)
    safe_comment = routeros_escape(comment)

    lines = [
        "# Generated automatically by GitHub Actions",
        "# Source: IP blacklist",
        "",
        "/ipv6 firewall address-list remove "
        f'[find where list="{safe_list_name}"]',
        "",
    ]

    for network in sorted(
        networks,
        key=network_sort_key,
    ):
        lines.append(
            "/ipv6 firewall address-list add "
            f'list="{safe_list_name}" '
            f"address={network} "
            f'comment="{safe_comment}"'
        )

    lines.append("")

    path.write_text(
        "\n".join(lines),
        encoding="utf-8",
    )


def sha256_file(path: Path) -> str:
    """计算输出文件的 SHA-256。"""

    digest = hashlib.sha256()

    with path.open("rb") as file:
        while True:
            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            digest.update(chunk)

    return digest.hexdigest()


def validate_result(
    ustc_v4,
    ustc_v6,
    result_v4,
    result_v6,
):
    """在覆盖上一版本前执行基本合理性检查。"""

    total_source = len(ustc_v4) + len(ustc_v6)
    total_result = len(result_v4) + len(result_v6)

    if total_source == 0:
        raise RuntimeError(
            "USTC 原始有效地址数量为 0"
        )

    if total_result == 0:
        raise RuntimeError(
            "CN/HK/MO/TW 过滤结果为空，"
            "拒绝覆盖上一版本"
        )

    # 防止上游异常数据导致仓库和 RouterOS 文件异常膨胀
    if total_source > 1_000_000:
        raise RuntimeError(
            f"USTC 解析结果异常过大：{total_source}"
        )

    if total_result > 500_000:
        raise RuntimeError(
            f"地区过滤结果异常过大：{total_result}"
        )

    if len(result_v4) > 0 and not ustc_v4:
        raise RuntimeError(
            "IPv4 过滤结果存在，但 USTC IPv4 来源为空"
        )

    if len(result_v6) > 0 and not ustc_v6:
        raise RuntimeError(
            "IPv6 过滤结果存在，但 USTC IPv6 来源为空"
        )


def main():
    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    print("下载 USTC 黑名单……")

    ustc_data, ustc_url = download_ustc()

    print(f"使用 USTC 数据源：{ustc_url}")

    (
        ustc_v4,
        ustc_v6,
        invalid_lines,
    ) = parse_ustc(ustc_data)

    print("下载 APNIC delegated 数据……")

    apnic_data = download(APNIC_URL)

    (
        regional_v4,
        regional_v6,
        apnic_report_date,
        apnic_record_count,
    ) = parse_apnic(apnic_data)

    print("计算 CN/HK/MO/TW IPv4 交集……")

    result_v4 = intersect_networks(
        ustc_v4,
        regional_v4,
    )

    print("计算 CN/HK/MO/TW IPv6 交集……")

    result_v6 = intersect_networks(
        ustc_v6,
        regional_v6,
    )

    validate_result(
        ustc_v4,
        ustc_v6,
        result_v4,
        result_v6,
    )

    # 完整 USTC 文本名单
    block_v4_path = (
        OUTPUT_DIR / "block_ipv4.txt"
    )

    block_v6_path = (
        OUTPUT_DIR / "block_ipv6.txt"
    )

    # 完整 USTC RouterOS 名单
    block_rsc_v4_path = (
        OUTPUT_DIR / "block_ipv4.rsc"
    )

    block_rsc_v6_path = (
        OUTPUT_DIR / "block_ipv6.rsc"
    )

    # CN/HK/MO/TW 过滤后的文本名单
    filtered_v4_path = (
        OUTPUT_DIR / "block_cn_ipv4.txt"
    )

    filtered_v6_path = (
        OUTPUT_DIR / "block_cn_ipv6.txt"
    )

    # CN/HK/MO/TW 过滤后的 RouterOS 名单
    filtered_rsc_v4_path = (
        OUTPUT_DIR / "block_cn_ipv4.rsc"
    )

    filtered_rsc_v6_path = (
        OUTPUT_DIR / "block_cn_ipv6.rsc"
    )

    # 输出完整 USTC 文本名单
    write_text(
        block_v4_path,
        ustc_v4,
    )

    write_text(
        block_v6_path,
        ustc_v6,
    )

    # 输出完整 USTC RouterOS 名单
    write_routeros_ipv4(
        block_rsc_v4_path,
        ustc_v4,
        list_name="block_ipv4",
    )

    write_routeros_ipv6(
        block_rsc_v6_path,
        ustc_v6,
        list_name="block_ipv6",
    )

    # 输出地区过滤后的文本名单
    write_text(
        filtered_v4_path,
        result_v4,
    )

    write_text(
        filtered_v6_path,
        result_v6,
    )

    # 输出地区过滤后的 RouterOS 名单
    write_routeros_ipv4(
        filtered_rsc_v4_path,
        result_v4,
        list_name="block_cn_ipv4",
    )

    write_routeros_ipv6(
        filtered_rsc_v6_path,
        result_v6,
        list_name="block_cn_ipv6",
    )

    generated_files = [
        block_v4_path,
        block_v6_path,
        block_rsc_v4_path,
        block_rsc_v6_path,
        filtered_v4_path,
        filtered_v6_path,
        filtered_rsc_v4_path,
        filtered_rsc_v6_path,
    ]

    metadata = {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "regions": [
            "CN",
            "HK",
            "MO",
            "TW",
        ],
        "region_definition": (
            "APNIC registration/delegation "
            "economy code"
        ),
        "ustc_source": ustc_url,
        "apnic_source": APNIC_URL,
        "apnic_report_date": apnic_report_date,
        "apnic_accepted_records": (
            apnic_record_count
        ),

        # 兼容先前版本字段
        "ustc_ipv4_networks": len(ustc_v4),
        "ustc_ipv6_networks": len(ustc_v6),
        "china_ipv4_networks": len(regional_v4),
        "china_ipv6_networks": len(regional_v6),
        "result_ipv4_networks": len(result_v4),
        "result_ipv6_networks": len(result_v6),

        # 含义更明确的新字段
        "ustc_full_ipv4_networks": len(ustc_v4),
        "ustc_full_ipv6_networks": len(ustc_v6),
        "regional_ipv4_networks": len(regional_v4),
        "regional_ipv6_networks": len(regional_v6),
        "filtered_ipv4_networks": len(result_v4),
        "filtered_ipv6_networks": len(result_v6),

        "ignored_ustc_lines": len(invalid_lines),

        "routeros_lists": {
            "block_ipv4.rsc": "ustc_block_ipv4",
            "block_ipv6.rsc": "ustc_block_ipv6",
            "block_cn_ipv4.rsc": (
                "block_cn_ipv4"
            ),
            "block_cn_ipv6.rsc": (
                "block_cn_ipv6"
            ),
        },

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

    invalid_path = (
        OUTPUT_DIR / "ignored-lines.json"
    )

    if invalid_lines:
        # 防止异常输入令 ignored-lines.json 无限增大
        invalid_path.write_text(
            json.dumps(
                invalid_lines[:1000],
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    elif invalid_path.exists():
        invalid_path.unlink()

    print()
    print("生成完成：")

    print(
        f"完整 USTC IPv4：{len(ustc_v4)} 个网段，"
        f"已生成 {block_v4_path.name}、"
        f"{block_rsc_v4_path.name}"
    )

    print(
        f"完整 USTC IPv6：{len(ustc_v6)} 个网段，"
        f"已生成 {block_v6_path.name}、"
        f"{block_rsc_v6_path.name}"
    )

    print(
        "CN/HK/MO/TW IPv4 地址范围："
        f"{len(regional_v4)} 个网段"
    )

    print(
        "CN/HK/MO/TW IPv6 地址范围："
        f"{len(regional_v6)} 个网段"
    )

    print(
        f"过滤后 IPv4：{len(result_v4)} 个网段，"
        f"已生成 {filtered_v4_path.name}、"
        f"{filtered_rsc_v4_path.name}"
    )

    print(
        f"过滤后 IPv6：{len(result_v6)} 个网段，"
        f"已生成 {filtered_v6_path.name}、"
        f"{filtered_rsc_v6_path.name}"
    )

    print(
        f"无法解析的 USTC 行数："
        f"{len(invalid_lines)}"
    )

    print(
        f"元数据：{metadata_path.name}"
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