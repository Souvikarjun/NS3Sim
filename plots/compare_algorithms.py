#!/usr/bin/env python3
"""Compare algorithm execution, crypto-operation, key-generation, and key-storage metrics."""

import argparse
import csv
import math
from collections import defaultdict
from pathlib import Path
from xml.sax.saxutils import escape


REQUIRED_FIELDS = {
    "algorithm",
    "avg_encap_ms",
    "avg_decaps_ms",
    "keygen_avg_ms",
    "key_storage_bytes",
}
TIME_COLORS = ("#4f46e5", "#2563eb", "#059669", "#d97706")


def mean(values):
    return sum(values) / len(values)


def read_results(csv_path):
    grouped = defaultdict(list)
    with csv_path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        missing = REQUIRED_FIELDS.difference(reader.fieldnames or [])
        if missing:
            raise ValueError("CSV missing columns: " + ", ".join(sorted(missing)))
        for line_number, row in enumerate(reader, start=2):
            name = (row.get("algorithm") or "").strip()
            if not name:
                continue
            try:
                data = {
                    field: float(row[field])
                    for field in REQUIRED_FIELDS
                    if field != "algorithm"
                }
            except (TypeError, ValueError) as error:
                raise ValueError(f"Invalid numeric value on CSV line {line_number}") from error
            grouped[name].append(data)
    if not grouped:
        raise ValueError("No algorithm result rows found in " + str(csv_path))

    results = {}
    for name, runs in grouped.items():
        tx_values = [run["avg_encap_ms"] for run in runs if run["avg_encap_ms"] > 0]
        rx_values = [run["avg_decaps_ms"] for run in runs if run["avg_decaps_ms"] > 0]
        keygen_values = [run["keygen_avg_ms"] for run in runs if run["keygen_avg_ms"] > 0]
        tx_time = mean(tx_values) if tx_values else None
        rx_time = mean(rx_values) if rx_values else None
        execution_samples = [value for value in (tx_time, rx_time) if value is not None]
        results[name] = {
            "tx": tx_time,
            "rx": rx_time,
            "execution": sum(execution_samples) if execution_samples else None,
            "execution_partial": bool(execution_samples) and len(execution_samples) < 2,
            "keygen": mean(keygen_values) if keygen_values else None,
            "storage": mean([run["key_storage_bytes"] for run in runs]),
            "runs": len(runs),
        }
    return results


def svg_text(x, y, text, size=13, fill="#1f2937", anchor="start", weight="normal"):
    return (
        f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" '
        f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(text))}</text>'
    )


def render_chart(results, output_path):
    names = list(results)
    metrics = (
        ("execution", "Execution (encap+decaps)"),
        ("tx", "Sign / encapsulate"),
        ("rx", "Verify / decapsulate"),
        ("keygen", "Avg key generation"),
    )
    timed_values = [
        results[name][field]
        for name in names
        for field, _ in metrics
        if results[name][field] is not None and results[name][field] > 0
    ]
    if not timed_values:
        raise ValueError("No positive timing measurements found")

    width, height = 1500, 1000
    plot_left, plot_right = 100, 1400
    plot_top, plot_bottom = 230, 625
    plot_height = plot_bottom - plot_top
    min_power = math.floor(math.log10(min(timed_values)))
    max_power = math.ceil(math.log10(max(timed_values) * 1.15))
    if min_power == max_power:
        max_power += 1

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        svg_text(35, 45, "PQC algorithm comparison", 27, "#111827", weight="bold"),
        svg_text(35, 78, "Crypto execution timings (ms; logarithmic scale)", 17, "#111827", weight="bold"),
        svg_text(35, 105, "Grouped vertical bars: execution, transmit operation, receive operation, and average key generation.", 13, "#4b5563"),
    ]

    legend_x = 35
    for (field, label), color in zip(metrics, TIME_COLORS):
        svg.append(f'<rect x="{legend_x}" y="132" width="14" height="14" fill="{color}"/>')
        svg.append(svg_text(legend_x + 21, 144, label, 12))
        legend_x += (220 if field != "rx" else 260)

    for power in range(min_power, max_power + 1):
        y = plot_bottom - (power - min_power) / (max_power - min_power) * plot_height
        svg.append(f'<line x1="{plot_left}" y1="{y:.1f}" x2="{plot_right}" y2="{y:.1f}" stroke="#e5e7eb"/>')
        svg.append(svg_text(88, f"{y + 4:.1f}", 10**power, 11, "#6b7280", "end"))

    group_width = (plot_right - plot_left) / len(names)
    bar_width = min(42, group_width / 7)
    gap = bar_width * 0.22
    for name_index, name in enumerate(names):
        group_center = plot_left + group_width * (name_index + 0.5)
        bars_width = len(metrics) * bar_width + (len(metrics) - 1) * gap
        first_x = group_center - bars_width / 2
        for metric_index, (field, _) in enumerate(metrics):
            value = results[name][field]
            x = first_x + metric_index * (bar_width + gap)
            if value is None or value <= 0:
                if field == "rx":
                    svg.append(svg_text(f"{x + bar_width / 2:.1f}", plot_bottom - 9, "n/a", 9, "#6b7280", "middle"))
                continue
            ratio = (math.log10(value) - min_power) / (max_power - min_power)
            bar_height = max(3, ratio * plot_height)
            y = plot_bottom - bar_height
            svg.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_width:.1f}" '
                f'height="{bar_height:.1f}" rx="2" fill="{TIME_COLORS[metric_index]}"/>'
            )
            suffix = "*" if field == "execution" and results[name]["execution_partial"] else ""
            svg.append(svg_text(f"{x + bar_width / 2:.1f}", f"{max(plot_top - 5, y - 6):.1f}", f"{value:.3g}{suffix}", 9, "#374151", "middle"))
        svg.append(svg_text(f"{group_center:.1f}", plot_bottom + 25, name, 12, "#1f2937", "middle"))
        svg.append(svg_text(f"{group_center:.1f}", plot_bottom + 44, f"{results[name]['runs']} run(s)", 10, "#6b7280", "middle"))

    mem_top, mem_bottom = 730, 900
    mem_height = mem_bottom - mem_top
    max_storage = 250000
    svg.extend(
        [
            svg_text(35, 690, "Persistent key-buffer memory (bytes)", 17, "#111827", weight="bold"),
            f'<line x1="{plot_left}" y1="{mem_bottom}" x2="{plot_right}" y2="{mem_bottom}" stroke="#9ca3af"/>',
        ]
    )
    for name_index, name in enumerate(names):
        center = plot_left + group_width * (name_index + 0.5)
        value = results[name]["storage"]
        bar_height = min(value / max_storage * mem_height, mem_height)
        svg.append(
            f'<rect x="{center - 30:.1f}" y="{mem_bottom - bar_height:.1f}" '
            f'width="60" height="{bar_height:.1f}" rx="3" fill="#0891b2"/>'
        )
        svg.append(svg_text(f"{center:.1f}", f"{mem_bottom - bar_height - 7:.1f}", f"{value:,.0f}", 10, "#374151", "middle"))
        svg.append(svg_text(f"{center:.1f}", mem_bottom + 20, name, 11, "#1f2937", "middle"))

    svg.extend(
        [
            svg_text(35, 955, "* Execution = avg_encap_ms + avg_decaps_ms; if one timing is unavailable, the plotted sum is partial.", 12, "#4b5563"),
            svg_text(35, 976, "For ML-KEM, transmit/receive operations are encapsulation/decapsulation. Memory is key_storage_bytes, not process RSS.", 12, "#4b5563"),
            "</svg>",
        ]
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(svg), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=Path("FixedResults.csv"))
    parser.add_argument("--output-dir", type=Path, default=Path("charts"))
    args = parser.parse_args()
    try:
        results = read_results(args.csv_file)
        output = args.output_dir / "compare_algorithms.svg"
        render_chart(results, output)
        print(f"Wrote {output} ({len(results)} algorithms compared)")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
