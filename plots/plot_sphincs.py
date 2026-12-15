#!/usr/bin/env python3
"""Independently plot SPHINCS+/SLH-DSA timings from AVRGResults.csv."""

import argparse
import csv
import math
import re
from pathlib import Path
from xml.sax.saxutils import escape


def mean(values):
    return sum(values) / len(values)


def load_rows(csv_path):
    rows = []
    with csv_path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source, skipinitialspace=True)
        required = {
            "algorithm_name",
            "encryption_time",
            "decryption_time",
            "total_time",
            "key_generation_time",
            "key_generation_byte",
        }
        missing = required.difference(reader.fieldnames or [])
        if missing:
            raise ValueError("CSV missing columns: " + ", ".join(sorted(missing)))
        for row in reader:
            algorithm = re.sub(r"[^A-Z0-9]", "", row["algorithm_name"].strip().upper())
            if "SPHINCS" in algorithm or "SLHDSA" in algorithm:
                rows.append(row)
    if not rows:
        raise ValueError("No SPHINCS+/SLH-DSA rows found in " + str(csv_path))
    return rows


def chart_text(x, y, value, size=13, fill="#1f2937", anchor="start"):
    return (
        f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" '
        f'text-anchor="{anchor}">{escape(str(value))}</text>'
    )


def generate(csv_path, output_dir):
    rows = load_rows(csv_path)
    tx_values = [float(row["encryption_time"]) for row in rows if float(row["encryption_time"]) > 0]
    rx_values = [float(row["decryption_time"]) for row in rows if float(row["decryption_time"]) > 0]
    total_values = [float(row["total_time"]) for row in rows if float(row["total_time"]) > 0]
    keygen_values = [float(row["key_generation_time"]) for row in rows if float(row["key_generation_time"]) > 0]
    tx_time = mean(tx_values) if tx_values else None
    rx_time = mean(rx_values) if rx_values else None
    keygen_time = mean(keygen_values) if keygen_values else None
    total_time = mean(total_values) if total_values else None
    storage = mean([float(row["key_generation_byte"]) for row in rows])
    if total_time is None and tx_time is None and rx_time is None and keygen_time is None:
        raise ValueError("No positive timing measurements found for SPHINCS+/SLH-DSA")

    times = [
        ("Total time", total_time),
        ("Signing", tx_time),
        ("Verification", rx_time),
        ("Key generation", keygen_time),
    ]
    positive_times = [value for _, value in times if value is not None and value > 0]

    width, height = 1100, 700
    plot_left, plot_right = 100, 650
    plot_top, plot_bottom = 165, 440
    plot_height = plot_bottom - plot_top
    smallest = min(positive_times)
    largest = max(positive_times)
    min_power = math.floor(math.log10(smallest))
    max_power = math.ceil(math.log10(largest * 1.15))
    if min_power == max_power:
        max_power += 1

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        chart_text(35, 45, "SPHINCS+/SLH-DSA: total time, signing, verification and key metrics", 23, "#111827"),
        chart_text(35, 75, "Times are milliseconds; total_time includes signing, verification and key generation.", 14, "#4b5563"),
        chart_text(35, 125, "Crypto operation time (ms, logarithmic scale)", 16, "#111827"),
    ]
    for power in range(min_power, max_power + 1):
        y = plot_bottom - (power - min_power) / (max_power - min_power) * plot_height
        svg.append(f'<line x1="{plot_left}" y1="{y:.1f}" x2="{plot_right}" y2="{y:.1f}" stroke="#e5e7eb"/>')
        svg.append(chart_text(85, f"{y + 4:.1f}", 10**power, 11, "#6b7280", "end"))
    slot_width = (plot_right - plot_left) / len(times)
    for index, (label, value) in enumerate(times):
        x = plot_left + slot_width * (index + 0.5)
        if value is None:
            svg.append(chart_text(f"{x:.1f}", plot_bottom - 10, "n/a", 11, "#6b7280", "middle"))
            svg.append(chart_text(f"{x:.1f}", plot_bottom + 25, label, 11, "#1f2937", "middle"))
            continue
        ratio = (math.log10(value) - min_power) / (max_power - min_power)
        bar_height = max(3, ratio * plot_height)
        y = plot_bottom - bar_height
        svg.append(f'<rect x="{x - 28:.1f}" y="{y:.1f}" width="56" height="{bar_height:.1f}" rx="3" fill="#dc2626"/>')
        svg.append(chart_text(f"{x:.1f}", f"{max(plot_top - 8, y - 9):.1f}", f"{value:.4g}", 11, "#374151", "middle"))
        svg.append(chart_text(f"{x:.1f}", plot_bottom + 25, label, 11, "#1f2937", "middle"))

    storage_top, storage_bottom = 180, 440
    storage_height = storage_bottom - storage_top
    storage_bar_height = min(storage / 250000 * storage_height, storage_height)
    storage_x = 850
    svg.extend(
        [
            chart_text(735, 125, "Key storage", 16, "#111827"),
            chart_text(f"{storage_x + 28}", storage_top - 12, "250k B", 11, "#6b7280", "middle"),
            f'<line x1="{storage_x - 20}" y1="{storage_top}" x2="{storage_x + 75}" y2="{storage_top}" stroke="#e5e7eb"/>',
            f'<line x1="{storage_x - 20}" y1="{storage_bottom}" x2="{storage_x + 75}" y2="{storage_bottom}" stroke="#9ca3af"/>',
            f'<rect x="{storage_x}" y="{storage_bottom - storage_bar_height:.1f}" width="56" height="{storage_bar_height:.1f}" rx="3" fill="#0891b2"/>',
            chart_text(f"{storage_x + 28}", storage_bottom + 25, f"{storage:,.0f} B", 11, "#1f2937", "middle"),
            chart_text(35, 535, "Total time is read from total_time; signing and verification use encryption_time and decryption_time.", 12, "#4b5563"),
            chart_text(35, 560, "Key storage uses key_generation_byte; this is not process RAM/RSS.", 12, "#4b5563"),
            "</svg>",
        ]
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "sphincs_slh_dsa.svg"
    output.write_text("\n".join(svg), encoding="utf-8")
    print(f"Wrote {output} ({len(rows)} rows averaged)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=Path("AVRGResults.csv"))
    parser.add_argument("--output-dir", type=Path, default=Path("charts"))
    args = parser.parse_args()
    try:
        generate(args.csv_file, args.output_dir)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
