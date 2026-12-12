#!/usr/bin/env python3
"""Generate time-and-key-storage SVG charts from the simulation results CSV."""

import argparse
import csv
import math
import re
from collections import defaultdict
from pathlib import Path
from xml.sax.saxutils import escape


TIME_FIELDS = (
    ("avg_sign_ms", "signing", "encapsulation"),
    ("avg_verify_ms", "decapsulation"),
    ("keygen_avg_ms", "keygen average per keypair", "keygen average per keypair"),
)
COLORS = {
    "signing": "#2563eb",
    "encapsulation": "#2563eb",
    "decapsulation": "#059669",
    "keygen average per keypair": "#d97706"
}


def load_results(csv_path):
    grouped = defaultdict(list)
    required = {
        "algorithm",
        "avg_sign_ms",
        "avg_verify_ms",
        "keygen_avg_ms",
        "key_storage_bytes",
    }

    with csv_path.open(newline="", encoding="utf-8-sig") as csv_file:
        reader = csv.DictReader(csv_file)
        missing = required.difference(reader.fieldnames or [])
        if missing:
            raise ValueError("CSV is missing required columns: " + ", ".join(sorted(missing)))

        for row in reader:
            if not row.get("algorithm"):
                continue
            try:
                values = {
                    field: float(row[field])
                    for field in required
                    if field != "algorithm"
                }
            except (TypeError, ValueError) as error:
                raise ValueError(
                    "Invalid numeric value on CSV line " + str(reader.line_num)
                ) from error
            grouped[row["algorithm"].strip()].append(values)

    if not grouped:
        raise ValueError("No algorithm result rows were found in " + str(csv_path))

    results = {}
    for algorithm, runs in grouped.items():
        results[algorithm] = {
            "runs": len(runs),
            "key_storage_bytes": mean(
                run["key_storage_bytes"] for run in runs
            ),
        }
        for field, signature_label, kem_label in TIME_FIELDS:
            # A zero receive-operation time means no receive operation was timed.
            samples = [run[field] for run in runs if run[field] > 0]
            results[algorithm][field] = mean(samples) if samples else None
    return results


def mean(values):
    values = list(values)
    return sum(values) / len(values)


def metric_label(algorithm, signature_label, kem_label):
    return kem_label if "KEM" in algorithm.upper() else signature_label


def time_rows(results, algorithms):
    rows = []
    for algorithm in algorithms:
        for field, signature_label, kem_label in TIME_FIELDS:
            value = results[algorithm][field]
            if value is not None:
                rows.append(
                    (
                        algorithm,
                        metric_label(algorithm, signature_label, kem_label),
                        value,
                        field,
                    )
                )
    return rows


def svg_text(x, y, text, size=13, fill="#1f2937", weight="normal", anchor="start"):
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
        f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(text))}</text>'
    )


def fmt_number(value):
    if value >= 1000:
        return f"{value:,.0f}"
    if value >= 10:
        return f"{value:.1f}"
    if value >= 1:
        return f"{value:.2f}"
    return f"{value:.4f}".rstrip("0").rstrip(".")


def render_chart(output_path, results, algorithms, title):
    rows = time_rows(results, algorithms)
    if not rows:
        raise ValueError("No positive time measurements found for " + title)

    width = 1280
    time_panel_x = 35
    time_panel_width = 830
    storage_panel_x = 895
    top = 155
    row_height = 30 if len(algorithms) > 1 else 58
    chart_bottom = top + len(rows) * row_height
    height = max(600, chart_bottom + 110)
    label_width = 255
    plot_x = time_panel_x + label_width
    plot_width = time_panel_width - label_width - 35

    minimum = min(row[2] for row in rows)
    maximum = max(row[2] for row in rows)
    log_min = math.floor(math.log10(minimum))
    log_max = math.ceil(math.log10(maximum * 1.15))
    if log_min == log_max:
        log_max += 1

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        "<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>",
        svg_text(35, 44, title, 25, "#111827", "bold"),
        svg_text(
            35,
            73,
            "Mean of available CSV samples; times are milliseconds; network-delay columns are excluded.",
            13,
            "#4b5563",
        ),
        svg_text(time_panel_x, 118, "Operation time (log scale)", 17, "#111827", "bold"),
        svg_text(storage_panel_x, 118, "Key storage (bytes)", 17, "#111827", "bold"),
    ]

    for exponent in range(log_min, log_max + 1):
        tick = 10 ** exponent
        x = plot_x + (exponent - log_min) / (log_max - log_min) * plot_width
        svg.append(
            f'<line x1="{x:.1f}" y1="{top - 8}" x2="{x:.1f}" '
            f'y2="{chart_bottom:.1f}" stroke="#e5e7eb"/>'
        )
        svg.append(svg_text(x, chart_bottom + 25, fmt_number(tick), 11, "#6b7280", anchor="middle"))

    for index, (algorithm, label, value, field) in enumerate(rows):
        y = top + index * row_height + row_height / 2
        if len(algorithms) > 1:
            row_label = f"{algorithm} - {label}"
        else:
            row_label = label
        svg.append(svg_text(time_panel_x, y + 4, row_label, 12))

        position = (math.log10(value) - log_min) / (log_max - log_min)
        bar_width = max(2, position * plot_width)
        color = COLORS[label]
        svg.append(
            f'<rect x="{plot_x:.1f}" y="{y - 8:.1f}" width="{bar_width:.1f}" '
            f'height="16" rx="3" fill="{color}"/>'
        )
        value_x = min(plot_x + bar_width + 7, time_panel_x + time_panel_width - 4)
        svg.append(svg_text(value_x, y + 4, f"{value:.4g} ms", 11, "#374151"))

    storage_max = max(results[algorithm]["key_storage_bytes"] for algorithm in algorithms)
    storage_max = storage_max or 1
    storage_bar_x = storage_panel_x + 8
    storage_bar_width = 210
    storage_row_height = 88 if len(algorithms) > 1 else 110
    storage_top = top + 8
    for index, algorithm in enumerate(algorithms):
        y = storage_top + index * storage_row_height
        value = results[algorithm]["key_storage_bytes"]
        label = algorithm if len(algorithms) > 1 else "Persistent key buffers"
        svg.append(svg_text(storage_panel_x + 5, y + 2, label, 12))
        width_value = value / storage_max * storage_bar_width
        svg.append(
            f'<rect x="{storage_bar_x:.1f}" y="{y + 13:.1f}" width="{width_value:.1f}" '
            f'height="18" rx="3" fill="#0891b2"/>'
        )
        svg.append(
            svg_text(storage_bar_x + storage_bar_width + 8, y + 27, fmt_number(value), 11, "#374151")
        )

    footer_y = height - 42
    svg.append(
        svg_text(
            35,
            footer_y,
            "Zero verify/decapsulate timings are omitted because no positive timing sample was recorded.",
            12,
            "#6b7280",
        )
    )
    svg.append("</svg>")
    output_path.write_text("\n".join(svg), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Create per-algorithm and combined time/key-storage SVG charts."
    )
    parser.add_argument(
        "csv_file",
        nargs="?",
        type=Path,
        default=Path("Result.csv"),
        help="Input results CSV (default: Result.csv)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("charts"),
        help="Directory for generated SVG files (default: charts)",
    )
    args = parser.parse_args()

    try:
        results = load_results(args.csv_file)
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for algorithm, stats in results.items():
            filename = re.sub(r"[^a-z0-9]+", "_", algorithm.lower()).strip("_")
            output_path = args.output_dir / f"{filename}.svg"
            render_chart(output_path, results, [algorithm], f"{algorithm}: time and key storage")
            print(f"Wrote {output_path} ({stats['runs']} runs averaged)")

        combined_path = args.output_dir / "all_algorithms.svg"
        render_chart(
            combined_path,
            results,
            list(results),
            "All algorithms: time and key storage",
        )
        print(f"Wrote {combined_path}")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
