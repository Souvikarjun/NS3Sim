#!/usr/bin/env python3
"""Generate time-and-key-storage SVG charts from the simulation results CSV."""

import argparse
import csv
import math
import re
from collections import defaultdict
from pathlib import Path
from xml.sax.saxutils import escape


TIME_FIELDS = ("avg_encap_ms", "avg_decaps_ms", "keygen_avg_ms")


def load_results(csv_path):
    grouped = defaultdict(list)
    required = {
        "algorithm",
        "avg_decaps_ms",
        "avg_encap_ms",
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
        for field in TIME_FIELDS:
            samples = [run[field] for run in runs if run[field] > 0]
            results[algorithm][field] = mean(samples) if samples else None
    return results


def mean(values):
    values = list(values)
    return sum(values) / len(values)


def time_rows(results, algorithms):
    rows = []
    for algorithm in algorithms:
        encap = results[algorithm]["avg_encap_ms"]
        decaps = results[algorithm]["avg_decaps_ms"]
        execution_samples = [value for value in (encap, decaps) if value is not None]
        if execution_samples:
            rows.append(
                (algorithm, "execution", sum(execution_samples), len(execution_samples) < 2)
            )
        if encap is not None:
            rows.append((algorithm, "tx", encap, False))
        if decaps is not None:
            rows.append((algorithm, "rx", decaps, False))
        keygen = results[algorithm]["keygen_avg_ms"]
        if keygen is not None:
            rows.append((algorithm, "keygen average per keypair", keygen, False))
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

    width, height = 1500, 1000
    plot_left, plot_right = 100, 1400
    plot_top, plot_bottom = 230, 625
    plot_height = plot_bottom - plot_top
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
        svg_text(35, 105, "Grouped vertical bars; execution (encap + decaps), operation times, and average key generation.", 13, "#4b5563"),
    ]

    legend = (
        ("execution", "Execution (encap+decaps)", "#4f46e5"),
        ("tx", "Sign / encapsulate", "#2563eb"),
        ("rx", "Verify / decapsulate", "#059669"),
        ("keygen average per keypair", "Avg key generation", "#d97706"),
    )
    legend_x = 35
    for _, label, color in legend:
        svg.append(f'<rect x="{legend_x}" y="132" width="14" height="14" fill="{color}"/>')
        svg.append(svg_text(legend_x + 21, 144, label, 12))
        legend_x += 240

    for exponent in range(log_min, log_max + 1):
        tick = 10 ** exponent
        y = plot_bottom - (exponent - log_min) / (log_max - log_min) * plot_height
        svg.append(
            f'<line x1="{plot_left}" y1="{y:.1f}" x2="{plot_right}" '
            f'y2="{y:.1f}" stroke="#e5e7eb"/>'
        )
        svg.append(svg_text(88, y + 4, fmt_number(tick), 11, "#6b7280", anchor="end"))

    color_by_label = {field: color for field, _, color in legend}
    group_width = (plot_right - plot_left) / len(algorithms)
    bar_width = min(42, group_width / 7)
    gap = bar_width * 0.22
    metrics = [item[0] for item in legend]
    row_lookup = {
        (algorithm, metric): (value, partial)
        for algorithm, metric, value, partial in rows
    }
    for algorithm_index, algorithm in enumerate(algorithms):
        center = plot_left + group_width * (algorithm_index + 0.5)
        total_width = len(metrics) * bar_width + (len(metrics) - 1) * gap
        first_x = center - total_width / 2
        for metric_index, metric in enumerate(metrics):
            matching = row_lookup.get((algorithm, metric))
            x = first_x + metric_index * (bar_width + gap)
            if matching is None:
                if metric == "rx":
                    svg.append(svg_text(x + bar_width / 2, plot_bottom - 9, "n/a", 9, "#6b7280", anchor="middle"))
                continue
            value, partial = matching
            ratio = (math.log10(value) - log_min) / (log_max - log_min)
            bar_height = max(3, ratio * plot_height)
            y = plot_bottom - bar_height
            svg.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_width:.1f}" '
                f'height="{bar_height:.1f}" rx="2" fill="{color_by_label[metric]}"/>'
            )
            suffix = "*" if metric == "execution" and partial else ""
            svg.append(svg_text(x + bar_width / 2, max(plot_top - 5, y - 6), f"{value:.3g}{suffix}", 9, "#374151", anchor="middle"))
        svg.append(svg_text(center, plot_bottom + 25, algorithm, 12, "#1f2937", anchor="middle"))

    mem_top, mem_bottom = 730, 900
    mem_height = mem_bottom - mem_top
    storage_max = max(results[algorithm]["key_storage_bytes"] for algorithm in algorithms) or 1
    svg.extend([
        svg_text(35, 690, "Persistent key-buffer memory (bytes)", 17, "#111827", "bold"),
        f'<line x1="{plot_left}" y1="{mem_bottom}" x2="{plot_right}" y2="{mem_bottom}" stroke="#9ca3af"/>',
    ])
    for index, algorithm in enumerate(algorithms):
        center = plot_left + group_width * (index + 0.5)
        value = results[algorithm]["key_storage_bytes"]
        bar_height = min(value / storage_max * mem_height, mem_height)
        svg.append(
            f'<rect x="{center - 30:.1f}" y="{mem_bottom - bar_height:.1f}" '
            f'width="60" height="{bar_height:.1f}" rx="3" fill="#0891b2"/>'
        )
        svg.append(svg_text(center, mem_bottom - bar_height - 7, fmt_number(value), 10, "#374151", anchor="middle"))
        svg.append(svg_text(center, mem_bottom + 20, algorithm, 11, "#1f2937", anchor="middle"))

    svg.append(svg_text(35, 955, "* Execution = avg_encap_ms + avg_decaps_ms; if one timing is unavailable, the plotted sum is partial.", 12, "#6b7280"))
    svg.append("</svg>")
    output_path.write_text("\n".join(svg), encoding="utf-8")


def matches_algorithm(algorithm, key):
    normalized = re.sub(r"[^A-Z0-9]", "", algorithm.upper())
    if key == "mldsa":
        return "MLDSA" in normalized
    if key == "falcon":
        return "FALCON" in normalized
    if key == "sphincs":
        return "SPHINCS" in normalized or "SLHDSA" in normalized
    if key == "kyber":
        return "KYBER" in normalized or "MLKEM" in normalized
    return False


def main(algorithm_key=None):
    parser = argparse.ArgumentParser(
        description="Create algorithm time and key-storage SVG charts."
    )
    parser.add_argument(
        "csv_file",
        nargs="?",
        type=Path,
        default=Path("FixedResults.csv"),
        help="Input results CSV (default: FixedResults.csv)",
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
        if algorithm_key is not None:
            results = {
                algorithm: stats
                for algorithm, stats in results.items()
                if matches_algorithm(algorithm, algorithm_key)
            }
            if not results:
                raise ValueError(
                    "No rows found for "
                    + algorithm_key
                    + " in "
                    + str(args.csv_file)
                )

        args.output_dir.mkdir(parents=True, exist_ok=True)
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
