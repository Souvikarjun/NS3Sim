#!/usr/bin/env python3
"""Compare encryption/encapsulation and decryption/decapsulation times."""

import argparse
import csv
import math
from collections import defaultdict
from pathlib import Path
from xml.sax.saxutils import escape


TIME_FIELDS = (
    ("encryption_time", "Encryption / signing", "#2563eb"),
    ("decryption_time", "Decryption / verification", "#059669"),
)


def mean(values):
    return sum(values) / len(values)


def read_results(csv_path):
    grouped = defaultdict(lambda: {field: [] for field, _, _ in TIME_FIELDS})
    required = {"algorithm_name", *(field for field, _, _ in TIME_FIELDS)}

    with csv_path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source, skipinitialspace=True)
        missing = required.difference(reader.fieldnames or [])
        if missing:
            raise ValueError("CSV missing columns: " + ", ".join(sorted(missing)))

        for line_number, row in enumerate(reader, start=2):
            algorithm = (row.get("algorithm_name") or "").strip()
            if not algorithm:
                continue
            try:
                values = {
                    field: float(row[field])
                    for field, _, _ in TIME_FIELDS
                }
            except (TypeError, ValueError) as error:
                raise ValueError(
                    f"Invalid timing value on CSV line {line_number}"
                ) from error
            for field, value in values.items():
                if value > 0:
                    grouped[algorithm][field].append(value)

    if not grouped:
        raise ValueError("No algorithm result rows found in " + str(csv_path))

    return {
        algorithm: {
            field: mean(samples) if samples else None
            for field, samples in timings.items()
        }
        for algorithm, timings in grouped.items()
    }


def svg_text(x, y, text, size=13, fill="#1f2937", anchor="start", weight="normal"):
    return (
        f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" '
        f'font-weight="{weight}" text-anchor="{anchor}">{escape(str(text))}</text>'
    )


def render_chart(results, output_path):
    algorithms = list(results)
    values = [
        results[algorithm][field]
        for algorithm in algorithms
        for field, _, _ in TIME_FIELDS
        if results[algorithm][field] is not None
    ]
    if not values:
        raise ValueError("No positive encryption/decryption timing measurements found")

    width, height = 1400, 760
    plot_left, plot_right = 110, 1350
    plot_top, plot_bottom = 210, 590
    plot_height = plot_bottom - plot_top
    min_power = math.floor(math.log10(min(values)))
    max_power = math.ceil(math.log10(max(values) * 1.15))
    if min_power == max_power:
        max_power += 1

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        svg_text(35, 45, "Encryption and decryption time by algorithm", 26, "#111827", weight="bold"),
        svg_text(35, 78, "Averaged operation time in milliseconds; logarithmic scale.", 16, "#4b5563"),
        svg_text(
            35,
            108,
            "For signature algorithms these fields are signing/verification; for ML-KEM they are encapsulation/decapsulation.",
            13,
            "#4b5563",
        ),
    ]

    legend_x = 420
    for _, label, color in TIME_FIELDS:
        svg.append(f'<rect x="{legend_x}" y="138" width="15" height="15" fill="{color}"/>')
        svg.append(svg_text(legend_x + 22, 151, label, 13))
        legend_x += 300

    for power in range(min_power, max_power + 1):
        y = plot_bottom - (power - min_power) / (max_power - min_power) * plot_height
        svg.append(
            f'<line x1="{plot_left}" y1="{y:.1f}" x2="{plot_right}" '
            f'y2="{y:.1f}" stroke="#e5e7eb"/>'
        )
        svg.append(svg_text(plot_left - 12, f"{y + 4:.1f}", f"{10**power:g}", 11, "#6b7280", "end"))

    group_width = (plot_right - plot_left) / len(algorithms)
    bar_width = min(64, group_width / 3)
    gap = min(18, bar_width * 0.25)
    for index, algorithm in enumerate(algorithms):
        center = plot_left + group_width * (index + 0.5)
        first_x = center - bar_width - gap / 2
        for metric_index, (field, _, color) in enumerate(TIME_FIELDS):
            value = results[algorithm][field]
            x = first_x + metric_index * (bar_width + gap)
            if value is None:
                svg.append(svg_text(x + bar_width / 2, plot_bottom - 10, "n/a", 11, "#6b7280", "middle"))
                continue
            ratio = (math.log10(value) - min_power) / (max_power - min_power)
            bar_height = max(3, ratio * plot_height)
            y = plot_bottom - bar_height
            svg.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_width:.1f}" '
                f'height="{bar_height:.1f}" rx="3" fill="{color}"/>'
            )
            svg.append(
                svg_text(x + bar_width / 2, max(plot_top - 5, y - 8), f"{value:.4g}", 11, "#374151", "middle")
            )
        svg.append(svg_text(center, plot_bottom + 28, algorithm, 12, "#1f2937", "middle"))

    svg.extend(
        [
            svg_text(35, 680, "Operation values are the averages recorded in AVRGResults.csv.", 12, "#6b7280"),
            "</svg>",
        ]
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(svg), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", nargs="?", type=Path, default=Path("AVRGResults.csv"))
    parser.add_argument("--output-dir", type=Path, default=Path("charts"))
    args = parser.parse_args()
    try:
        results = read_results(args.csv_file)
        output = args.output_dir / "encryption_decryption_comparison.svg"
        render_chart(results, output)
        print(f"Wrote {output} ({len(results)} algorithms compared)")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
