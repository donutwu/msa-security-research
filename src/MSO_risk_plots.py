#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Recreate six MSO line charts using editable, approximate values read from the
screenshots provided in the conversation. Replace the DATA values with original
experiment CSV/log values when precision is required for a thesis.

Install: pip install matplotlib
Run:     python3 MSO_risk_plots.py
Optional: python3 MSO_risk_plots.py --out ./my_figures --dpi 400

Outputs: for each figure, a high-resolution PNG, vector SVG, and data CSV.
All connecting lines are solid; the markers are circle/square/triangle/diamond.
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")  # Works on a server without a desktop or display.
import matplotlib.pyplot as plt
from matplotlib.ticker import MultipleLocator, FormatStrFormatter

# Keep the colors/markers consistent across all six figures.
STYLES = {
    "E1":   {"color": "#1f77b4", "marker": "o"},  # blue circle
    "E2-1": {"color": "#ff7f0e", "marker": "s"},  # orange square
    "E2-2": {"color": "#2ca02c", "marker": "^"},  # green triangle
    "E2-3": {"color": "#d62728", "marker": "D"},  # red diamond
}

# The plotted values below are APPROXIMATIONS transcribed from the provided
# screenshots, NOT verified raw outputs from the analyzer. Edit them as needed.
# Each chart's y values follow the order of its x values.
DATA = [
    {
        "file": "01_Bookinfo_DDoS",
        "title": "Bookinfo DDoS: MSO Risk vs. Target RPS (E1, E2-1, E2-2, E2-3)",
        "xlabel": "Target RPS",
        "ylabel": "Average Risk Score (R)",
        "x": [50, 100, 200, 300, 500],
        "series": {
            "E1":   [0.15, 0.16, 0.85, 1.00, 1.00],
            "E2-1": [0.11, 0.12, 0.62, 0.64, 0.62],
            "E2-2": [0.13, 0.14, 0.49, 0.50, 0.50],
            "E2-3": [0.20, 0.30, 0.86, 0.90, 0.90],
        },
    },
    {
        "file": "02_Shoe-Shop_DDoS",
        "title": "Shoe-Shop DDoS: MSO Risk vs. Target RPS (E1, E2-1, E2-2, E2-3)",
        "xlabel": "Target RPS",
        "ylabel": "Average Risk Score (R)",
        "x": [100, 250, 500, 1000, 2000],
        "series": {
            "E1":   [0.23, 0.23, 0.24, 0.90, 0.93],
            "E2-1": [0.16, 0.16, 0.16, 0.63, 0.44],
            "E2-2": [0.14, 0.14, 0.14, 0.75, 0.86],
            "E2-3": [0.30, 0.30, 0.30, 0.90, 0.90],
        },
    },
    {
        "file": "03_Bookinfo_Event_Replay",
        "title": "Bookinfo Event Replay: MSO Risk vs. Request Count (E1, E2-1, E2-2, E2-3)",
        "xlabel": "Request Count",
        "ylabel": "Risk Score (R)",
        "x": [20, 40, 60, 80, 100],
        "series": {
            "E1":   [0.29, 0.62, 0.70, 0.72, 0.79],
            "E2-1": [0.15, 0.47, 0.63, 0.66, 0.58],
            "E2-2": [0.16, 0.55, 0.64, 0.65, 0.59],
            "E2-3": [0.32, 0.53, 0.66, 0.66, 0.73],
        },
    },
    {
        "file": "04_Shoe-Shop_Event_Replay",
        "title": "Shoe-Shop Event Replay: MSO Risk vs. Request Count (E1, E2-1, E2-2, E2-3)",
        "xlabel": "Request Count",
        "ylabel": "Risk Score (R)",
        "x": [20, 40, 60, 80, 100],
        "series": {
            "E1":   [0.13, 0.32, 0.42, 0.60, 0.72],
            "E2-1": [0.11, 0.24, 0.34, 0.53, 0.57],
            "E2-2": [0.10, 0.23, 0.34, 0.48, 0.57],
            "E2-3": [0.12, 0.29, 0.38, 0.55, 0.65],
        },
    },
    {
        "file": "05_Bookinfo_MitM",
        "title": "Bookinfo MSO Risk vs. Unexpected Request Count (E1, E2-1, E2-2)",
        "xlabel": "Unexpected Request Count",
        "ylabel": "Risk Score (R)",
        "x": [1, 5, 10, 15, 25],
        "series": {
            "E1":   [0.05, 0.28, 0.50, 0.76, 0.94],
            "E2-1": [0.00, 0.00, 0.00, 0.00, 0.00],
            "E2-2": [0.05, 0.24, 0.39, 0.55, 0.73],
        },
    },
    {
        "file": "06_Shoe-Shop_MitM",
        "title": "Shoe-Shop MitM: MSO Risk vs. Unexpected Request Count (E1, E2-1, E2-2)",
        "xlabel": "Unexpected Request Count",
        "ylabel": "Risk Score (R)",
        "x": [1, 5, 10, 15, 25],
        "series": {
            "E1":   [0.03, 0.12, 0.27, 0.42, 0.67],
            "E2-1": [0.00, 0.00, 0.00, 0.00, 0.00],
            "E2-2": [0.03, 0.14, 0.27, 0.40, 0.62],
        },
    },
]


def plot_chart(config: dict, output_dir: Path, dpi: int) -> None:
    fig, ax = plt.subplots(figsize=(11.2, 6.2))
    fig.patch.set_facecolor("white")
    ax.set_facecolor("white")

    for label, values in config["series"].items():
        style = STYLES[label]
        ax.plot(
            config["x"], values,
            label=label,
            color=style["color"],
            marker=style["marker"],
            linestyle="-",  # All series use solid lines, never dashed.
            linewidth=2.1,
            markersize=7.8,
            markerfacecolor=style["color"],
            markeredgecolor=style["color"],
            zorder=3,
        )

    ax.set_title(config["title"], fontsize=14, pad=13)
    ax.set_xlabel(config["xlabel"], fontsize=12)
    ax.set_ylabel(config["ylabel"], fontsize=12)
    ax.set_xticks(config["x"])
    ax.set_ylim(-0.025, 1.05)  # Makes the E2-1=0 line visible.
    ax.yaxis.set_major_locator(MultipleLocator(0.1))
    ax.yaxis.set_major_formatter(FormatStrFormatter("%.1f"))
    ax.grid(True, which="major", color="#c8c8c8", linewidth=0.75, alpha=0.55)
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", fontsize=10, frameon=True, facecolor="white")
    ax.tick_params(labelsize=10)
    fig.tight_layout()

    stem = output_dir / config["file"]
    fig.savefig(stem.with_suffix(".png"), dpi=dpi, bbox_inches="tight")
    fig.savefig(stem.with_suffix(".svg"), bbox_inches="tight")
    plt.close(fig)

    # Also export the transcribed values for easier editing and verification.
    with stem.with_suffix(".csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        labels = list(config["series"])
        writer.writerow([config["xlabel"], *labels])
        for index, xvalue in enumerate(config["x"]):
            writer.writerow([xvalue, *(config["series"][lab][index] for lab in labels)])

    print(f"Created: {stem.name}.png, .svg, .csv")


def main() -> None:
    parser = argparse.ArgumentParser(description="Draw 6 MSO risk charts")
    parser.add_argument("--out", default="MSO_risk_figures", help="Output directory")
    parser.add_argument("--dpi", type=int, default=300, help="PNG resolution")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for config in DATA:
        plot_chart(config, out, args.dpi)
    print(f"All six charts saved in: {out.resolve()}")


if __name__ == "__main__":
    main()
