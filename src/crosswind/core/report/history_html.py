"""The history as one HTML file, for whoever asks "are we keeping up?".

The same constraints as the scan's HTML report, and the same stylesheet:
self-contained, no JavaScript, nothing fetched, prints sensibly, and every
interpolated value escaped.

The chart is inline SVG, one column per report. Severity is an order rather
than a set of names, so it is drawn as one hue from light to dark, with the
most severe darkest and at the baseline where columns are easiest to compare.
Hovering a column gives its numbers, and the table under the chart has them
all, so nothing depends on telling two shades apart.
"""

from __future__ import annotations

from html import escape

from crosswind.core.findings import Severity
from crosswind.core.history import History, Point, Standing, Timeline
from crosswind.core.report.history_words import (
    EXPLAINERS,
    HEADINGS,
    ORDER,
    age,
    details,
    headline,
    moment,
    plural,
    span,
    unchecked,
    verdict,
)
from crosswind.core.report.html import _CSS, DIM, INK, RULE

#: One hue, light to dark. Not the badge colours of the scan report: those
#: are told apart by the word on the badge, and stacked in a column without
#: one, high and medium are the same colour to a colour-blind reader.
SHADES = {
    Severity.CRITICAL: "#6d1512",
    Severity.HIGH: "#b8433b",
    Severity.MEDIUM: "#de8f86",
    Severity.LOW: "#f2cdc8",
}

#: Columns on the chart, most recent last.
CHART_LIMIT = 60

_WIDTH, _HEIGHT = 880, 230
_LEFT, _RIGHT, _TOP, _BASE = 34, 8, 22, 196
_BAR, _GAP, _ROUND = 24.0, 2.0, 4.0


def render_history_html(history: History) -> str:
    title = f"Crosswind history: {headline(history)}"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{escape(title)}</title>
<style>{_CSS}{_HISTORY_CSS}</style>
</head>
<body>
<main>
{_header(history, title)}
{_tiles(history)}
{_failures(history)}
{_chart(history)}
{"".join(_section(history, standing) for standing in ORDER)}
{_footer(history)}
</main>
</body>
</html>
"""


def _header(history: History, title: str) -> str:
    account = (
        f"<div><dt>Account</dt><dd>{escape(history.account)}</dd></div>" if history.account else ""
    )
    return f"""
<header>
  <p class="eyebrow">Terraform drift history</p>
  <h1>{escape(title)}</h1>
  <p class="lede">How long changes made outside Terraform have been open, which were
  fixed, and which came back.</p>
  <dl class="facts"><div><dt>Covers</dt><dd>{escape(span(history))}</dd></div>{account}</dl>
</header>
"""


def _tiles(history: History) -> str:
    oldest = history.oldest_open
    middle = history.median_days_to_resolve
    tiles = [
        (str(len(history.of(Standing.OPEN))), "open", ""),
        (
            age(oldest).removeprefix("at least ") if oldest else "none",
            "open longest",
            "at least, no earlier report rules it out"
            if oldest and oldest.current.clear_before is None
            else "",
        ),
        (str(len(history.recurring)), "came back after a fix", ""),
        (
            f"{middle:g} day{'s' if middle != 1 else ''}" if middle is not None else "not known",
            "median time to resolve",
            f"from {plural(len(history.resolve_times), 'finding')} seen both appearing and gone"
            if middle is not None
            else "no finding was seen both appearing and gone",
        ),
    ]
    if history.max_age_days is not None:
        tiles.insert(
            1,
            (
                str(len(history.overdue)),
                f"over {plural(history.max_age_days, 'day')}",
                f"{history.age_threshold.value} or above",
            ),
        )
    cells = "".join(
        f'<div class="tile"><span class="count">{escape(value)}</span>'
        f'<span class="label">{escape(label)}</span>'
        f'<span class="basis">{escape(basis)}</span></div>'
        for value, label, basis in tiles
    )
    return f'<section class="summary"><div class="tiles">{cells}</div></section>'


def _failures(history: History) -> str:
    """Above everything else, as in the scan report."""
    failed = history.failed_stacks
    if not failed:
        return ""
    rows = "".join(f"<li><code>{escape(path)}</code></li>" for path in failed)
    return f"""
<section class="failures">
  <h2>Could not check {plural(len(failed), "stack")} in the latest report</h2>
  <p class="warn">Nothing here can promise anything about these.</p>
  <ul>{rows}</ul>
</section>
"""


# --- the chart ------------------------------------------------------------


def _chart(history: History) -> str:
    points = history.points[-CHART_LIMIT:]
    earlier = len(history.points) - len(points)
    caption = "Findings that counted in each report. Accepted drift is not included."
    if earlier:
        caption += f" The latest {len(points)} reports; {earlier} earlier are in the JSON history."
    if any(point.failed_stacks for point in points):
        caption += " A ! marks a report with stacks it could not check."

    legend = "".join(
        f'<span><i class="swatch" style="background:{SHADES[level]}"></i>{level.label}</span>'
        for level in Severity
    )
    return f"""
<section class="trend">
  <h2>Trend</h2>
  <p class="basis">{escape(caption)}</p>
  <div class="legend">{legend}</div>
  {_svg(points)}
  <details><summary>The numbers</summary>{_table(points)}</details>
</section>
"""


def _svg(points: tuple[Point, ...]) -> str:
    step, ceiling = _scale(max(point.total for point in points))
    unit = (_BASE - _TOP) / ceiling
    band = (_WIDTH - _LEFT - _RIGHT) / len(points)
    width = min(_BAR, max(band - _GAP, 1.0))

    parts = []
    for value in range(0, ceiling + 1, step):
        y = _BASE - value * unit
        parts.append(
            f'<line x1="{_LEFT}" x2="{_WIDTH - _RIGHT}" y1="{y:.1f}" y2="{y:.1f}" '
            f'stroke="{RULE}" stroke-width="1"/>'
            f'<text x="{_LEFT - 8}" y="{y + 4:.1f}" text-anchor="end">{value}</text>'
        )

    # Dates under as many columns as there is room for, always the last one.
    every = -(-len(points) * 84 // (_WIDTH - _LEFT - _RIGHT))
    for index, point in enumerate(points):
        middle = _LEFT + band * (index + 0.5)
        parts.append(_column(point, middle, width, unit, band))
        if (len(points) - 1 - index) % max(every, 1) == 0:
            # Kept inside the drawing at either edge.
            x = min(max(middle, _LEFT + 28), _WIDTH - _RIGHT - 32)
            parts.append(
                f'<text x="{x:.1f}" y="{_BASE + 20}" text-anchor="middle">'
                f"{point.generated_at.date().isoformat()}</text>"
            )
    return (
        f'<svg class="chart" viewBox="0 0 {_WIDTH} {_HEIGHT}" role="img" '
        f'aria-label="Findings per report by severity. The table below has the numbers.">'
        f"{''.join(parts)}</svg>"
    )


def _column(point: Point, middle: float, width: float, unit: float, band: float) -> str:
    """One report: most severe at the baseline, a gap between severities."""
    left = middle - width / 2
    drawn = [(SHADES[level], point.counts[level.value]) for level in Severity]
    drawn = [(shade, count) for shade, count in drawn if count]
    shapes = []
    y = float(_BASE)
    for index, (shade, count) in enumerate(drawn):
        top = index == len(drawn) - 1
        height = count * unit
        y -= height
        shapes.append(_segment(left, y, width, height if index == 0 else height - _GAP, top, shade))
    if point.failed_stacks:
        shapes.append(
            f'<text class="mark" x="{middle:.1f}" y="{y - 6:.1f}" text-anchor="middle">!</text>'
        )
    # A full-height target, so a short column is as easy to hover as a tall one.
    target = (
        f'<rect x="{middle - band / 2:.1f}" y="{_TOP}" width="{band:.1f}" '
        f'height="{_BASE - _TOP}" fill="transparent"/>'
    )
    return f"<g><title>{escape(_describe(point))}</title>{''.join(shapes)}{target}</g>"


def _segment(x: float, y: float, width: float, height: float, top: bool, shade: str) -> str:
    height = max(height, 1.0)
    if not top:
        return (
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{width:.1f}" height="{height:.1f}" '
            f'fill="{shade}"/>'
        )
    r = min(_ROUND, width / 2, height)
    return (
        f'<path d="M{x:.1f} {y + height:.1f}v{r - height:.1f}q0 {-r:.1f} {r:.1f} {-r:.1f}'
        f'h{width - 2 * r:.1f}q{r:.1f} 0 {r:.1f} {r:.1f}v{height - r:.1f}z" fill="{shade}"/>'
    )


def _scale(highest: int) -> tuple[int, int]:
    """A round step and a ceiling at or above `highest`, for four lines or so."""
    step = 1
    while step * 5 < highest:
        step = step * 5 // 2 if str(step)[0] == "2" else step * 2
    return step, max(step, -(-highest // step) * step)


def _describe(point: Point) -> str:
    counts = ", ".join(f"{point.counts[level.value]} {level.label}" for level in Severity)
    text = f"{moment(point.generated_at)}: {counts}. {point.accepted} accepted."
    return f"{text} {unchecked(point)}." if point.failed_stacks else text


def _table(points: tuple[Point, ...]) -> str:
    rows = "".join(
        f"<tr><td>{moment(point.generated_at)}</td>"
        + "".join(f'<td class="n">{point.counts[level.value]}</td>' for level in Severity)
        + f'<td class="n">{point.total}</td><td class="n">{point.accepted}</td>'
        f"<td>{unchecked(point) if point.failed_stacks else ''}</td></tr>"
        for point in reversed(points)
    )
    heads = "".join(f"<th>{level.label}</th>" for level in Severity)
    return (
        f'<table class="changes"><thead><tr><th>Report</th>{heads}'
        f"<th>Total</th><th>Accepted</th><th></th></tr></thead><tbody>{rows}</tbody></table>"
    )


# --- findings -------------------------------------------------------------


def _section(history: History, standing: Standing) -> str:
    items = history.of(standing)
    if not items:
        return ""
    cards = "".join(_card(history, item) for item in items)
    return (
        f"<section><h2>{HEADINGS[standing]} ({len(items)})</h2>"
        f'<p class="basis">{escape(EXPLAINERS[standing])}</p>{cards}</section>'
    )


def _card(history: History, item: Timeline) -> str:
    lines = "".join(f"<li>{escape(line)}</li>" for line in details(history, item))
    overdue = '<span class="over">over the limit</span>' if history.is_overdue(item) else ""
    return f"""
<article class="finding" style="--severity:{SHADES[item.severity]}">
  <div class="finding-head">
    <code class="address">{escape(item.address)}</code>{overdue}
  </div>
  <p class="meta">{escape(item.severity.label)} &middot; {escape(item.stack)}</p>
  <ul class="facts-list">{lines}</ul>
</article>
"""


def _footer(history: History) -> str:
    notes = "".join(f"<p>{escape(note)}</p>" for note in history.notes)
    return f"""
<footer>
  {notes}
  <p>{escape(verdict(history))}</p>
  <p class="limits">Ages run from the first report that shows the drift to the last, so each
  is a minimum. Drift is only called resolved when a later report checked its stack and it
  was gone.</p>
  <p class="brand">Generated by <strong>Crosswind</strong>, an open-source tool from
  <a href="https://jetonecloud.com">Jet1</a>.</p>
</footer>
"""


_HISTORY_CSS = f"""
.tile .count {{ font-size: 1.5rem; }}
.tile .basis {{ display: block; margin-top: .25rem; line-height: 1.35; }}
.chart {{ display: block; width: 100%; height: auto; margin: .5rem 0 1rem; }}
.chart text {{ font-size: 11px; fill: {DIM}; font-variant-numeric: tabular-nums; }}
.chart text.mark {{ font-size: 14px; font-weight: bold; fill: {INK}; }}
.legend {{ display: flex; flex-wrap: wrap; gap: .25rem 1.25rem; font-size: .8rem; }}
.swatch {{
  display: inline-block; width: .7rem; height: .7rem; border-radius: 2px;
  margin-right: .4rem; vertical-align: -1px;
}}
td.n {{ text-align: right; font-variant-numeric: tabular-nums; }}
.facts-list {{ list-style: none; margin: 0; padding: 0; font-size: .9rem; }}
.over {{
  font-size: .72rem; font-weight: bold; padding: .1rem .45rem;
  border: 1px solid currentColor; border-radius: 2px;
}}
.trend details table {{ margin: 0; padding: 0 .9rem .5rem; }}
@media print {{ .swatch, .chart {{ print-color-adjust: exact; }} }}
"""


__all__ = ["CHART_LIMIT", "SHADES", "render_history_html"]
