#!/usr/bin/env python3
"""Generate crates/coreflow-gui/src/kubai/catalog.rs from kubai-icons Duotone JSON definitions.

Usage:
    python3 xtask/gen_kubai_icons.py \
        --source /path/to/kubai-icons/icons-duotone \
        --out crates/coreflow-gui/src/kubai/catalog.rs
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
from pathlib import Path
from typing import Any

# Curated CoreFlow icon set mapped directly to kubai-icons/icons-duotone/<name>.json
CURATED_ICONS: list[str] = [
    # Primary navigation (6 screens)
    "gauge",
    "server",
    "waypoints",
    "sliders",
    "activity",
    "settings",
    # Title bar & global runtime strip
    "sun",
    "moon",
    "globe",
    "power",
    "play",
    "stop",
    "pause",
    "terminal",
    "router",
    "cpu",
    # Dashboard & network guard & IP intel
    "shield",
    "shield-alert",
    "wrench",
    "download",
    "upload",
    "radar",
    # Nodes, subscriptions & policy groups
    "zap",
    "sync",
    "rotate-cw",
    "sparkles",
    "circle-plus",
    "cloud-download",
    "cloud-upload",
    "cloud",
    "link",
    "eye",
    "eye-off",
    "more-horizontal",
    "pencil",
    "circle-check",
    "copy",
    "qr-code",
    "trash",
    "filter",
    "layers",
    "key",
    "shuffle",
    "save",
    "circle-x",
    # Chains
    "circle-arrow-right",
    "arrow-left-right",
    "route",
    # Rules & On-Demand
    "search",
    "wifi",
    "list-checks",
    # Monitor & MITM & diagnostics
    "file-down",
    "file-code",
    "code",
    "lock-keyhole",
    "octagon-x",
    "inbox-arrow-down",
    # Settings & Theme Hub & Backup & macOS
    "network",
    "paintbrush",
    "archive",
    "dock",
]

FIT_SQUARE = 13.0 / 12.0
TOKEN_RE = re.compile(r"[A-Za-z]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")


def fmt_num(v: float) -> str:
    s = f"{v:.3f}".rstrip("0").rstrip(".")
    return "0" if s in ("", "-0") else s


def to_pascal(name: str) -> str:
    return "".join(part.capitalize() for part in name.split("-"))


def rust_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def rust_f32(v: float) -> str:
    s = f"{float(v):.6f}".rstrip("0")
    if s.endswith("."):
        s += "0"
    return s


# --- Accurate SVG path length computation (M/L/H/V/C/S/Q/T/A/Z) ---


def _cubic_len(p0, p1, p2, p3, steps=24) -> float:
    total = 0.0
    prev = p0
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = mt**3 * p0[0] + 3 * mt**2 * t * p1[0] + 3 * mt * t**2 * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt**2 * t * p1[1] + 3 * mt * t**2 * p2[1] + t**3 * p3[1]
        total += math.hypot(x - prev[0], y - prev[1])
        prev = (x, y)
    return total


def _quad_len(p0, p1, p2, steps=20) -> float:
    total = 0.0
    prev = p0
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        x = mt**2 * p0[0] + 2 * mt * t * p1[0] + t**2 * p2[0]
        y = mt**2 * p0[1] + 2 * mt * t * p1[1] + t**2 * p2[1]
        total += math.hypot(x - prev[0], y - prev[1])
        prev = (x, y)
    return total


def _arc_len(p0, rx, ry, x_rot_deg, large_arc, sweep, p1, steps=32) -> float:
    x1, y1 = p0
    x2, y2 = p1
    if math.hypot(x2 - x1, y2 - y1) < 1e-9:
        return 0.0
    rx, ry = abs(rx), abs(ry)
    if rx < 1e-9 or ry < 1e-9:
        return math.hypot(x2 - x1, y2 - y1)

    phi = math.radians(x_rot_deg % 360.0)
    cos_p, sin_p = math.cos(phi), math.sin(phi)
    dx2 = (x1 - x2) / 2.0
    dy2 = (y1 - y2) / 2.0
    x1p = cos_p * dx2 + sin_p * dy2
    y1p = -sin_p * dx2 + cos_p * dy2

    lam = (x1p**2) / (rx**2) + (y1p**2) / (ry**2)
    if lam > 1.0:
        s = math.sqrt(lam)
        rx *= s
        ry *= s

    num = max(0.0, rx**2 * ry**2 - rx**2 * y1p**2 - ry**2 * x1p**2)
    den = rx**2 * y1p**2 + ry**2 * x1p**2
    coef = math.sqrt(num / den) if den > 1e-12 else 0.0
    if large_arc == sweep:
        coef = -coef
    cxp = coef * (rx * y1p / ry)
    cyp = coef * (-ry * x1p / rx)

    def vec_angle(ux, uy, vx, vy):
        dot = ux * vx + uy * vy
        mag = max(1e-12, math.hypot(ux, uy) * math.hypot(vx, vy))
        ang = math.acos(max(-1.0, min(1.0, dot / mag)))
        if ux * vy - uy * vx < 0:
            ang = -ang
        return ang

    theta1 = vec_angle(1.0, 0.0, (x1p - cxp) / rx, (y1p - cyp) / ry)
    dtheta = vec_angle(
        (x1p - cxp) / rx,
        (y1p - cyp) / ry,
        (-x1p - cxp) / rx,
        (-y1p - cyp) / ry,
    )
    if not sweep and dtheta > 0:
        dtheta -= 2.0 * math.pi
    elif sweep and dtheta < 0:
        dtheta += 2.0 * math.pi

    total = 0.0
    prev = None
    for i in range(steps + 1):
        ang = theta1 + dtheta * (i / steps)
        px = rx * math.cos(ang)
        py = ry * math.sin(ang)
        if prev is not None:
            total += math.hypot(px - prev[0], py - prev[1])
        prev = (px, py)
    return total


def svg_path_length(d: str) -> float:
    tokens = TOKEN_RE.findall(d)
    idx = 0
    cmd = ""
    cur = (0.0, 0.0)
    start = (0.0, 0.0)
    last_ctrl = None
    last_cmd = ""
    total = 0.0

    def next_f() -> float:
        nonlocal idx
        v = float(tokens[idx])
        idx += 1
        return v

    while idx < len(tokens):
        if tokens[idx].isalpha():
            cmd = tokens[idx]
            idx += 1
        elif not cmd:
            break

        if cmd in ("M", "m"):
            x, y = next_f(), next_f()
            if cmd == "m":
                x += cur[0]
                y += cur[1]
            cur = (x, y)
            start = cur
            last_ctrl = None
            last_cmd = cmd
            cmd = "L" if cmd == "M" else "l"
        elif cmd in ("L", "l"):
            x, y = next_f(), next_f()
            if cmd == "l":
                x += cur[0]
                y += cur[1]
            total += math.hypot(x - cur[0], y - cur[1])
            cur = (x, y)
            last_ctrl = None
            last_cmd = cmd
        elif cmd in ("H", "h"):
            x = next_f()
            if cmd == "h":
                x += cur[0]
            total += abs(x - cur[0])
            cur = (x, cur[1])
            last_ctrl = None
            last_cmd = cmd
        elif cmd in ("V", "v"):
            y = next_f()
            if cmd == "v":
                y += cur[1]
            total += abs(y - cur[1])
            cur = (cur[0], y)
            last_ctrl = None
            last_cmd = cmd
        elif cmd in ("C", "c"):
            x1, y1, x2, y2, x, y = [next_f() for _ in range(6)]
            if cmd == "c":
                x1 += cur[0]; y1 += cur[1]
                x2 += cur[0]; y2 += cur[1]
                x += cur[0]; y += cur[1]
            total += _cubic_len(cur, (x1, y1), (x2, y2), (x, y))
            last_ctrl = (x2, y2)
            cur = (x, y)
            last_cmd = cmd
        elif cmd in ("S", "s"):
            x2, y2, x, y = [next_f() for _ in range(4)]
            if cmd == "s":
                x2 += cur[0]; y2 += cur[1]
                x += cur[0]; y += cur[1]
            if last_cmd in ("C", "c", "S", "s") and last_ctrl is not None:
                x1 = 2 * cur[0] - last_ctrl[0]
                y1 = 2 * cur[1] - last_ctrl[1]
            else:
                x1, y1 = cur
            total += _cubic_len(cur, (x1, y1), (x2, y2), (x, y))
            last_ctrl = (x2, y2)
            cur = (x, y)
            last_cmd = cmd
        elif cmd in ("Q", "q"):
            x1, y1, x, y = [next_f() for _ in range(4)]
            if cmd == "q":
                x1 += cur[0]; y1 += cur[1]
                x += cur[0]; y += cur[1]
            total += _quad_len(cur, (x1, y1), (x, y))
            last_ctrl = (x1, y1)
            cur = (x, y)
            last_cmd = cmd
        elif cmd in ("T", "t"):
            x, y = next_f(), next_f()
            if cmd == "t":
                x += cur[0]; y += cur[1]
            if last_cmd in ("Q", "q", "T", "t") and last_ctrl is not None:
                x1 = 2 * cur[0] - last_ctrl[0]
                y1 = 2 * cur[1] - last_ctrl[1]
            else:
                x1, y1 = cur
            total += _quad_len(cur, (x1, y1), (x, y))
            last_ctrl = (x1, y1)
            cur = (x, y)
            last_cmd = cmd
        elif cmd in ("A", "a"):
            rx, ry, rot, large, sweep, x, y = [next_f() for _ in range(7)]
            if cmd == "a":
                x += cur[0]; y += cur[1]
            total += _arc_len(cur, rx, ry, rot, int(large) != 0, int(sweep) != 0, (x, y))
            cur = (x, y)
            last_ctrl = None
            last_cmd = cmd
        elif cmd in ("Z", "z"):
            total += math.hypot(start[0] - cur[0], start[1] - cur[1])
            cur = start
            last_ctrl = None
            last_cmd = cmd
        else:
            break
    return max(total, 0.1)


# --- SVG Layer Serialization (faithful to kubai-icons/packages/core/src/duotone.js) ---


def shape_path(layer: dict[str, Any], ink: str, k: float, extra: float = 0.0, dash_placeholder: bool = False) -> str:
    d = layer["d"]
    sw = layer.get("sw")
    marker = "__DASH__" if dash_placeholder else ""
    if sw:
        width = fmt_num((float(sw) + extra) / k)
        return (
            f'<path d="{d}" fill="none" stroke="{ink}" stroke-width="{width}" '
            f'stroke-linecap="round" stroke-linejoin="round"{marker}/>'
        )
    if extra > 0.0:
        width = fmt_num(extra / k)
        return f'<path d="{d}" fill="{ink}" stroke="{ink}" stroke-width="{width}" stroke-linejoin="round"/>'
    return f'<path d="{d}" fill="{ink}"/>'


def wrap_svg(defs: list[str], inner: str, k: float) -> str:
    if abs(k - 1.0) > 1e-6:
        inner = f'<g transform="translate(8 8) scale({fmt_num(k)}) translate(-8 -8)">{inner}</g>'
    defs_str = f"<defs>{''.join(defs)}</defs>" if defs else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 -2 20 20">{defs_str}{inner}</svg>'


def as_keyframes(val: Any) -> list[float]:
    if val is None:
        return []
    if isinstance(val, list):
        return [float(x) for x in val]
    return [float(val)]


def build_icon_rust(icon: dict[str, Any]) -> str:
    name = icon["name"]
    variant = to_pascal(name)
    k = FIT_SQUARE if icon.get("key") == "square" else 1.0
    layers = icon.get("layers", [])
    moves = icon.get("moves", {})
    custom_ms = icon.get("ms")

    mask_box = 'maskUnits="userSpaceOnUse" x="-2" y="-2" width="20" height="20"><rect x="-2" y="-2" width="20" height="20" fill="#fff"/>'

    # Classify each layer's gap relationship with earlier layers.
    # If layer j has `gap` and moves independently of an earlier layer i (i.e. key_j in moves
    # or key_i in moves), we emit a moving_gap_svg on layer j. Otherwise we bake a true
    # transparent <mask> into earlier layer i's static SVG!
    static_gap_masks_for: list[list[tuple[int, dict[str, Any]]]] = [[] for _ in layers]
    needs_moving_gap: list[bool] = [False for _ in layers]

    for j, lj in enumerate(layers):
        gap = lj.get("gap")
        if not gap:
            continue
        part_j = lj.get("part", f"#{j}")
        key_j = str(lj.get("n", j))
        j_moves = key_j in moves
        for i in range(j):
            li = layers[i]
            part_i = li.get("part", f"#{i}")
            if part_i == part_j:
                continue
            key_i = str(li.get("n", i))
            i_moves = key_i in moves
            if j_moves or i_moves:
                needs_moving_gap[j] = True
            else:
                static_gap_masks_for[i].append((j, lj))

    layer_entries: list[str] = []
    for i, layer in enumerate(layers):
        key = str(layer.get("n", i))
        is_light = layer.get("tone") == "b"

        defs: list[str] = []
        body_static = shape_path(layer, "#000", k, extra=0.0, dash_placeholder=False)

        move_for_layer = moves.get(key)
        animates_w = bool(
            move_for_layer
            and ("w" in move_for_layer or "w" in move_for_layer.get("rest", {}))
            and layer.get("sw")
        )
        body_dash = (
            shape_path(layer, "#000", k, extra=0.0, dash_placeholder=True)
            if animates_w
            else None
        )

        if layer.get("clip"):
            defs.append(
                f'<clipPath id="c{i}" clipPathUnits="userSpaceOnUse"><path d="{layer["clip"]}"/></clipPath>'
            )
            body_static = f'<g clip-path="url(#c{i})">{body_static}</g>'
            if body_dash is not None:
                body_dash = f'<g clip-path="url(#c{i})">{body_dash}</g>'

        cuts = layer.get("cut") or []
        if cuts:
            cut_shapes = "".join(shape_path(c, "#000", k) for c in cuts)
            defs.append(f'<mask id="x{i}" {mask_box}{cut_shapes}</mask>')
            body_static = f'<g mask="url(#x{i})">{body_static}</g>'
            if body_dash is not None:
                body_dash = f'<g mask="url(#x{i})">{body_dash}</g>'

        for j, lj in static_gap_masks_for[i]:
            gap_cut = shape_path(lj, "#000", k, extra=float(lj["gap"]) * 2.0)
            defs.append(f'<mask id="g{j}" {mask_box}{gap_cut}</mask>')
            body_static = f'<g mask="url(#g{j})">{body_static}</g>'
            if body_dash is not None:
                body_dash = f'<g mask="url(#g{j})">{body_dash}</g>'

        static_svg = wrap_svg(defs, body_static, k)

        moving_gap_expr = "None"
        if needs_moving_gap[i] and layer.get("gap"):
            gap_body = shape_path(layer, "#000", k, extra=float(layer["gap"]) * 2.0)
            gap_svg = wrap_svg([], gap_body, k)
            moving_gap_expr = f"Some({rust_str(gap_svg)})"

        stroke_draw_expr = "None"
        if body_dash is not None:
            dash_svg = wrap_svg(defs, body_dash, k)
            prefix, suffix = dash_svg.split("__DASH__", 1)
            path_len = svg_path_length(layer["d"])
            stroke_draw_expr = (
                "Some(StrokeDrawSpec { "
                f"svg_prefix: {rust_str(prefix)}, "
                f"svg_suffix: {rust_str(suffix)}, "
                f"path_len: {rust_f32(path_len)} "
                "})"
            )

        layer_entries.append(
            "        KubaiLayerDef {\n"
            f"            key: {rust_str(key)},\n"
            f"            is_light: {'true' if is_light else 'false'},\n"
            f"            static_svg: {rust_str(static_svg)},\n"
            f"            moving_gap_svg: {moving_gap_expr},\n"
            f"            stroke_draw: {stroke_draw_expr},\n"
            "        }"
        )

    move_entries: list[str] = []
    for target, m in moves.items():
        origin = m.get("o", [8.0, 8.0])
        rest = m.get("rest", {})

        def kf_slice(prop: str) -> str:
            vals = as_keyframes(m.get(prop))
            if not vals:
                return "&[]"
            return "&[" + ", ".join(rust_f32(v) for v in vals) + "]"

        move_entries.append(
            "        KubaiMoveSpec {\n"
            f"            target: {rust_str(str(target))},\n"
            f"            origin: [{rust_f32(origin[0])}, {rust_f32(origin[1])}],\n"
            "            rest: KubaiRestPose {\n"
            f"                x: {rust_f32(rest.get('x', 0.0))},\n"
            f"                y: {rust_f32(rest.get('y', 0.0))},\n"
            f"                r: {rust_f32(rest.get('r', 0.0))},\n"
            f"                s: {rust_f32(rest.get('s', 1.0))},\n"
            f"                sx: {rust_f32(rest.get('sx', 1.0))},\n"
            f"                sy: {rust_f32(rest.get('sy', 1.0))},\n"
            f"                a: {rust_f32(rest.get('a', 1.0))},\n"
            f"                w: {rust_f32(rest.get('w', 1.0))},\n"
            "            },\n"
            f"            x: {kf_slice('x')},\n"
            f"            y: {kf_slice('y')},\n"
            f"            r: {kf_slice('r')},\n"
            f"            s: {kf_slice('s')},\n"
            f"            sx: {kf_slice('sx')},\n"
            f"            sy: {kf_slice('sy')},\n"
            f"            a: {kf_slice('a')},\n"
            f"            w: {kf_slice('w')},\n"
            "        }"
        )

    fit_expr = "SQUARE_FIT_SCALE" if abs(k - FIT_SQUARE) < 1e-6 else "1.0"
    ms_expr = f"Some({rust_f32(custom_ms)})" if custom_ms is not None else "None"

    return (
        f"static ICON_{variant.upper()}: KubaiIconDef = KubaiIconDef {{\n"
        f"    name: {rust_str(name)},\n"
        f"    fit_scale: {fit_expr},\n"
        f"    custom_ms: {ms_expr},\n"
        "    layers: &[\n"
        + ",\n".join(layer_entries)
        + ",\n    ],\n"
        "    moves: &[\n"
        + (",\n".join(move_entries) + ",\n" if move_entries else "")
        + "    ],\n"
        "};\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--source",
        default=os.environ.get("KUBAI_ICONS_DIR", ""),
        help="Path to kubai-icons/icons-duotone directory (or set KUBAI_ICONS_DIR)",
    )
    parser.add_argument(
        "--out",
        default="crates/coreflow-gui/src/kubai/catalog.rs",
    )
    args = parser.parse_args()
    if not args.source:
        parser.error("Please provide --source /path/to/kubai-icons/icons-duotone or set KUBAI_ICONS_DIR")

    src_dir = Path(args.source)
    out_path = Path(args.out)

    icons_data = []
    for name in CURATED_ICONS:
        p = src_dir / f"{name}.json"
        if not p.exists():
            raise FileNotFoundError(f"Missing kubai-icons duotone icon: {p}")
        with p.open("r", encoding="utf-8") as fh:
            icons_data.append(json.load(fh))

    variants = [to_pascal(ic["name"]) for ic in icons_data]

    parts: list[str] = [
        """//! Curated Kubai Icons (Two-Tone / Duotone) static catalog for CoreFlow GPUI.
//!
//! AUTO-GENERATED by `xtask/gen_kubai_icons.py` from `kubai087/kubai-icons/icons-duotone`.
//!
//! Icon definitions are licensed under the MIT License:
//! Copyright (c) 2026 Kubai087 and the Kubai Icons contributors

use super::engine::{
    KubaiIconDef, KubaiLayerDef, KubaiMoveSpec, KubaiRestPose, SQUARE_FIT_SCALE, StrokeDrawSpec,
};

/// Curated animated Kubai Duotone icons embedded in CoreFlow.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KubaiIconName {
"""
    ]
    for v in variants:
        parts.append(f"    {v},\n")
    parts.append("}\n\n#[allow(dead_code)]\nimpl KubaiIconName {\n")
    parts.append("    pub const ALL: &'static [KubaiIconName] = &[\n")
    for v in variants:
        parts.append(f"        Self::{v},\n")
    parts.append("    ];\n\n")
    parts.append("    pub fn def(self) -> &'static KubaiIconDef {\n")
    parts.append("        match self {\n")
    for v in variants:
        parts.append(f"            Self::{v} => &ICON_{v.upper()},\n")
    parts.append("        }\n    }\n}\n\n")

    for ic in icons_data:
        parts.append(build_icon_rust(ic))
        parts.append("\n")

    parts.append(
        """#[cfg(test)]
mod tests {
    use super::*;
    use crate::kubai::engine::build_stroke_step_svg;

    #[test]
    fn all_embedded_kubai_icons_are_valid() {
        assert_eq!(KubaiIconName::ALL.len(), """
        + str(len(variants))
        + """);
        for &icon in KubaiIconName::ALL {
            let def = icon.def();
            assert!(!def.name.is_empty());
            assert!(!def.layers.is_empty(), "icon {} has no layers", def.name);
            assert!(!def.moves.is_empty(), "icon {} has no motion", def.name);
            for layer in def.layers {
                assert!(layer.static_svg.starts_with("<svg "));
                assert!(layer.static_svg.ends_with("</svg>"));
                if let Some(gap_svg) = layer.moving_gap_svg {
                    assert!(gap_svg.starts_with("<svg "));
                    assert!(gap_svg.ends_with("</svg>"));
                }
                if let Some(spec) = layer.stroke_draw {
                    assert!(spec.path_len > 0.5, "icon {} path_len too small", def.name);
                    let stepped = build_stroke_step_svg(&spec, 12);
                    let s = std::str::from_utf8(&stepped).expect("utf8");
                    assert!(s.contains("stroke-dasharray="));
                    assert!(s.ends_with("</svg>"));
                }
            }
            for mv in def.moves {
                if mv.target != "all" {
                    assert!(
                        def.layers.iter().any(|l| l.key == mv.target),
                        "icon {} move target {} not found in layers",
                        def.name,
                        mv.target
                    );
                }
            }
        }
    }
}
"""
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("".join(parts), encoding="utf-8")
    print(f"Generated {out_path} with {len(variants)} Kubai Duotone icons ({out_path.stat().st_size} bytes).")


if __name__ == "__main__":
    main()
