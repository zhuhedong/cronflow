//! Core math, color derivation, and SVG frame generation for Kubai Duotone animated icons.
//!
//! Faithfully implements the Kubai Icons two-tone motion runtime (`480ms` hover-in with
//! `cubic-bezier(0.34, 1.56, 0.64, 1)` overshoot, `+110ms` per extra keyframe, `360ms`
//! smooth return with `cubic-bezier(0.33, 1.0, 0.68, 1.0)`, monotonic stretch keyframe
//! tracking, and seamless mid-flight interruption).

use std::fmt::Write as _;

use gpui_kit::{
    Bounds, Hsla, Pixels, Point, Radians, Rgba, ScaledPixels, TransformationMatrix, size,
};

/// Base hover-in duration in milliseconds (matches `DUO_DURATION`).
pub const DUO_DURATION_MS: f32 = 480.0;
/// Additional milliseconds per keyframe beyond the first (matches `DUO_STEP`).
pub const DUO_STEP_MS: f32 = 110.0;
/// Return-to-rest duration in milliseconds (matches `DUO_BACK`).
pub const DUO_BACK_MS: f32 = 360.0;
/// Optical scale factor for `key == "square"` icons (`13 / 12`, matches `FIT.square`).
pub const SQUARE_FIT_SCALE: f32 = 13.0 / 12.0;
/// Number of quantized steps for animated stroke drawing (`w` in `0.0..=1.0`).
pub const STROKE_DRAW_STEPS: u8 = 24;

/// Static layer specification for a Kubai Duotone icon.
#[derive(Debug, Clone, Copy)]
pub struct KubaiLayerDef {
    /// Layer key matching `moves` (e.g. `"0"`, `"1"`, `"a0"`, `"c0"`).
    pub key: &'static str,
    /// `true` if `tone == "b"` (soft/light body tone); `false` for primary accent tone.
    pub is_light: bool,
    /// Full static SVG document at rest/full stroke (`viewBox="-2 -2 20 20"`).
    pub static_svg: &'static str,
    /// Optional expanded knockout halo SVG (`viewBox="-2 -2 20 20"`) used when a moving layer
    /// carries `gap > 0` and moves independently over lower layers.
    pub moving_gap_svg: Option<&'static str>,
    /// Present only when this layer animates `w` (stroke draw progress `0..1`):
    /// `(raw_path_d, effective_stroke_width, accurate_path_length, inner_clip_or_mask_prefix, inner_suffix)`.
    pub stroke_draw: Option<StrokeDrawSpec>,
}

/// Template metadata to synthesize cached `stroke-dasharray` SVGs for animated `w` layers.
#[derive(Debug, Clone, Copy)]
pub struct StrokeDrawSpec {
    /// Prefix up to right before `stroke-dasharray="..."` inside `<path ...`.
    pub svg_prefix: &'static str,
    /// Suffix right after the `stroke-dasharray="..."` attribute.
    pub svg_suffix: &'static str,
    /// Pre-computed geometric arc length of the SVG path in `0..16` viewBox units.
    pub path_len: f32,
}

/// Optional non-default rest pose (e.g. hover-only layers start at `a: 0.0`).
#[derive(Debug, Clone, Copy)]
pub struct KubaiRestPose {
    pub x: f32,
    pub y: f32,
    pub r: f32,
    pub s: f32,
    pub sx: f32,
    pub sy: f32,
    pub a: f32,
    pub w: f32,
}

impl Default for KubaiRestPose {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl KubaiRestPose {
    pub const DEFAULT: Self = Self {
        x: 0.0,
        y: 0.0,
        r: 0.0,
        s: 1.0,
        sx: 1.0,
        sy: 1.0,
        a: 1.0,
        w: 1.0,
    };
}

/// Keyframe track for a single animated property (`&[]` means property is not animated).
pub type Keyframes = &'static [f32];

/// Per-layer (or `"all"`) motion specification.
#[derive(Debug, Clone, Copy)]
pub struct KubaiMoveSpec {
    /// Target layer key (`"0"`, `"1"`, `"a0"`, `"all"`, etc.).
    pub target: &'static str,
    /// Transform origin `[ox, oy]` in `0..16` viewBox coordinates (already FIT-adjusted if needed).
    pub origin: [f32; 2],
    /// Rest pose for this target.
    pub rest: KubaiRestPose,
    pub x: Keyframes,
    pub y: Keyframes,
    pub r: Keyframes,
    pub s: Keyframes,
    pub sx: Keyframes,
    pub sy: Keyframes,
    pub a: Keyframes,
    pub w: Keyframes,
}

impl KubaiMoveSpec {
    pub const fn max_keyframes(&self) -> usize {
        let mut m = 1usize;
        let lens = [
            self.x.len(),
            self.y.len(),
            self.r.len(),
            self.s.len(),
            self.sx.len(),
            self.sy.len(),
            self.a.len(),
            self.w.len(),
        ];
        let mut i = 0;
        while i < lens.len() {
            if lens[i] > m {
                m = lens[i];
            }
            i += 1;
        }
        m
    }

    pub const fn animates_opacity(&self) -> bool {
        !self.a.is_empty() || self.rest.a < 0.999
    }

    pub const fn animates_stroke(&self) -> bool {
        !self.w.is_empty() || self.rest.w < 0.999
    }
}

/// Complete immutable definition of a Kubai Duotone icon.
#[derive(Debug, Clone, Copy)]
pub struct KubaiIconDef {
    pub name: &'static str,
    /// `SQUARE_FIT_SCALE` (`13/12`) for `square` icons, `1.0` otherwise.
    pub fit_scale: f32,
    /// Optional custom hover duration in milliseconds.
    pub custom_ms: Option<f32>,
    pub layers: &'static [KubaiLayerDef],
    pub moves: &'static [KubaiMoveSpec],
}

impl KubaiIconDef {
    /// Hover-in animation duration in milliseconds (matches `duoDuration`).
    pub fn hover_duration_ms(&self) -> f32 {
        if let Some(ms) = self.custom_ms {
            return ms;
        }
        let max_k = self
            .moves
            .iter()
            .map(KubaiMoveSpec::max_keyframes)
            .max()
            .unwrap_or(1);
        DUO_DURATION_MS + DUO_STEP_MS * (max_k.saturating_sub(1) as f32)
    }

    /// Index of the `"all"` move entry, if any.
    pub fn all_move_index(&self) -> Option<usize> {
        self.moves.iter().position(|m| m.target == "all")
    }

    /// Index of a layer's move entry, if any.
    pub fn layer_move_index(&self, layer_key: &str) -> Option<usize> {
        self.moves.iter().position(|m| m.target == layer_key)
    }
}

/// Live evaluated pose values for one `KubaiMoveSpec`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PoseValues {
    pub x: f32,
    pub y: f32,
    pub r: f32,
    pub s: f32,
    pub sx: f32,
    pub sy: f32,
    pub a: f32,
    pub w: f32,
}

impl From<KubaiRestPose> for PoseValues {
    fn from(r: KubaiRestPose) -> Self {
        Self {
            x: r.x,
            y: r.y,
            r: r.r,
            s: r.s,
            sx: r.sx,
            sy: r.sy,
            a: r.a,
            w: r.w,
        }
    }
}

impl Default for PoseValues {
    fn default() -> Self {
        Self::from(KubaiRestPose::DEFAULT)
    }
}

/// Evaluates a CSS `cubic-bezier(x1, y1, x2, y2)` easing curve via Newton-Raphson.
/// Identical to `bezier()` in `kubai-icons/packages/core/src/duotone.js`.
pub fn cubic_bezier(x1: f32, y1: f32, x2: f32, y2: f32, x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let cx = 3.0 * x1;
    let bx = 3.0 * (x2 - x1) - cx;
    let ax = 1.0 - cx - bx;

    let cy = 3.0 * y1;
    let by = 3.0 * (y2 - y1) - cy;
    let ay = 1.0 - cy - by;

    let mut t = x;
    for _ in 0..8 {
        let sx = ((ax * t + bx) * t + cx) * t;
        let err = sx - x;
        if err.abs() < 1e-5 {
            break;
        }
        let dx = (3.0 * ax * t + 2.0 * bx) * t + cx;
        if dx.abs() < 1e-6 {
            break;
        }
        t -= err / dx;
    }
    ((ay * t + by) * t + cy) * t
}

/// Hover-in overshoot curve: `cubic-bezier(0.34, 1.56, 0.64, 1.0)`.
#[inline]
pub fn ease_hover_in(q: f32) -> f32 {
    cubic_bezier(0.34, 1.56, 0.64, 1.0, q)
}

/// Hover-out smooth settle curve: `cubic-bezier(0.33, 1.0, 0.68, 1.0)`.
#[inline]
pub fn ease_hover_back(q: f32) -> f32 {
    cubic_bezier(0.33, 1.0, 0.68, 1.0, q)
}

#[inline]
fn ease_in_out_cubic(t: f32) -> f32 {
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) / 2.0
    }
}

/// Monotonic-stretch keyframe interpolation (exact port of `track()` in `duotone.js`).
pub fn eval_track(from: f32, keyframes: &[f32], q: f32, ease: fn(f32) -> f32) -> f32 {
    if keyframes.is_empty() {
        return from;
    }
    let m = keyframes.len();
    if m == 1 {
        return from + (keyframes[0] - from) * ease(q);
    }
    let pt = |idx: usize| -> f32 { if idx == 0 { from } else { keyframes[idx - 1] } };
    let way = |j: usize| -> i8 {
        let diff = pt(j + 1) - pt(j);
        if diff > 1e-6 {
            1
        } else if diff < -1e-6 {
            -1
        } else {
            0
        }
    };
    let k = (q * m as f32).clamp(0.0, (m as f32) - 1e-6);
    let mut a = k.floor() as usize;
    let mut b = a + 1;
    let dir = way(a);
    if dir != 0 {
        while a > 0 && way(a - 1) == dir {
            a -= 1;
        }
        while b < m && way(b) == dir {
            b += 1;
        }
    }
    let span = (b - a).max(1) as f32;
    let t = ((k - a as f32) / span).clamp(0.0, 1.0);
    let factor = if b == m {
        ease(t)
    } else {
        ease_in_out_cubic(t)
    };
    pt(a) + (pt(b) - pt(a)) * factor
}

/// Evaluates all animated channels of a `KubaiMoveSpec` at normalized time `q` (`0.0..=1.0`).
pub fn eval_pose(spec: &KubaiMoveSpec, q: f32, from: PoseValues, hover_on: bool) -> PoseValues {
    let ease: fn(f32) -> f32 = if hover_on {
        ease_hover_in
    } else {
        ease_hover_back
    };
    let rest = spec.rest;

    let step = |from_v: f32, keys: Keyframes, rest_v: f32| -> f32 {
        if hover_on {
            if keys.is_empty() {
                eval_track(from_v, &[rest_v], q, ease)
            } else {
                eval_track(from_v, keys, q, ease)
            }
        } else {
            eval_track(from_v, &[rest_v], q, ease)
        }
    };

    PoseValues {
        x: step(from.x, spec.x, rest.x),
        y: step(from.y, spec.y, rest.y),
        r: step(from.r, spec.r, rest.r),
        s: step(from.s, spec.s, rest.s),
        sx: step(from.sx, spec.sx, rest.sx),
        sy: step(from.sy, spec.sy, rest.sy),
        a: step(from.a, spec.a, rest.a).clamp(0.0, 1.0),
        w: step(from.w, spec.w, rest.w).clamp(0.0, 1.0),
    }
}

/// Builds the GPUI `TransformationMatrix` in window `ScaledPixels` for a pose in `0..16` viewBox space.
///
/// Because `FIT` (`13/12` for square icons) is baked directly into the static SVG around `(8, 8)`,
/// translations and transform origins are scaled by `fit_scale` around `(8, 8)` so that rest pose
/// always produces the exact GPU identity matrix with zero subpixel resampling.
pub fn pose_to_matrix(
    pose: PoseValues,
    origin: [f32; 2],
    fit_scale: f32,
    bounds: Bounds<Pixels>,
    scale_factor: f32,
) -> TransformationMatrix {
    let eff_sx = pose.s * pose.sx;
    let eff_sy = pose.s * pose.sy;
    if pose.x.abs() < 1e-4
        && pose.y.abs() < 1e-4
        && pose.r.abs() < 1e-4
        && (eff_sx - 1.0).abs() < 1e-4
        && (eff_sy - 1.0).abs() < 1e-4
    {
        return TransformationMatrix::unit();
    }

    let unit_x = (bounds.size.width.as_f32() * scale_factor) / 16.0;
    let unit_y = (bounds.size.height.as_f32() * scale_factor) / 16.0;

    let ox = 8.0 + (origin[0] - 8.0) * fit_scale;
    let oy = 8.0 + (origin[1] - 8.0) * fit_scale;

    let pivot = Point::new(
        ScaledPixels(bounds.origin.x.as_f32() * scale_factor + ox * unit_x),
        ScaledPixels(bounds.origin.y.as_f32() * scale_factor + oy * unit_y),
    );
    let translate_delta = Point::new(
        ScaledPixels(pose.x * fit_scale * unit_x),
        ScaledPixels(pose.y * fit_scale * unit_y),
    );

    TransformationMatrix::unit()
        .translate(pivot + translate_delta)
        .rotate(Radians(pose.r.to_radians()))
        .scale(size(eff_sx, eff_sy))
        .translate(Point::new(
            ScaledPixels(-pivot.x.0),
            ScaledPixels(-pivot.y.0),
        ))
}

/// Synthesizes a `stroke-dasharray` SVG for a quantized stroke-draw step (`1..STROKE_DRAW_STEPS`).
pub fn build_stroke_step_svg(spec: &StrokeDrawSpec, step: u8) -> Vec<u8> {
    let frac = (step as f32 / STROKE_DRAW_STEPS as f32).clamp(0.01, 1.0);
    let dash = (spec.path_len * frac).max(0.05);
    let gap = spec.path_len + 4.0;
    let mut out = String::with_capacity(spec.svg_prefix.len() + spec.svg_suffix.len() + 40);
    out.push_str(spec.svg_prefix);
    let _ = write!(out, r#" stroke-dasharray="{dash:.3} {gap:.3}""#);
    out.push_str(spec.svg_suffix);
    out.into_bytes()
}

/// Computes the padded paint bounds corresponding to `viewBox="-2 -2 20 20"` for a `0..16` icon.
/// Layout stays strictly `bounds`; rasterization has a 2-unit bleed margin on all 4 sides so
/// strokes, optical `FIT` scaling, and `gap` cutouts are never clipped.
pub fn padded_paint_bounds(bounds: Bounds<Pixels>) -> Bounds<Pixels> {
    let pad_x = bounds.size.width * (2.0 / 16.0);
    let pad_y = bounds.size.height * (2.0 / 16.0);
    Bounds {
        origin: Point::new(bounds.origin.x - pad_x, bounds.origin.y - pad_y),
        size: size(
            bounds.size.width + pad_x * 2.0,
            bounds.size.height + pad_y * 2.0,
        ),
    }
}

/// Derives the opaque Kubai Duotone light body color (`tone: "b"`) from `primary` and `surface`.
///
/// Matches `color-mix(in srgb, primary 40%, #fff)` on light themes, and blends `primary` at
/// `44%` over `surface` on dark themes so that:
/// 1. Both tones remain strictly opaque (preventing underlying shapes from bleeding through),
/// 2. Primary accent layers always have stronger contrast than the light body across all 6
///    light + dark Theme Hub presets.
pub fn derive_light_tone(primary: Hsla, surface: Hsla, is_dark: bool) -> Hsla {
    let p_rgb: Rgba = primary.into();
    let base_rgb: Rgba = if is_dark {
        surface.into()
    } else {
        // On light themes, mix toward the crisp surface (or near-white) like `color-mix(..., #fff)`.
        let s: Rgba = surface.into();
        Rgba {
            r: s.r.max(0.96),
            g: s.g.max(0.96),
            b: s.b.max(0.96),
            a: 1.0,
        }
    };
    let ratio = if is_dark { 0.44 } else { 0.38 };
    let mixed = Rgba {
        r: base_rgb.r + (p_rgb.r - base_rgb.r) * ratio,
        g: base_rgb.g + (p_rgb.g - base_rgb.g) * ratio,
        b: base_rgb.b + (p_rgb.b - base_rgb.b) * ratio,
        a: primary.a,
    };
    mixed.into()
}

/// Derives the opaque light body color when an icon is placed on a filled primary/danger button.
pub fn derive_on_filled_light_tone(fg: Hsla, button_bg: Hsla) -> Hsla {
    let fg_rgb: Rgba = fg.into();
    let bg_rgb: Rgba = button_bg.into();
    let ratio = 0.48;
    let mixed = Rgba {
        r: bg_rgb.r + (fg_rgb.r - bg_rgb.r) * ratio,
        g: bg_rgb.g + (fg_rgb.g - bg_rgb.g) * ratio,
        b: bg_rgb.b + (fg_rgb.b - bg_rgb.b) * ratio,
        a: fg.a,
    };
    mixed.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::{hsla, point, px};

    #[test]
    fn bezier_curves_match_kubai_spec() {
        assert!((ease_hover_in(0.0) - 0.0).abs() < 1e-4);
        assert!((ease_hover_in(1.0) - 1.0).abs() < 1e-4);
        // Hover-in uses cubic-bezier(0.34, 1.56, 0.64, 1.0), which overshoots 1.0 mid-flight.
        assert!(ease_hover_in(0.6) > 1.0);

        assert!((ease_hover_back(0.0) - 0.0).abs() < 1e-4);
        assert!((ease_hover_back(1.0) - 1.0).abs() < 1e-4);
        // Hover-back uses cubic-bezier(0.33, 1.0, 0.68, 1.0), monotonically <= 1.0.
        for i in 1..10 {
            let v = ease_hover_back(i as f32 / 10.0);
            assert!((0.0..=1.001).contains(&v));
        }
    }

    #[test]
    fn track_interpolates_single_and_multi_keyframes() {
        let single = eval_track(0.0, &[180.0], 1.0, ease_hover_in);
        assert!((single - 180.0).abs() < 1e-3);

        // Gauge needle: 0 -> -110 -> 15 -> 0
        let start = eval_track(0.0, &[-110.0, 15.0, 0.0], 0.0, ease_hover_in);
        let peak_left = eval_track(0.0, &[-110.0, 15.0, 0.0], 1.0 / 3.0, ease_hover_in);
        let peak_right = eval_track(0.0, &[-110.0, 15.0, 0.0], 2.0 / 3.0, ease_hover_in);
        let end = eval_track(0.0, &[-110.0, 15.0, 0.0], 1.0, ease_hover_in);
        assert!((start - 0.0).abs() < 1e-3);
        assert!((peak_left - (-110.0)).abs() < 1.0);
        assert!((peak_right - 15.0).abs() < 1.0);
        assert!((end - 0.0).abs() < 1e-3);
    }

    #[test]
    fn duotone_light_tone_is_opaque_and_distinct() {
        let primary = hsla(0.61, 0.83, 0.53, 1.0);
        let light_bg = hsla(0.0, 0.0, 0.98, 1.0);
        let dark_bg = hsla(0.61, 0.48, 0.08, 1.0);

        let light_body = derive_light_tone(primary, light_bg, false);
        let dark_body = derive_light_tone(primary, dark_bg, true);

        assert!((light_body.a - 1.0).abs() < 1e-4);
        assert!((dark_body.a - 1.0).abs() < 1e-4);
        assert!(light_body.l > primary.l);
        assert!(dark_body.l < primary.l);
        assert!(dark_body.l > dark_bg.l);
    }

    #[test]
    fn identity_matrix_at_rest_pose() {
        let bounds = Bounds::new(point(px(10.0), px(20.0)), size(px(16.0), px(16.0)));
        let mat = pose_to_matrix(PoseValues::default(), [8.0, 8.0], 1.0, bounds, 2.0);
        assert_eq!(mat, TransformationMatrix::unit());
    }
}
