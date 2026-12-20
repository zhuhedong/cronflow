#![allow(dead_code)]

use std::fmt::Write as _;

/// Error correction level for QR Code generation (ISO/IEC 18004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrEccLevel {
    /// ~7% recovery capacity (up to 858 bytes at Version 20).
    Low,
    /// ~15% recovery capacity (up to 666 bytes at Version 20; preferred default).
    Medium,
}

impl QrEccLevel {
    fn format_bits(self) -> u16 {
        match self {
            Self::Low => 0b01,
            Self::Medium => 0b00,
        }
    }
}

/// Encoded square QR Code module grid (`size x size`, row-major from top-left).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub ecc: QrEccLevel,
    pub size: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    /// Returns whether the module at `(x, y)` (`col = x, row = y`) is dark.
    #[inline]
    pub fn get(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.modules[y * self.size + x]
    }
}

#[derive(Clone, Copy)]
struct VersionSpec {
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
}

impl VersionSpec {
    const fn total_data_codewords(self) -> usize {
        self.g1_blocks * self.g1_data + self.g2_blocks * self.g2_data
    }
}

// ISO/IEC 18004 Table 9 — Versions 1..=20 for ECC Level L
const SPECS_LEVEL_L: [VersionSpec; 20] = [
    VersionSpec {
        ec_per_block: 7,
        g1_blocks: 1,
        g1_data: 19,
        g2_blocks: 0,
        g2_data: 0,
    }, // V1
    VersionSpec {
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data: 34,
        g2_blocks: 0,
        g2_data: 0,
    }, // V2
    VersionSpec {
        ec_per_block: 15,
        g1_blocks: 1,
        g1_data: 55,
        g2_blocks: 0,
        g2_data: 0,
    }, // V3
    VersionSpec {
        ec_per_block: 20,
        g1_blocks: 1,
        g1_data: 80,
        g2_blocks: 0,
        g2_data: 0,
    }, // V4
    VersionSpec {
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data: 108,
        g2_blocks: 0,
        g2_data: 0,
    }, // V5
    VersionSpec {
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 0,
        g2_data: 0,
    }, // V6
    VersionSpec {
        ec_per_block: 20,
        g1_blocks: 2,
        g1_data: 78,
        g2_blocks: 0,
        g2_data: 0,
    }, // V7
    VersionSpec {
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 97,
        g2_blocks: 0,
        g2_data: 0,
    }, // V8
    VersionSpec {
        ec_per_block: 30,
        g1_blocks: 2,
        g1_data: 116,
        g2_blocks: 0,
        g2_data: 0,
    }, // V9
    VersionSpec {
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 2,
        g2_data: 69,
    }, // V10
    VersionSpec {
        ec_per_block: 20,
        g1_blocks: 4,
        g1_data: 81,
        g2_blocks: 0,
        g2_data: 0,
    }, // V11
    VersionSpec {
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 92,
        g2_blocks: 2,
        g2_data: 93,
    }, // V12
    VersionSpec {
        ec_per_block: 26,
        g1_blocks: 4,
        g1_data: 107,
        g2_blocks: 0,
        g2_data: 0,
    }, // V13
    VersionSpec {
        ec_per_block: 30,
        g1_blocks: 3,
        g1_data: 115,
        g2_blocks: 1,
        g2_data: 116,
    }, // V14
    VersionSpec {
        ec_per_block: 22,
        g1_blocks: 5,
        g1_data: 87,
        g2_blocks: 1,
        g2_data: 88,
    }, // V15
    VersionSpec {
        ec_per_block: 24,
        g1_blocks: 5,
        g1_data: 98,
        g2_blocks: 1,
        g2_data: 99,
    }, // V16
    VersionSpec {
        ec_per_block: 28,
        g1_blocks: 1,
        g1_data: 107,
        g2_blocks: 5,
        g2_data: 108,
    }, // V17
    VersionSpec {
        ec_per_block: 30,
        g1_blocks: 5,
        g1_data: 120,
        g2_blocks: 1,
        g2_data: 121,
    }, // V18
    VersionSpec {
        ec_per_block: 28,
        g1_blocks: 3,
        g1_data: 113,
        g2_blocks: 4,
        g2_data: 114,
    }, // V19
    VersionSpec {
        ec_per_block: 28,
        g1_blocks: 3,
        g1_data: 107,
        g2_blocks: 5,
        g2_data: 108,
    }, // V20
];

// ISO/IEC 18004 Table 9 — Versions 1..=20 for ECC Level M
const SPECS_LEVEL_M: [VersionSpec; 20] = [
    VersionSpec {
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data: 16,
        g2_blocks: 0,
        g2_data: 0,
    }, // V1
    VersionSpec {
        ec_per_block: 16,
        g1_blocks: 1,
        g1_data: 28,
        g2_blocks: 0,
        g2_data: 0,
    }, // V2
    VersionSpec {
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data: 44,
        g2_blocks: 0,
        g2_data: 0,
    }, // V3
    VersionSpec {
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 32,
        g2_blocks: 0,
        g2_data: 0,
    }, // V4
    VersionSpec {
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 43,
        g2_blocks: 0,
        g2_data: 0,
    }, // V5
    VersionSpec {
        ec_per_block: 16,
        g1_blocks: 4,
        g1_data: 27,
        g2_blocks: 0,
        g2_data: 0,
    }, // V6
    VersionSpec {
        ec_per_block: 18,
        g1_blocks: 4,
        g1_data: 31,
        g2_blocks: 0,
        g2_data: 0,
    }, // V7
    VersionSpec {
        ec_per_block: 22,
        g1_blocks: 2,
        g1_data: 38,
        g2_blocks: 2,
        g2_data: 39,
    }, // V8
    VersionSpec {
        ec_per_block: 22,
        g1_blocks: 3,
        g1_data: 36,
        g2_blocks: 2,
        g2_data: 37,
    }, // V9
    VersionSpec {
        ec_per_block: 26,
        g1_blocks: 4,
        g1_data: 43,
        g2_blocks: 1,
        g2_data: 44,
    }, // V10
    VersionSpec {
        ec_per_block: 30,
        g1_blocks: 1,
        g1_data: 50,
        g2_blocks: 4,
        g2_data: 51,
    }, // V11
    VersionSpec {
        ec_per_block: 22,
        g1_blocks: 6,
        g1_data: 36,
        g2_blocks: 2,
        g2_data: 37,
    }, // V12
    VersionSpec {
        ec_per_block: 22,
        g1_blocks: 8,
        g1_data: 37,
        g2_blocks: 1,
        g2_data: 38,
    }, // V13
    VersionSpec {
        ec_per_block: 24,
        g1_blocks: 4,
        g1_data: 40,
        g2_blocks: 5,
        g2_data: 41,
    }, // V14
    VersionSpec {
        ec_per_block: 24,
        g1_blocks: 5,
        g1_data: 41,
        g2_blocks: 5,
        g2_data: 42,
    }, // V15
    VersionSpec {
        ec_per_block: 28,
        g1_blocks: 7,
        g1_data: 45,
        g2_blocks: 3,
        g2_data: 46,
    }, // V16
    VersionSpec {
        ec_per_block: 28,
        g1_blocks: 10,
        g1_data: 46,
        g2_blocks: 1,
        g2_data: 47,
    }, // V17
    VersionSpec {
        ec_per_block: 26,
        g1_blocks: 9,
        g1_data: 43,
        g2_blocks: 4,
        g2_data: 44,
    }, // V18
    VersionSpec {
        ec_per_block: 26,
        g1_blocks: 3,
        g1_data: 44,
        g2_blocks: 11,
        g2_data: 45,
    }, // V19
    VersionSpec {
        ec_per_block: 26,
        g1_blocks: 3,
        g1_data: 41,
        g2_blocks: 13,
        g2_data: 42,
    }, // V20
];

/// Encodes `text` into a crisp SVG byte slice (`Vec<u8>`) suitable for direct GPU rendering via
/// `gpui_kit::component::Icon::default().data(&svg_bytes)` as well as standard browsers/viewers.
///
/// Supports Byte mode across QR Versions 1..=20 (ECC Level M up to 666 bytes, falling back to
/// ECC Level L up to 858 bytes).
///
/// Note on GPUI compatibility: `gpui::svg()` rasterizes SVG paths as an alpha mask tinted by
/// `text_color`, so `light_hex` is applied via root CSS `background-color` rather than an opaque
/// full-bleed `<rect>` (which would fill the alpha mask solid), keeping light modules transparent
/// in GPUI while still displaying `light_hex` in standalone SVG viewers!
pub fn encode_qr_svg(text: &str, dark_hex: &str, light_hex: &str) -> Result<Vec<u8>, String> {
    let matrix = encode_qr(text)?;
    Ok(render_matrix_svg(&matrix, dark_hex, light_hex, false))
}

/// Encodes `text` into a standalone SVG with an explicit `<rect>` background element (useful when
/// exporting `.svg` files to rasterizers that ignore root CSS `background-color`).
pub fn encode_qr_svg_standalone(
    text: &str,
    dark_hex: &str,
    light_hex: &str,
) -> Result<Vec<u8>, String> {
    let matrix = encode_qr(text)?;
    Ok(render_matrix_svg(&matrix, dark_hex, light_hex, true))
}

/// Encodes `text` (UTF-8 bytes) into a `QrMatrix`, preferring `QrEccLevel::Medium` when it fits
/// in Versions 1..=20 (<= 666 bytes) and automatically falling back to `QrEccLevel::Low` (<= 858 bytes).
pub fn encode_qr(text: &str) -> Result<QrMatrix, String> {
    if text.is_empty() {
        return Err("QR code payload cannot be empty".to_string());
    }
    let bytes = text.as_bytes();
    if select_version(bytes.len(), QrEccLevel::Medium).is_some() {
        encode_qr_bytes(bytes, QrEccLevel::Medium)
    } else {
        encode_qr_bytes(bytes, QrEccLevel::Low)
    }
}

/// Encodes `text` with an explicit error correction level (`Low` or `Medium`).
pub fn encode_qr_with_ecc(text: &str, ecc: QrEccLevel) -> Result<QrMatrix, String> {
    if text.is_empty() {
        return Err("QR code payload cannot be empty".to_string());
    }
    encode_qr_bytes(text.as_bytes(), ecc)
}

fn render_matrix_svg(
    matrix: &QrMatrix,
    dark_hex: &str,
    light_hex: &str,
    include_bg_rect: bool,
) -> Vec<u8> {
    let dark = sanitize_color(dark_hex, "#000000");
    let light_trimmed = light_hex.trim();
    let has_light = !light_trimmed.is_empty()
        && !light_trimmed.eq_ignore_ascii_case("none")
        && !light_trimmed.eq_ignore_ascii_case("transparent");
    let light = if has_light {
        sanitize_color(light_trimmed, "#ffffff")
    } else {
        String::new()
    };

    // Standard 4-module quiet zone on all four sides (ISO/IEC 18004 Section 6.3.3).
    let quiet = 4usize;
    let total = matrix.size + quiet * 2;

    // Merge contiguous horizontal runs per row to eliminate seam artifacts and shrink SVG size.
    let mut path_data = String::with_capacity(matrix.size * matrix.size / 2);
    for y in 0..matrix.size {
        let mut x = 0usize;
        while x < matrix.size {
            if matrix.get(x, y) {
                let start_x = x;
                while x < matrix.size && matrix.get(x, y) {
                    x += 1;
                }
                let run_len = x - start_x;
                let svg_x = start_x + quiet;
                let svg_y = y + quiet;
                let _ = write!(path_data, "M{svg_x} {svg_y}h{run_len}v1h-{run_len}z");
            } else {
                x += 1;
            }
        }
    }

    let style_attr = if has_light && !include_bg_rect {
        format!(r#" style="background-color:{light}""#)
    } else {
        String::new()
    };
    let bg_rect = if has_light && include_bg_rect {
        format!(r#"<rect width="{total}" height="{total}" fill="{light}"/>"#)
    } else {
        String::new()
    };

    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" width="{total}" height="{total}" shape-rendering="crispEdges"{style_attr}>{bg_rect}<path fill="{dark}" shape-rendering="crispEdges" d="{path_data}"/></svg>"#
    );
    svg.into_bytes()
}

fn sanitize_color(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    if trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '#' | '(' | ')' | ',' | '.' | '%' | ' ' | '-')
    }) {
        trimmed.to_string()
    } else {
        fallback.to_string()
    }
}

fn select_version(byte_len: usize, ecc: QrEccLevel) -> Option<(u8, VersionSpec)> {
    let table = match ecc {
        QrEccLevel::Low => &SPECS_LEVEL_L,
        QrEccLevel::Medium => &SPECS_LEVEL_M,
    };
    for (idx, &spec) in table.iter().enumerate() {
        let version = (idx + 1) as u8;
        let count_bits = if version <= 9 { 8usize } else { 16usize };
        let needed_bits = 4 + count_bits + byte_len * 8;
        let capacity_bits = spec.total_data_codewords() * 8;
        if needed_bits <= capacity_bits {
            return Some((version, spec));
        }
    }
    None
}

fn encode_qr_bytes(data: &[u8], ecc: QrEccLevel) -> Result<QrMatrix, String> {
    let Some((version, spec)) = select_version(data.len(), ecc) else {
        return Err(format!(
            "payload length ({} bytes) exceeds QR Version 20 capacity (max 858 bytes)",
            data.len()
        ));
    };

    let data_codewords = build_data_codewords(data, version, spec.total_data_codewords());
    let all_codewords = interleave_with_reed_solomon(&data_codewords, spec);

    let size = 17 + 4 * (version as usize);
    let mut base_modules = vec![false; size * size];
    let mut is_function = vec![false; size * size];

    draw_function_patterns(version, size, &mut base_modules, &mut is_function);
    place_codewords(&all_codewords, size, &mut base_modules, &is_function);

    // Evaluate all 8 mask patterns and choose the minimum ISO/IEC 18004 penalty score.
    let mut best_mask = 0u8;
    let mut best_score = u32::MAX;
    let mut best_modules = base_modules.clone();

    for mask in 0u8..8u8 {
        let mut candidate = base_modules.clone();
        apply_mask(mask, size, &mut candidate, &is_function);
        draw_format_bits(ecc, mask, size, &mut candidate);
        let score = compute_penalty_score(size, &candidate);
        if score < best_score {
            best_score = score;
            best_mask = mask;
            best_modules = candidate;
        }
    }
    let _ = best_mask;

    Ok(QrMatrix {
        version,
        ecc,
        size,
        modules: best_modules,
    })
}

fn build_data_codewords(data: &[u8], version: u8, total_data_codewords: usize) -> Vec<u8> {
    let capacity_bits = total_data_codewords * 8;
    let mut bits: Vec<u8> = Vec::with_capacity(capacity_bits);

    // Byte mode indicator: 0100
    push_bits(&mut bits, 0b0100, 4);

    // Character count indicator: 8 bits for V1..=9, 16 bits for V10..=20
    let count_bits = if version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, data.len() as u32, count_bits);

    // Payload bytes
    for &b in data {
        push_bits(&mut bits, b as u32, 8);
    }

    // Terminator: up to 4 zero bits
    let rem = capacity_bits.saturating_sub(bits.len());
    bits.extend(std::iter::repeat_n(0, rem.min(4)));

    // Pad to byte boundary
    while !bits.len().is_multiple_of(8) {
        bits.push(0);
    }

    let mut codewords = Vec::with_capacity(total_data_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | bit;
        }
        codewords.push(byte);
    }

    // Pad codewords alternating 0xEC and 0x11
    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while codewords.len() < total_data_codewords {
        codewords.push(pad_bytes[pad_idx & 1]);
        pad_idx += 1;
    }

    codewords
}

fn push_bits(out: &mut Vec<u8>, val: u32, len: usize) {
    for i in (0..len).rev() {
        out.push(((val >> i) & 1) as u8);
    }
}

fn interleave_with_reed_solomon(data: &[u8], spec: VersionSpec) -> Vec<u8> {
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);

    let generator = rs_generator_poly(spec.ec_per_block);
    let mut offset = 0usize;

    for _ in 0..spec.g1_blocks {
        let slice = &data[offset..offset + spec.g1_data];
        offset += spec.g1_data;
        data_blocks.push(slice);
        ec_blocks.push(rs_compute_remainder(slice, &generator));
    }
    for _ in 0..spec.g2_blocks {
        let slice = &data[offset..offset + spec.g2_data];
        offset += spec.g2_data;
        data_blocks.push(slice);
        ec_blocks.push(rs_compute_remainder(slice, &generator));
    }
    debug_assert_eq!(offset, data.len());

    let max_data_len = spec.g1_data.max(spec.g2_data);
    let total_codewords = spec.total_data_codewords() + total_blocks * spec.ec_per_block;
    let mut result = Vec::with_capacity(total_codewords);

    for col in 0..max_data_len {
        for block in &data_blocks {
            if col < block.len() {
                result.push(block[col]);
            }
        }
    }
    for col in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            result.push(ec[col]);
        }
    }

    result
}

/// Multiplies two elements in GF(2^8) modulo `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

/// Builds the monic Reed-Solomon generator polynomial `(x - 2^0)(x - 2^1)...(x - 2^(deg-1))`.
/// Returns the `deg` coefficients excluding the leading `x^deg` term (highest-to-lowest degree).
fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf256_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf256_mul(root, 0x02);
    }
    poly
}

fn rs_compute_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let deg = generator.len();
    let mut rem = vec![0u8; deg];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1..deg, 0);
        rem[deg - 1] = 0;
        if factor != 0 {
            for (r, &g) in rem.iter_mut().zip(generator.iter()) {
                *r ^= gf256_mul(g, factor);
            }
        }
    }
    rem
}

fn alignment_pattern_positions(version: u8) -> &'static [usize] {
    match version {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        11 => &[6, 30, 54],
        12 => &[6, 32, 58],
        13 => &[6, 34, 62],
        14 => &[6, 26, 46, 66],
        15 => &[6, 26, 48, 70],
        16 => &[6, 26, 50, 74],
        17 => &[6, 30, 54, 78],
        18 => &[6, 30, 56, 82],
        19 => &[6, 30, 58, 86],
        20 => &[6, 34, 62, 90],
        _ => &[],
    }
}

fn set_function_module(
    x: usize,
    y: usize,
    dark: bool,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    let idx = y * size + x;
    modules[idx] = dark;
    is_function[idx] = true;
}

fn draw_function_patterns(
    version: u8,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    // Timing patterns on row 6 and col 6
    for i in 0..size {
        set_function_module(i, 6, i % 2 == 0, size, modules, is_function);
        set_function_module(6, i, i % 2 == 0, size, modules, is_function);
    }

    // Three 7x7 finder patterns + 1-module white separators (centered at (3,3), (size-4,3), (3,size-4))
    draw_finder_pattern(3, 3, size, modules, is_function);
    draw_finder_pattern(size as isize - 4, 3, size, modules, is_function);
    draw_finder_pattern(3, size as isize - 4, size, modules, is_function);

    // Alignment patterns (5x5), skipping the 3 finder corners
    let coords = alignment_pattern_positions(version);
    let k = coords.len();
    for (iy, &cy) in coords.iter().enumerate() {
        for (ix, &cx) in coords.iter().enumerate() {
            let overlaps_finder =
                (ix == 0 && iy == 0) || (ix == 0 && iy + 1 == k) || (ix + 1 == k && iy == 0);
            if overlaps_finder {
                continue;
            }
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let dist = dx.abs().max(dy.abs());
                    let x = (cx as isize + dx) as usize;
                    let y = (cy as isize + dy) as usize;
                    set_function_module(x, y, dist != 1, size, modules, is_function);
                }
            }
        }
    }

    // Reserve Format Information slots + fixed Dark Module at (x = 8, y = size - 8)
    for i in 0..=8 {
        if i != 6 {
            set_function_module(8, i, false, size, modules, is_function);
            set_function_module(i, 8, false, size, modules, is_function);
        }
    }
    for i in 0..8 {
        set_function_module(size - 1 - i, 8, false, size, modules, is_function);
        set_function_module(8, size - 1 - i, false, size, modules, is_function);
    }
    // Always-dark module at (col = 8, row = 4 * version + 9 == size - 8)
    set_function_module(8, size - 8, true, size, modules, is_function);

    // Version Information (18 bits) for Versions 7..=20
    if version >= 7 {
        let mut rem = version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ (((rem >> 11) & 1) * 0x1F25);
        }
        let ver_bits: u32 = ((version as u32) << 12) | (rem & 0x0FFF);
        for i in 0..18usize {
            let dark = ((ver_bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_function_module(a, b, dark, size, modules, is_function);
            set_function_module(b, a, dark, size, modules, is_function);
        }
    }
}

fn draw_finder_pattern(
    cx: isize,
    cy: isize,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    for dy in -4isize..=4 {
        for dx in -4isize..=4 {
            let x = cx + dx;
            let y = cy + dy;
            if x >= 0 && x < size as isize && y >= 0 && y < size as isize {
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set_function_module(x as usize, y as usize, dark, size, modules, is_function);
            }
        }
    }
}

fn place_codewords(codewords: &[u8], size: usize, modules: &mut [bool], is_function: &[bool]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut upward = true;

    let mut right = size as isize - 1;
    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for vert in 0..size {
            let y = if upward { size - 1 - vert } else { vert };
            for j in 0..2 {
                let x = (right - j as isize) as usize;
                let idx = y * size + x;
                if !is_function[idx] {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords[bit_idx >> 3];
                        let shift = 7 - (bit_idx & 7);
                        ((byte >> shift) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

fn apply_mask(mask: u8, size: usize, modules: &mut [bool], is_function: &[bool]) {
    for r in 0..size {
        for c in 0..size {
            let idx = r * size + c;
            if is_function[idx] {
                continue;
            }
            let invert = match mask {
                0 => (r + c).is_multiple_of(2),
                1 => r.is_multiple_of(2),
                2 => c.is_multiple_of(3),
                3 => (r + c).is_multiple_of(3),
                4 => (r / 2 + c / 3).is_multiple_of(2),
                5 => (r * c) % 2 + (r * c) % 3 == 0,
                6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
                7 => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
                _ => false,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn draw_format_bits(ecc: QrEccLevel, mask: u8, size: usize, modules: &mut [bool]) {
    let data = (ecc.format_bits() << 3) | (mask as u16);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537);
    }
    let bits = ((data << 10) | (rem & 0x03FF)) ^ 0x5412;

    let bit = |i: usize| -> bool { ((bits >> i) & 1) != 0 };

    // Copy 1: around top-left finder
    for i in 0..=5 {
        modules[i * size + 8] = bit(i);
    }
    modules[7 * size + 8] = bit(6);
    modules[8 * size + 8] = bit(7);
    modules[8 * size + 7] = bit(8);
    for i in 9..15 {
        let col = 14 - i;
        modules[8 * size + col] = bit(i);
    }

    // Copy 2: top-right horizontal (bits 0..=7) and bottom-left vertical (bits 8..=14)
    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = bit(i);
    }
    for i in 8..15 {
        let row = size - 15 + i;
        modules[row * size + 8] = bit(i);
    }
    // Ensure fixed dark module stays dark
    modules[(size - 8) * size + 8] = true;
}

fn compute_penalty_score(size: usize, modules: &[bool]) -> u32 {
    let mut penalty = 0u32;

    // Rule 1: runs of 5+ identical modules in rows and columns
    for y in 0..size {
        let mut run_color = modules[y * size];
        let mut run_len = 1usize;
        for x in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
                if run_len == 5 {
                    penalty += 3;
                } else if run_len > 5 {
                    penalty += 1;
                }
            } else {
                run_color = c;
                run_len = 1;
            }
        }
    }
    for x in 0..size {
        let mut run_color = modules[x];
        let mut run_len = 1usize;
        for y in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
                if run_len == 5 {
                    penalty += 3;
                } else if run_len > 5 {
                    penalty += 1;
                }
            } else {
                run_color = c;
                run_len = 1;
            }
        }
    }

    // Rule 2: 2x2 blocks of identical color
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                penalty += 3;
            }
        }
    }

    // Rule 3: 1:1:3:1:1 finder-like patterns preceded or followed by 4 light modules
    const FINDER_PREFIX: u16 = 0b000_0101_1101;
    const FINDER_SUFFIX: u16 = 0b101_1101_0000;
    for y in 0..size {
        let mut bits = 0u16;
        for x in 0..size {
            bits = ((bits << 1) & 0x7FF) | (modules[y * size + x] as u16);
            if x >= 10 && (bits == FINDER_PREFIX || bits == FINDER_SUFFIX) {
                penalty += 40;
            }
        }
    }
    for x in 0..size {
        let mut bits = 0u16;
        for y in 0..size {
            bits = ((bits << 1) & 0x7FF) | (modules[y * size + x] as u16);
            if y >= 10 && (bits == FINDER_PREFIX || bits == FINDER_SUFFIX) {
                penalty += 40;
            }
        }
    }

    // Rule 4: balance of dark vs light modules
    let dark_count = modules.iter().filter(|&&m| m).count() as u32;
    let total = (size * size) as u32;
    let k = (dark_count * 20).abs_diff(total * 10) / total;
    penalty += k * 10;

    penalty
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qr_short_and_long_share_links() {
        // Short link -> Version 2-M or 3-M
        let short = "ss://YWVzLTI1Ni1nY206cGFzc0BleGFtcGxlLmNvbTo4Mzg4#HK-01";
        let m_short = encode_qr(short).expect("encode short ss link");
        assert!(m_short.version >= 1 && m_short.version <= 6);
        assert_eq!(m_short.ecc, QrEccLevel::Medium);
        assert_eq!(m_short.size, 17 + 4 * m_short.version as usize);

        // Medium VLESS Reality link (~240 bytes) -> Version 10+ (16-bit byte count boundary)
        let vless = "vless://550e8400-e29b-41d4-a716-446655440000@jp-tokyo-edge.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg&sid=0123456789abcdef&type=tcp&headerType=none#Tokyo-Reality-01".to_string();
        let m_vless = encode_qr(&vless).expect("encode vless link");
        assert!(m_vless.version >= 10 && m_vless.version <= 15);
        assert_eq!(m_vless.ecc, QrEccLevel::Medium);

        // Large VMess/WireGuard link (~620 bytes) -> Version 19/20-M
        let large_620 = format!("vmess://{}", "A".repeat(612));
        assert_eq!(large_620.len(), 620);
        let m_620 = encode_qr(&large_620).expect("encode 620-byte link");
        assert!(m_620.version <= 20);
        assert_eq!(m_620.ecc, QrEccLevel::Medium);

        // 780-byte and 840-byte links -> fall back to ECC Level L (Versions 19 & 20) cleanly
        let large_780 = format!("vless://{}", "B".repeat(772));
        let m_780 = encode_qr(&large_780).expect("encode 780-byte link");
        assert_eq!(m_780.version, 19);
        assert_eq!(m_780.ecc, QrEccLevel::Low);

        let large_840 = format!("vless://{}", "C".repeat(832));
        let m_840 = encode_qr(&large_840).expect("encode 840-byte link");
        assert_eq!(m_840.version, 20);
        assert_eq!(m_840.ecc, QrEccLevel::Low);

        // Empty and oversize edge cases
        assert!(encode_qr("").is_err());
        assert!(encode_qr(&"X".repeat(900)).is_err());
    }

    #[test]
    fn test_svg_output_structure_and_gpui_transparency() {
        let svg_bytes = encode_qr_svg("trojan://secret@1.2.3.4:443#Node", "#111827", "#ffffff")
            .expect("svg bytes");
        let svg_str = std::str::from_utf8(&svg_bytes).expect("utf8 svg");
        assert!(svg_str.starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 "#));
        assert!(svg_str.ends_with("</svg>"));
        assert!(svg_str.contains(r##"fill="#111827""##));
        assert!(svg_str.contains(r##"style="background-color:#ffffff""##));
        // Must NOT contain an opaque background <rect> in GPUI mode so alpha-mask Icon::data works!
        assert!(!svg_str.contains("<rect"));
    }
}
