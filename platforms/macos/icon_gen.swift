#!/usr/bin/env swift
//
// CoreFlow macOS AppIcon Generator (`platforms/macos/icon_gen.swift`)
//
// Renders all 10 required `.iconset` PNG resolutions with explicit pixel dimensions
// (`NSBitmapImageRep(pixelsWide:pixelsHigh:)`) so Retina 2x host displays never double scale,
// writes `platforms/macos/icon-1024.png`, and compiles `platforms/macos/AppIcon.icns` via `iconutil`.
//
// Usage:
//   swift platforms/macos/icon_gen.swift
// (Note: On macOS CommandLineTools 16.x where SwiftBridging modulemaps overlap, pass
//  `-Xcc -ivfsoverlay -Xcc <vfs.json>` hiding `/Library/Developer/CommandLineTools/usr/include/swift/module.modulemap`.)
//

import AppKit
import CoreGraphics
import Foundation

// MARK: - Color Helpers (sRGB)

let srgbSpace = CGColorSpace(name: CGColorSpace.sRGB)!

func srgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    CGColor(colorSpace: srgbSpace, components: [r / 255.0, g / 255.0, b / 255.0, a])!
}

func srgbHex(_ hex: UInt32, alpha: CGFloat = 1.0) -> CGColor {
    let r = CGFloat((hex >> 16) & 0xFF)
    let g = CGFloat((hex >> 8) & 0xFF)
    let b = CGFloat(hex & 0xFF)
    return srgb(r, g, b, alpha)
}

// Convert top-down SVG coordinates (0,0 = top-left, 1024,1024 = bottom-right)
// into bottom-up CoreGraphics canvas coordinates (0,0 = bottom-left).
func cgPt(_ svgX: CGFloat, _ svgY: CGFloat) -> CGPoint {
    CGPoint(x: svgX, y: 1024.0 - svgY)
}

// Convert (s, p) flow-axis coordinates centered at (512, 512) into top-down SVG (x, y).
// Flow axis theta = -16 deg in screen SVG coords so the twin split-streams enter cleanly
// in the Bottom-Left quadrant and exit cleanly into the Top-Right quadrant!
let flowAngleRad: CGFloat = -16.0 * CGFloat.pi / 180.0
let flowUx: CGFloat = cos(flowAngleRad)                 // +0.9612617
let flowUy: CGFloat = sin(flowAngleRad)                 // -0.2756374
let flowNx: CGFloat = cos(flowAngleRad - CGFloat.pi/2)  // -0.2756374
let flowNy: CGFloat = sin(flowAngleRad - CGFloat.pi/2)  // -0.9612617

func flowToSvg(_ s: CGFloat, _ p: CGFloat) -> (CGFloat, CGFloat) {
    let x = 512.0 + s * flowUx + p * flowNx
    let y = 512.0 + s * flowUy + p * flowNy
    return (x, y)
}

func flowToCg(_ s: CGFloat, _ p: CGFloat) -> CGPoint {
    let (x, y) = flowToSvg(s, p)
    return cgPt(x, y)
}

// MARK: - Apple HIG Continuous-Curvature Squircle (824x824 at (100,100)..(924,924))

/// Smooth continuous-curvature squircle combining flat straight middle edges with
/// C2-smooth superellipse corners matching Apple macOS Sequoia icon mask (cornerRadius = 185.4).
func buildAppleSquirclePath(
    rectMin: CGFloat = 100.0,
    rectSize: CGFloat = 824.0,
    radius R: CGFloat = 185.4
) -> CGPath {
    let x0 = rectMin
    let y0 = rectMin
    let x1 = rectMin + rectSize
    let y1 = rectMin + rectSize

    // Exact Figma / Apple cornerSmoothing = 0.6 normalized offsets from each corner (R = 185.4):
    // p = 1.52866483 * R = 283.41 (straight-line shoulder start)
    // cp1 = (1.08849296 * R, 0.0)
    // cp2 = (0.86840694 * R, 0.06549600 * R)
    // arcStart = (0.63149379 * R, 0.16905956 * R)  [angle 27 deg on corner circle]
    // arcEnd   = (0.16905956 * R, 0.63149379 * R)  [angle 63 deg on corner circle]
    let p = 1.52866483 * R
    let c1 = 1.08849296 * R
    let c2x = 0.86840694 * R
    let c2y = 0.06549600 * R

    //Wait: verify circle center at (R, R):
    // At 27 deg from vertical: dx = R*sin(27) = 0.4539905*R => from corner: R - dx = 0.5460095*R,
    // dy = R*cos(27) = 0.8910065*R => from corner: R - dy = 0.1089935*R!
    // Let's double check with exact Figma/iOS smoothing=0.6 coefficients:
    // p = 1.281940 * R, cp1 = (0.83615 * R, 0), cp2 = (0.67455 * R, 0.04688 * R),
    // join = (0.5460095 * R, 0.1089935 * R), central circular arc = 36 deg (27 deg .. 63 deg)!
    let pOff = 1.281940 * R
    let s1 = 0.836150 * R
    let s2x = 0.674550 * R
    let s2y = 0.046880 * R
    let jx = 0.5460095 * R
    let jy = 0.1089935 * R

    let beta = 27.0 * CGFloat.pi / 180.0
    let sinB = sin(beta)
    let cosB = cos(beta)
    let gamma = 36.0 * CGFloat.pi / 180.0
    let arcK = (4.0 / 3.0) * tan(gamma / 4.0) * R
    _ = (p, c1, c2x, c2y)

    let path = CGMutablePath()
    path.move(to: cgPt(x0 + pOff, y0))

    // 1. Top-Right Corner (x1, y0)
    path.addLine(to: cgPt(x1 - pOff, y0))
    path.addCurve(
        to: cgPt(x1 - jx, y0 + jy),
        control1: cgPt(x1 - s1, y0),
        control2: cgPt(x1 - s2x, y0 + s2y)
    )
    path.addCurve(
        to: cgPt(x1 - jy, y0 + jx),
        control1: cgPt(x1 - jx + arcK * cosB, y0 + jy + arcK * sinB),
        control2: cgPt(x1 - jy - arcK * sinB, y0 + jx - arcK * cosB)
    )
    path.addCurve(
        to: cgPt(x1, y0 + pOff),
        control1: cgPt(x1 - s2y, y0 + s2x),
        control2: cgPt(x1, y0 + s1)
    )

    // 2. Bottom-Right Corner (x1, y1)
    path.addLine(to: cgPt(x1, y1 - pOff))
    path.addCurve(
        to: cgPt(x1 - jy, y1 - jx),
        control1: cgPt(x1, y1 - s1),
        control2: cgPt(x1 - s2y, y1 - s2x)
    )
    path.addCurve(
        to: cgPt(x1 - jx, y1 - jy),
        control1: cgPt(x1 - jy - arcK * sinB, y1 - jx + arcK * cosB),
        control2: cgPt(x1 - jx + arcK * cosB, y1 - jy - arcK * sinB)
    )
    path.addCurve(
        to: cgPt(x1 - pOff, y1),
        control1: cgPt(x1 - s2x, y1 - s2y),
        control2: cgPt(x1 - s1, y1)
    )

    // 3. Bottom-Left Corner (x0, y1)
    path.addLine(to: cgPt(x0 + pOff, y1))
    path.addCurve(
        to: cgPt(x0 + jx, y1 - jy),
        control1: cgPt(x0 + s1, y1),
        control2: cgPt(x0 + s2x, y1 - s2y)
    )
    path.addCurve(
        to: cgPt(x0 + jy, y1 - jx),
        control1: cgPt(x0 + jx - arcK * cosB, y1 - jy - arcK * sinB),
        control2: cgPt(x0 + jy + arcK * sinB, y1 - jx + arcK * cosB)
    )
    path.addCurve(
        to: cgPt(x0, y1 - pOff),
        control1: cgPt(x0 + s2y, y1 - s2x),
        control2: cgPt(x0, y1 - s1)
    )

    // 4. Top-Left Corner (x0, y0)
    path.addLine(to: cgPt(x0, y0 + pOff))
    path.addCurve(
        to: cgPt(x0 + jy, y0 + jx),
        control1: cgPt(x0, y0 + s1),
        control2: cgPt(x0 + s2y, y0 + s2x)
    )
    path.addCurve(
        to: cgPt(x0 + jx, y0 + jy),
        control1: cgPt(x0 + jy + arcK * sinB, y0 + jx - arcK * cosB),
        control2: cgPt(x0 + jx - arcK * cosB, y0 + jy + arcK * sinB)
    )
    path.addCurve(
        to: cgPt(x0 + pOff, y0),
        control1: cgPt(x0 + s2x, y0 + s2y),
        control2: cgPt(x0 + s1, y0)
    )

    path.closeSubpath()
    return path
}

// MARK: - Concentric Core + Split-Stream Waveguide Geometry

func buildConcentricRoutePath(isPrimary: Bool) -> CGPath {
    let rOrb: CGFloat = 166.0
    let sExt: CGFloat = 198.0
    let phiStartDeg: CGFloat = 196.0
    let phiJoinDeg: CGFloat = 90.0
    let steps = 64

    let path = CGMutablePath()
    if isPrimary {
        let a0 = phiStartDeg * CGFloat.pi / 180.0
        let a1 = phiJoinDeg * CGFloat.pi / 180.0
        for i in 0...steps {
            let t = CGFloat(i) / CGFloat(steps)
            let a = a0 + (a1 - a0) * t
            let pt = flowToCg(rOrb * cos(a), rOrb * sin(a))
            if i == 0 {
                path.move(to: pt)
            } else {
                path.addLine(to: pt)
            }
        }
        path.addLine(to: flowToCg(sExt, rOrb))
    } else {
        path.move(to: flowToCg(-sExt, -rOrb))
        path.addLine(to: flowToCg(0.0, -rOrb))
        let a0 = -90.0 * CGFloat.pi / 180.0
        let a1 = 16.0 * CGFloat.pi / 180.0
        for i in 1...steps {
            let t = CGFloat(i) / CGFloat(steps)
            let a = a0 + (a1 - a0) * t
            path.addLine(to: flowToCg(rOrb * cos(a), rOrb * sin(a)))
        }
    }
    return path
}

func buildOrbitalRingArc(radius R: CGFloat, phiStartDeg: CGFloat, phiEndDeg: CGFloat) -> CGPath {
    let path = CGMutablePath()
    let steps = 48
    let a0 = phiStartDeg * CGFloat.pi / 180.0
    let a1 = phiEndDeg * CGFloat.pi / 180.0
    for i in 0...steps {
        let t = CGFloat(i) / CGFloat(steps)
        let a = a0 + (a1 - a0) * t
        let pt = flowToCg(R * cos(a), rOrbOrRing(R, a))
        if i == 0 {
            path.move(to: pt)
        } else {
            path.addLine(to: pt)
        }
    }
    return path
}

func rOrbOrRing(_ R: CGFloat, _ a: CGFloat) -> CGFloat {
    R * sin(a)
}

// MARK: - Icon Renderer

func renderIcon(pxSize: Int) -> Data {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pxSize,
        pixelsHigh: pxSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    rep.size = NSSize(width: pxSize, height: pxSize)

    guard let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
        fatalError("Failed to create NSGraphicsContext")
    }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = nsCtx
    let ctx = nsCtx.cgContext

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    ctx.clear(CGRect(x: 0, y: 0, width: pxSize, height: pxSize))

    let scale = CGFloat(pxSize) / 1024.0
    let smallBoost: CGFloat = pxSize <= 16 ? 1.18 : (pxSize <= 32 ? 1.08 : 1.0)

    ctx.saveGState()
    ctx.scaleBy(x: scale, y: scale)

    let squircle = buildAppleSquirclePath(rectMin: 100.0, rectSize: 824.0, radius: 185.4)

    // 1. Soft neutral Apple HIG drop shadow (offset (0, -12) in CG coords, blur 28px, black 28%)
    ctx.saveGState()
    ctx.setShadow(
        offset: CGSize(width: 0, height: -12.0 * scale),
        blur: 28.0 * scale,
        color: srgb(0, 0, 0, 0.28)
    )
    ctx.addPath(squircle)
    ctx.setFillColor(srgbHex(0x0B0E14))
    ctx.fillPath()
    ctx.restoreGState()

    // 2. Squircle clipped interior surface
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    // Deep anodized graphite-slate vertical gradient (#11161F top -> #0B0E14 bottom)
    let bgGrad = CGGradient(
        colorsSpace: srgbSpace,
        colors: [srgbHex(0x11161F), srgbHex(0x0B0E14)] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawLinearGradient(
        bgGrad,
        start: cgPt(512, 100),
        end: cgPt(512, 924),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )

    // Restrained upper-center anodized slate catchlight
    let sheenGrad = CGGradient(
        colorsSpace: srgbSpace,
        colors: [srgb(56, 189, 248, 0.05), srgb(56, 189, 248, 0.0)] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawRadialGradient(
        sheenGrad,
        startCenter: cgPt(512, 230),
        startRadius: 0,
        endCenter: cgPt(512, 230),
        endRadius: 480,
        options: []
    )

    // Subtle recessed instrument coordinate ring at high resolutions
    if pxSize >= 64 {
        ctx.saveGState()
        let dialRect = CGRect(x: 512 - 330, y: 512 - 330, width: 660, height: 660)
        ctx.setStrokeColor(srgb(255, 255, 255, 0.032))
        ctx.setLineWidth(2.0)
        ctx.strokeEllipse(in: dialRect)
        ctx.restoreGState()
    }

    // 3. Precision Concentric Outer Ring Arcs (R = 258, framing Top-Left & Bottom-Right)
    let ringRadius: CGFloat = 258.0
    let ringWidth: CGFloat = 26.0 * smallBoost
    let nwRing = buildOrbitalRingArc(radius: ringRadius, phiStartDeg: 94.0, phiEndDeg: 180.0)
    let seRing = buildOrbitalRingArc(radius: ringRadius, phiStartDeg: -86.0, phiEndDeg: 0.0)

    for ringArc in [nwRing, seRing] {
        ctx.saveGState()
        ctx.addPath(ringArc)
        ctx.setLineWidth(ringWidth)
        ctx.setLineCap(.round)
        ctx.setLineJoin(.round)
        ctx.replacePathWithStrokedPath()
        ctx.clip()

        let ringGrad = CGGradient(
            colorsSpace: srgbSpace,
            colors: [srgb(148, 163, 184, 0.44), srgb(100, 116, 139, 0.24)] as CFArray,
            locations: [0.0, 1.0]
        )!
        ctx.drawLinearGradient(
            ringGrad,
            start: cgPt(254, 254),
            end: cgPt(770, 770),
            options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
        )
        ctx.restoreGState()
    }

    // 4. Secondary Bypass / Split-Tunnel Route Arc (Crisp Silver-Ice #E2E8F0 at 82% opacity)
    let secondaryPath = buildConcentricRoutePath(isPrimary: false)
    let secondaryStrokeWidth: CGFloat = 48.0 * smallBoost
    ctx.saveGState()
    ctx.addPath(secondaryPath)
    ctx.setLineWidth(secondaryStrokeWidth)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.replacePathWithStrokedPath()
    ctx.clip()

    let silverGrad = CGGradient(
        colorsSpace: srgbSpace,
        colors: [srgbHex(0xCBD5E1, alpha: 0.76), srgbHex(0xE2E8F0, alpha: 0.86)] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawLinearGradient(
        silverGrad,
        start: cgPt(368, 726),
        end: cgPt(653, 424),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )
    ctx.restoreGState()

    // 5. Primary Multi-Hop Tunnel Route Arc (Electric Ocean-Cyan #38BDF8 -> Cobalt #2563EB)
    let primaryPath = buildConcentricRoutePath(isPrimary: true)
    let primaryStrokeWidth: CGFloat = 56.0 * smallBoost

    if pxSize >= 64 {
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -4.0 * scale),
            blur: 14.0 * scale,
            color: srgb(0, 0, 0, 0.34)
        )
        ctx.addPath(primaryPath)
        ctx.setLineWidth(primaryStrokeWidth)
        ctx.setLineCap(.round)
        ctx.setStrokeColor(srgbHex(0x2563EB))
        ctx.strokePath()
        ctx.restoreGState()
    }

    ctx.saveGState()
    ctx.addPath(primaryPath)
    ctx.setLineWidth(primaryStrokeWidth)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.replacePathWithStrokedPath()
    ctx.clip()

    let cyanCobaltGrad = CGGradient(
        colorsSpace: srgbSpace,
        colors: [srgbHex(0x2563EB), srgbHex(0x0EA5E9), srgbHex(0x38BDF8)] as CFArray,
        locations: [0.0, 0.48, 1.0]
    )!
    ctx.drawLinearGradient(
        cyanCobaltGrad,
        start: cgPt(371, 600),
        end: cgPt(657, 298),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )
    ctx.restoreGState()

    // 6. Luminous Central Core Node (#F8FAFC solid inner dot + subtle #38BDF8 cyan rim)
    let coreCenter = cgPt(512, 512)
    let coreOuterRimRadius: CGFloat = 66.0 * (pxSize <= 16 ? 1.10 : 1.0)
    let coreDotRadius: CGFloat = 50.0 * (pxSize <= 16 ? 1.12 : 1.0)

    ctx.saveGState()
    let rimRect = CGRect(
        x: coreCenter.x - coreOuterRimRadius,
        y: coreCenter.y - coreOuterRimRadius,
        width: coreOuterRimRadius * 2.0,
        height: coreOuterRimRadius * 2.0
    )
    ctx.setFillColor(srgbHex(0x38BDF8, alpha: 0.20))
    ctx.fillEllipse(in: rimRect)
    ctx.setStrokeColor(srgbHex(0x38BDF8, alpha: 0.74))
    ctx.setLineWidth(8.0 * smallBoost)
    ctx.strokeEllipse(in: rimRect)
    ctx.restoreGState()

    ctx.saveGState()
    if pxSize >= 64 {
        ctx.setShadow(
            offset: CGSize(width: 0, height: -2.0 * scale),
            blur: 8.0 * scale,
            color: srgb(0, 0, 0, 0.30)
        )
    }
    let dotRect = CGRect(
        x: coreCenter.x - coreDotRadius,
        y: coreCenter.y - coreDotRadius,
        width: coreDotRadius * 2.0,
        height: coreDotRadius * 2.0
    )
    ctx.setFillColor(srgbHex(0xF8FAFC))
    ctx.fillEllipse(in: dotRect)
    ctx.restoreGState()

    // 7. Crisp 1.5px inner rim highlight along squircle top edge (rgba(255,255,255,0.12))
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.setLineWidth(3.0)
    ctx.replacePathWithStrokedPath()
    ctx.clip()

    let rimHighlightGrad = CGGradient(
        colorsSpace: srgbSpace,
        colors: [srgb(255, 255, 255, 0.12), srgb(255, 255, 255, 0.04), srgb(255, 255, 255, 0.015)] as CFArray,
        locations: [0.0, 0.35, 1.0]
    )!
    ctx.drawLinearGradient(
        rimHighlightGrad,
        start: cgPt(512, 100),
        end: cgPt(512, 924),
        options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
    )
    ctx.restoreGState()

    ctx.restoreGState() // end squircle clip
    ctx.restoreGState() // end scale

    NSGraphicsContext.restoreGraphicsState()

    guard let pngData = rep.representation(using: .png, properties: [:]) else {
        fatalError("Failed to encode PNG for size \(pxSize)")
    }
    return pngData
}

// MARK: - Main Entrypoint

let scriptURL = URL(fileURLWithPath: #filePath).standardizedFileURL
let macosDir = scriptURL.deletingLastPathComponent()
let fm = FileManager.default

let tempIconset = fm.temporaryDirectory.appendingPathComponent("CoreFlow-\(UUID().uuidString).iconset")
try fm.createDirectory(at: tempIconset, withIntermediateDirectories: true)
defer {
    try? fm.removeItem(at: tempIconset)
}

let iconSpecs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

var pngCache: [Int: Data] = [:]
for (filename, px) in iconSpecs {
    let data: Data
    if let cached = pngCache[px] {
        data = cached
    } else {
        let rendered = renderIcon(pxSize: px)
        pngCache[px] = rendered
        data = rendered
    }
    try data.write(to: tempIconset.appendingPathComponent(filename))
}

let icon1024URL = macosDir.appendingPathComponent("icon-1024.png")
try pngCache[1024]!.write(to: icon1024URL)

let icnsURL = macosDir.appendingPathComponent("AppIcon.icns")
let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", tempIconset.path, "-o", icnsURL.path]
try proc.run()
proc.waitUntilExit()

if proc.terminationStatus != 0 {
    fputs("error: iconutil failed with status \(proc.terminationStatus)\n", stderr)
    exit(proc.terminationStatus)
}

print("Generated \(icon1024URL.path) and \(icnsURL.path)")
