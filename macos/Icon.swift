// Draw the artwork at each macOS icon size. Coordinates use a 1024-unit
// canvas with the origin at top left, including the transparent outer padding.
import AppKit

func rgb(_ hex: Int, _ alpha: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat(hex >> 16) / 255,
            green: CGFloat((hex >> 8) & 255) / 255,
            blue: CGFloat(hex & 255) / 255, alpha: alpha)
}

let space = CGColorSpace(name: CGColorSpace.sRGB)!

func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x, y: y) }

func background() -> CGPath {
    let p = CGMutablePath()
    p.move(to: point(374, 100))
    for i in 0..<4 {
        let rotation = CGAffineTransform(translationX: 512, y: 512)
            .rotated(by: CGFloat(i) * .pi / 2).translatedBy(x: -512, y: -512)
        func corner(_ x: CGFloat, _ y: CGFloat) -> CGPoint { point(x, y).applying(rotation) }
        p.addLine(to: corner(650, 100))
        p.addCurve(to: corner(833, 124), control1: corner(751, 100), control2: corner(790, 100))
        p.addCurve(to: corner(900, 191), control1: corner(860, 139), control2: corner(885, 164))
        p.addCurve(to: corner(924, 374), control1: corner(924, 234), control2: corner(924, 273))
    }
    p.closeSubpath()
    return p
}

// A diamond with tangent rounded corners, optionally extruded downwards.
func tile(_ y: CGFloat, _ depth: CGFloat = 0) -> CGPath {
    let p = CGMutablePath()
    p.move(to: point(482, y - 152))
    p.addQuadCurve(to: point(542, y - 152), control: point(512, y - 168))
    p.addLine(to: point(788, y - 20))
    p.addQuadCurve(to: point(806, y), control: point(806, y - 10))
    p.addLine(to: point(806, y + depth))
    p.addQuadCurve(to: point(788, y + depth + 20), control: point(806, y + depth + 10))
    p.addLine(to: point(542, y + depth + 152))
    p.addQuadCurve(to: point(482, y + depth + 152), control: point(512, y + depth + 168))
    p.addLine(to: point(236, y + depth + 20))
    p.addQuadCurve(to: point(218, y + depth), control: point(218, y + depth + 10))
    p.addLine(to: point(218, y))
    p.addQuadCurve(to: point(236, y - 20), control: point(218, y - 10))
    p.closeSubpath()
    return p
}

struct Artwork {
    let ctx: CGContext
    let scale: CGFloat

    func fill(_ path: CGPath, _ color: CGColor, shadow: CGFloat, drop: CGFloat) {
        ctx.saveGState()
        ctx.setShadow(offset: CGSize(width: 0, height: -drop * scale), blur: shadow * scale,
                      color: rgb(0x002a26, 0.44))
        ctx.addPath(path)
        ctx.setFillColor(color)
        ctx.fillPath()
        ctx.restoreGState()
    }

    func shade(_ path: CGPath, _ colors: [CGColor], _ start: CGPoint, _ end: CGPoint,
               stops: [CGFloat]? = nil) {
        ctx.saveGState()
        ctx.addPath(path)
        ctx.clip()
        let gradient = CGGradient(colorsSpace: space, colors: colors as CFArray, locations: stops)!
        ctx.drawLinearGradient(gradient, start: start, end: end,
                               options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
        ctx.restoreGState()
    }

    func rim(_ path: CGPath, _ color: CGColor, width: CGFloat) {
        ctx.addPath(path)
        ctx.setLineWidth(width)
        ctx.setStrokeColor(color)
        ctx.strokePath()
    }

    func draw() {
        let plate = background()
        fill(plate, rgb(0x013c39), shadow: 18, drop: 11)
        shade(plate, [rgb(0x32d8b9), rgb(0x059783), rgb(0x005f53), rgb(0x003f3a)],
              point(340, 80), point(685, 937))
        ctx.addPath(plate)
        ctx.clip()
        rim(plate, rgb(0xffffff, 0.32), width: 7)

        let lower = tile(590, 54)
        fill(lower, rgb(0x075b4b), shadow: 44, drop: 29)
        shade(lower, [rgb(0x77e7c7), rgb(0x44cdae), rgb(0x65e6bf), rgb(0x36b999), rgb(0x159982)],
              point(218, 0), point(806, 0), stops: [0, 0.44, 0.49, 0.55, 1])
        let lowerFace = tile(590)
        shade(lowerFace, [rgb(0xc9ffe3), rgb(0x88fcd2), rgb(0x52edc7)],
              point(258, 548), point(765, 690))
        rim(lowerFace, rgb(0xe5fff1, 0.6), width: 3)

        let upper = tile(390, 54)
        fill(upper, rgb(0x025b51), shadow: 37, drop: 30)
        shade(upper, [rgb(0xe6ffed), rgb(0xc2e8da), rgb(0xd9faee), rgb(0x86bfae), rgb(0x78b4a6)],
              point(218, 0), point(806, 0), stops: [0, 0.44, 0.49, 0.55, 1])
        let face = tile(390)
        shade(face, [rgb(0xfffff6), rgb(0xf1fff9), rgb(0xc6ffe3), rgb(0xa4f4d3)],
              point(218, 0), point(806, 0), stops: [0, 0.499, 0.501, 1])
        rim(face, rgb(0xffffff, 0.82), width: 3)

        // A single split compares the two halves even at Finder sidebar size.
        let seam: CGFloat = scale <= 0.032 ? 29 : 18
        ctx.addPath(upper)
        ctx.clip()
        let cut = CGPath(rect: CGRect(x: 512 - seam / 2, y: 216, width: seam, height: 400), transform: nil)
        shade(cut, [rgb(0x098e79), rgb(0x036655), rgb(0x054539), rgb(0x0b6d59)],
              point(512, 232), point(512, 604), stops: [0, 0.82, 0.88, 1])
    }
}

func render(_ pixels: Int) throws -> Data {
    let ctx = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8,
                        bytesPerRow: 0, space: space,
                        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let scale = CGFloat(pixels) / 1024
    ctx.translateBy(x: 0, y: CGFloat(pixels))
    ctx.scaleBy(x: scale, y: -scale)
    Artwork(ctx: ctx, scale: scale).draw()
    let bitmap = NSBitmapImageRep(cgImage: ctx.makeImage()!)
    return bitmap.representation(using: .png, properties: [:])!
}

let destination = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
for size in [16, 32, 128, 256, 512] {
    for density in [1, 2] {
        let name = "icon_\(size)x\(size)\(density == 2 ? "@2x" : "").png"
        try render(size * density).write(to: destination.appendingPathComponent(name))
    }
}
