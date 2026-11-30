import AppKit
import UniformTypeIdentifiers

extension NSImage {
    /// Pin the size and color space for both pixel comparisons and captured artwork.
    func squareBitmap(pixels: Int) -> NSBitmapImageRep? {
        guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels,
            pixelsHigh: pixels, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
            isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: pixels * 4, bitsPerPixel: 32),
            let context = NSGraphicsContext(bitmapImageRep: bitmap) else { return nil }
        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        NSGraphicsContext.current = context
        let rect = NSRect(x: 0, y: 0, width: pixels, height: pixels)
        context.cgContext.clear(rect)
        draw(in: rect)
        return bitmap
    }
}

enum ExecutableArtwork {
    static let generic = NSWorkspace.shared.icon(for: .unixExecutable)
    private static let cache: NSCache<NSString, NSImage> = {
        let cache = NSCache<NSString, NSImage>()
        cache.countLimit = 128
        return cache
    }()

    private static func pixels(_ image: NSImage) -> Data? {
        guard let bitmap = image.squareBitmap(pixels: 64), let bytes = bitmap.bitmapData else { return nil }
        return Data(bytes: bytes, count: bitmap.bytesPerRow * bitmap.pixelsHigh)
    }
    private static let genericPixels = pixels(generic)

    static func resolve(_ native: NSImage?, name: String?) -> NSImage {
        guard let name, !name.isEmpty else { return native ?? generic }
        if let native, native !== generic {
            guard let genericPixels, pixels(native) == genericPixels else { return native }
        }
        let prefix = AuthorizationRequest.display(name, limit: 10)
        let label = prefix.count == 10 ? String(prefix.prefix(9)) + "…" : prefix
        if let cached = cache.object(forKey: label as NSString) { return cached }
        guard let image = render(label) else { return native ?? generic }
        cache.setObject(image, forKey: label as NSString)
        return image
    }

    private static func render(_ label: String) -> NSImage? {
        // Five Monaco characters at 24pt occupy ~76 units of the 128-unit tile.
        let sizes: [CGFloat] = [24, 19.7, 16.7, 14.5, 12.7, 11.3]
        var sizeIndex = max(0, label.count - 5)
        var text = label
        func width(_ value: String) -> CGFloat {
            let size = sizes[sizeIndex]
            let font = NSFont(name: "Monaco", size: size) ?? .monospacedSystemFont(ofSize: size, weight: .regular)
            return (value as NSString).size(withAttributes: [.font: font, .kern: 0.8]).width
        }
        while sizeIndex < sizes.count - 1 && width(text) > 77 { sizeIndex += 1 }
        if width(text) > 77 {
            if text.hasSuffix("…") { text.removeLast() }
            while !text.isEmpty && width(text + "…") > 77 { text.removeLast() }
            text += "…"
        }
        let size = sizes[sizeIndex]
        guard let document = try? XMLDocument(xmlString: Copy.executableSVG, options: []),
              let element = (try? document.nodes(forXPath: "//*[@id='command-name']"))?.first as? XMLElement
        else { return nil }
        element.stringValue = text
        element.attribute(forName: "font-size")?.stringValue = "\(size)"
        element.attribute(forName: "transform")?.stringValue = "translate(0 \(size * 14 / 24))"
        return NSImage(data: document.xmlData)
    }
}
