// SPDX-License-Identifier: GPL-3.0-only
//
//  render_app_icon.swift
//  RecognizeMe
//
//  Renders the Icon Composer source (RecognizeMe/RecognizeMe.icon) into a classic macOS
//  AppIcon.appiconset, because Xcode 26.3 does not process `.icon` bundles. The composition mirrors
//  icon.json: the ring at 85% scale, centred, on a transparent canvas.
//
//  Usage:
//    xcrun swiftc -swift-version 6 -parse-as-library \
//        Tools/Backport/render_app_icon.swift -o /tmp/render_app_icon
//    /tmp/render_app_icon RecognizeMe/RecognizeMe.icon/Assets/circular-face-black.svg \
//        RecognizeMe/Assets.xcassets/RecognizeMe.appiconset
//

import AppKit
import Foundation

@main
struct RenderAppIcon {
    static let scale = 0.85
    static let canvas = 1024.0

    static func main() {
        let arguments = CommandLine.arguments
        guard arguments.count >= 3 else {
            print("usage: render_app_icon <source.svg> <output.appiconset>")
            exit(2)
        }
        let sourceURL = URL(fileURLWithPath: arguments[1])
        let outputDirectory = URL(fileURLWithPath: arguments[2], isDirectory: true)
        try? FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)

        guard let image = NSImage(contentsOf: sourceURL) else {
            print("failed to load \(sourceURL.path)")
            exit(1)
        }

        let slots: [(filename: String, side: Int)] = [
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

        for (filename, side) in slots {
            guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil,
                                             pixelsWide: side, pixelsHigh: side,
                                             bitsPerSample: 8, samplesPerPixel: 4,
                                             hasAlpha: true, isPlanar: false,
                                             colorSpaceName: .deviceRGB,
                                             bytesPerRow: 0, bitsPerPixel: 0) else {
                print("failed to allocate bitmap for \(side)px")
                exit(1)
            }
            rep.size = NSSize(width: side, height: side)

            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
            NSGraphicsContext.current?.imageInterpolation = .high
            NSColor.clear.setFill()
            NSRect(x: 0, y: 0, width: side, height: side).fill()

            let inset = Double(side) * (1.0 - scale) / 2.0
            image.draw(in: NSRect(x: inset, y: inset, width: Double(side) - 2 * inset, height: Double(side) - 2 * inset),
                       from: .zero, operation: .sourceOver, fraction: 1.0)
            NSGraphicsContext.restoreGraphicsState()

            guard let png = rep.representation(using: .png, properties: [:]) else {
                print("failed to encode \(filename)")
                exit(1)
            }
            try! png.write(to: outputDirectory.appendingPathComponent(filename))
            print("wrote \(filename) (\(side)x\(side))")
        }
    }
}
