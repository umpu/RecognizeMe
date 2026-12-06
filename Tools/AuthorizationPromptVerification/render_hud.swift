// SPDX-License-Identifier: GPL-3.0-only
//
//  render_hud.swift
//  RecognizeMe
//
//  Offscreen renderer for `AuthorizationPromptHUDView`: draws the three supported states side by
//  side onto a light background and writes a PNG, so the HUD can be inspected without building
//  and launching the whole app.
//

import AppKit

@main
struct AuthorizationPromptHUDRenderer {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)

        let outputPath = CommandLine.arguments.count > 1
            ? CommandLine.arguments[1]
            : "hud-render.png"

        let states: [(String, AuthorizationPromptHUDView.Status)] = [
            ("scanning", .scanning),
            ("success", .success),
            ("failure", .failure),
        ]

        let pointSize = AuthorizationPromptHUDView.size
        let scale: CGFloat = 3
        let padding: CGFloat = 16
        let gap: CGFloat = 12
        let cell = NSSize(width: pointSize.width * scale, height: pointSize.height * scale)
        let canvasSize = NSSize(
            width: padding * 2 + cell.width * CGFloat(states.count) + gap * CGFloat(states.count - 1),
            height: padding * 2 + cell.height
        )

        let canvas = NSImage(size: canvasSize)
        canvas.lockFocus()
        NSColor(white: 0.90, alpha: 1.0).setFill()
        NSRect(origin: .zero, size: canvasSize).fill()

        for (index, state) in states.enumerated() {
            let view = AuthorizationPromptHUDView(frame: NSRect(origin: .zero, size: pointSize))
            view.apply(state.1)

            let cellImage = NSImage(size: pointSize)
            cellImage.lockFocus()
            view.draw(view.bounds)
            cellImage.unlockFocus()

            let origin = NSPoint(
                x: padding + CGFloat(index) * (cell.width + gap),
                y: padding
            )
            cellImage.draw(
                in: NSRect(origin: origin, size: cell),
                from: .zero,
                operation: .sourceOver,
                fraction: 1.0
            )
            print("rendered state \(state.0)")
        }

        canvas.unlockFocus()

        guard let tiff = canvas.tiffRepresentation,
              let rep = NSBitmapImageRep(data: tiff),
              let png = rep.representation(using: .png, properties: [:]) else {
            FileHandle.standardError.write(Data("failed to encode PNG\n".utf8))
            exit(1)
        }

        do {
            try png.write(to: URL(fileURLWithPath: outputPath))
            print("wrote \(outputPath)")
        } catch {
            FileHandle.standardError.write(Data("failed to write \(outputPath): \(error)\n".utf8))
            exit(1)
        }
    }
}
