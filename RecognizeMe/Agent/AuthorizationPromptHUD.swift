// SPDX-License-Identifier: GPL-3.0-only
//
//  AuthorizationPromptHUD.swift
//  RecognizeMe
//
//  A small floating HUD shown while RecognizeMe watches for a face at a macOS authorization
//  dialog on an unlocked desktop. It is intentionally independent of the lock-screen island:
//  the island lives in a dedicated CGS space at `CGShieldingWindowLevel()`, which must never be
//  reused here because the desktop is live and the user is interacting with other windows.
//
//  The HUD is click-through and non-activating: it never steals focus from the dialog that is
//  waiting for the password, so the secure field stays the focused AX element.
//

import AppKit
import QuartzCore

// MARK: - View

@MainActor
final class AuthorizationPromptHUDView: NSView {
    enum Status: Equatable {
        case scanning
        case success
        case failure
    }

    static let size = NSSize(width: 76, height: 76)

    private var status: Status = .scanning

    override var isFlipped: Bool { false }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    func apply(_ newStatus: Status) {
        guard newStatus != status else { return }
        status = newStatus
        needsDisplay = true
    }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        let bounds = self.bounds

        // Rounded translucent slab, matching the dark HUD family used by the lock-screen island.
        let slab = bounds.insetBy(dx: 0.5, dy: 0.5)
        let slabPath = NSBezierPath(roundedRect: slab, xRadius: 22, yRadius: 22)
        NSColor(white: 0.06, alpha: 0.82).setFill()
        slabPath.fill()
        NSColor(white: 1.0, alpha: 0.10).setStroke()
        slabPath.lineWidth = 1
        slabPath.stroke()

        let center = NSPoint(x: bounds.midX, y: bounds.midY)
        let ringRadius: CGFloat = 23
        let ringRect = NSRect(
            x: center.x - ringRadius,
            y: center.y - ringRadius,
            width: ringRadius * 2,
            height: ringRadius * 2
        )

        let accent: NSColor
        let symbolName: String
        switch status {
        case .scanning:
            accent = .controlAccentColor
            symbolName = "faceid"
        case .success:
            accent = .systemGreen
            symbolName = "checkmark"
        case .failure:
            accent = .systemRed
            symbolName = "xmark"
        }

        // Ring: a faint track plus a bright sweep while scanning, a tinted disc once a verdict is known.
        if status == .scanning {
            let track = NSBezierPath(ovalIn: ringRect)
            accent.withAlphaComponent(0.30).setStroke()
            track.lineWidth = 3
            track.stroke()

            let sweep = NSBezierPath()
            sweep.appendArc(
                withCenter: center,
                radius: ringRadius,
                startAngle: 100,
                endAngle: 250,
                clockwise: false
            )
            sweep.lineWidth = 3.5
            sweep.lineCapStyle = .round
            accent.setStroke()
            sweep.stroke()
        } else {
            let disc = NSBezierPath(ovalIn: ringRect)
            accent.withAlphaComponent(0.22).setFill()
            disc.fill()
            accent.withAlphaComponent(0.55).setStroke()
            disc.lineWidth = 2
            disc.stroke()
        }

        if let symbol = Self.tintedSymbol(named: symbolName, color: accent) {
            let symbolSize = symbol.size
            let symbolRect = NSRect(
                x: center.x - symbolSize.width / 2,
                y: center.y - symbolSize.height / 2,
                width: symbolSize.width,
                height: symbolSize.height
            )
            symbol.draw(
                in: symbolRect,
                from: .zero,
                operation: .sourceOver,
                fraction: 1.0,
                respectFlipped: true,
                hints: nil
            )
        }
    }

    /// Renders an SF Symbol already tinted with `color`: a template image drawn directly would be
    /// painted black and disappear on the dark slab.
    private static func tintedSymbol(named name: String, color: NSColor) -> NSImage? {
        guard let base = NSImage(systemSymbolName: name, accessibilityDescription: nil) else { return nil }
        let configuration = NSImage.SymbolConfiguration(pointSize: 24, weight: .semibold)
            .applying(NSImage.SymbolConfiguration(paletteColors: [color]))
        return base.withSymbolConfiguration(configuration)
    }
}

// MARK: - Panel

private final class AuthorizationPromptHUDPanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

// MARK: - Controller

@MainActor
final class AuthorizationPromptHUDController {
    private var panel: AuthorizationPromptHUDPanel?
    private var hudView: AuthorizationPromptHUDView?

    var isPresented: Bool { panel?.isVisible == true }

    /// Shows the HUD at the top center of the screen that contains the mouse pointer, without
    /// activating RecognizeMe and without touching the currently focused dialog.
    func present(status: AuthorizationPromptHUDView.Status = .scanning) {
        let panel = panel ?? makePanel()
        hudView?.apply(status)
        if let screen = NSScreen.screens.first(where: { NSMouseInRect(NSEvent.mouseLocation, $0.frame, false) })
            ?? NSScreen.main {
            let size = AuthorizationPromptHUDView.size
            let frame = NSRect(
                x: screen.visibleFrame.midX - size.width / 2,
                y: screen.visibleFrame.maxY - size.height - 18,
                width: size.width,
                height: size.height
            )
            panel.setFrame(frame, display: false)
        }
        panel.orderFrontRegardless()
    }

    func update(status: AuthorizationPromptHUDView.Status) {
        hudView?.apply(status)
    }

    func dismiss() {
        panel?.orderOut(nil)
    }

    private func makePanel() -> AuthorizationPromptHUDPanel {
        let size = AuthorizationPromptHUDView.size
        let panel = AuthorizationPromptHUDPanel(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.level = .screenSaver
        panel.ignoresMouseEvents = true
        panel.isMovable = false
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        panel.animationBehavior = .none

        let hudView = AuthorizationPromptHUDView(frame: NSRect(origin: .zero, size: size))
        hudView.autoresizingMask = [.width, .height]
        panel.contentView = hudView

        self.panel = panel
        self.hudView = hudView
        return panel
    }
}
