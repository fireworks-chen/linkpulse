import Foundation
import CoreGraphics
import SwiftUI
import UIKit
import LinkPulseCore

// MARK: - Aspect-Ratio Video Viewport & Coordinate Mapping

public struct VideoViewportRect: Equatable, Sendable {
    public let rect: CGRect
    public let ndcScaleX: Float
    public let ndcScaleY: Float
}

public struct MappedNormalizedPoint: Equatable, Sendable {
    public let xNorm: Float
    public let yNorm: Float
    public let insideVideo: Bool
}

public struct MappedAbsoluteMousePoint: Equatable, Sendable {
    public let x: Int16
    public let y: Int16
    public let refWidth: Int16
    public let refHeight: Int16
    public let insideVideo: Bool
}

public enum VideoCoordinateMapper {
    /// Computes the largest aspect-ratio-preserving video rectangle centered inside `viewSize`.
    public static func computeViewport(viewSize: CGSize, videoSize: CGSize) -> VideoViewportRect? {
        guard viewSize.width > 0, viewSize.height > 0, videoSize.width > 0, videoSize.height > 0 else {
            return nil
        }

        let viewAspect = viewSize.width / viewSize.height
        let videoAspect = videoSize.width / videoSize.height

        let rectW: CGFloat
        let rectH: CGFloat
        if viewAspect > videoAspect {
            rectW = viewSize.height * videoAspect
            rectH = viewSize.height
        } else {
            rectW = viewSize.width
            rectH = viewSize.width / videoAspect
        }

        let rectX = (viewSize.width - rectW) * 0.5
        let rectY = (viewSize.height - rectH) * 0.5

        let ndcX = Float(min(1.0, max(0.0, rectW / viewSize.width)))
        let ndcY = Float(min(1.0, max(0.0, rectH / viewSize.height)))

        return VideoViewportRect(
            rect: CGRect(x: rectX, y: rectY, width: rectW, height: rectH),
            ndcScaleX: ndcX,
            ndcScaleY: ndcY
        )
    }

    /// Maps a UIKit view point (top-left origin) into normalized `[0.0, 1.0]` coordinates for `lp_ffi_send_touch`.
    public static func mapToNormalized(
        point: CGPoint,
        viewSize: CGSize,
        videoSize: CGSize
    ) -> MappedNormalizedPoint? {
        guard let viewport = computeViewport(viewSize: viewSize, videoSize: videoSize) else {
            return nil
        }
        let rawU = (point.x - viewport.rect.minX) / viewport.rect.width
        let rawV = (point.y - viewport.rect.minY) / viewport.rect.height
        let inside = (0.0...1.0).contains(rawU) && (0.0...1.0).contains(rawV)

        return MappedNormalizedPoint(
            xNorm: Float(min(1.0, max(0.0, rawU))),
            yNorm: Float(min(1.0, max(0.0, rawV))),
            insideVideo: inside
        )
    }

    /// Maps a UIKit view point into remote desktop coordinates `(x, y)` relative to `(refWidth, refHeight)`
    /// for `lp_ffi_send_mouse_abs`.
    public static func mapToAbsoluteMouse(
        point: CGPoint,
        viewSize: CGSize,
        videoSize: CGSize
    ) -> MappedAbsoluteMousePoint? {
        guard let norm = mapToNormalized(point: point, viewSize: viewSize, videoSize: videoSize) else {
            return nil
        }

        let clampedW = max(1, min(Int(Int16.max), Int(videoSize.width.rounded())))
        let clampedH = max(1, min(Int(Int16.max), Int(videoSize.height.rounded())))
        let maxX = Double(max(0, clampedW - 1))
        let maxY = Double(max(0, clampedH - 1))

        let x = Int16(min(maxX, max(0.0, (Double(norm.xNorm) * maxX).rounded())))
        let y = Int16(min(maxY, max(0.0, (Double(norm.yNorm) * maxY).rounded())))

        return MappedAbsoluteMousePoint(
            x: x,
            y: y,
            refWidth: Int16(clampedW),
            refHeight: Int16(clampedH),
            insideVideo: norm.insideVideo
        )
    }
}

// MARK: - Pointer Input Mode & Callbacks

public enum TouchInputMode: String, CaseIterable, Identifiable, Sendable {
    case directMultiTouch = "multi_touch"
    case absoluteMouse = "absolute_mouse"

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .directMultiTouch: return "Multi-Touch"
        case .absoluteMouse: return "Absolute Mouse"
        }
    }

    public var symbolName: String {
        switch self {
        case .directMultiTouch: return "hand.draw"
        case .absoluteMouse: return "cursorarrow.click.2"
        }
    }
}

public struct TouchInputCallbacks {
    public var onTouch: (_ pointerId: UInt32, _ action: TouchPhaseAction, _ xNorm: Float, _ yNorm: Float, _ pressure: Float) -> Void
    public var onMouseAbs: (_ x: Int16, _ y: Int16, _ refWidth: Int16, _ refHeight: Int16) -> Void
    public var onKey: (_ vkCode: Int16, _ pressed: Bool, _ modifiers: LinkPulseKeyModifiers) -> Void

    public init(
        onTouch: @escaping (UInt32, TouchPhaseAction, Float, Float, Float) -> Void,
        onMouseAbs: @escaping (Int16, Int16, Int16, Int16) -> Void,
        onKey: @escaping (Int16, Bool, LinkPulseKeyModifiers) -> Void
    ) {
        self.onTouch = onTouch
        self.onMouseAbs = onMouseAbs
        self.onKey = onKey
    }
}

// MARK: - UIKit Multi-Touch / Absolute Mouse Capture View

public final class TouchCaptureUIView: UIView {
    public var videoSize: CGSize = CGSize(width: 1920, height: 1080)
    public var inputMode: TouchInputMode = .directMultiTouch
    public var isViewOnly: Bool = false
    public var callbacks: TouchInputCallbacks?

    private var pointerIds: [ObjectIdentifier: UInt32] = [:]
    private var nextPointerId: UInt32 = 1

    public override init(frame: CGRect) {
        super.init(frame: frame)
        isMultipleTouchEnabled = true
        backgroundColor = .clear
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        isMultipleTouchEnabled = true
        backgroundColor = .clear
    }

    public override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard !isViewOnly else { return }
        for touch in touches {
            let pid = allocatePointerId(for: touch)
            dispatch(touch: touch, pointerId: pid, action: .down)
        }
    }

    public override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard !isViewOnly else { return }
        for touch in touches {
            let pid = pointerId(for: touch) ?? allocatePointerId(for: touch)
            dispatch(touch: touch, pointerId: pid, action: .move)
        }
    }

    public override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard !isViewOnly else {
            clearPointers(for: touches)
            return
        }
        for touch in touches {
            let pid = releasePointerId(for: touch) ?? 1
            dispatch(touch: touch, pointerId: pid, action: .up)
        }
    }

    public override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard !isViewOnly else {
            clearPointers(for: touches)
            return
        }
        for touch in touches {
            let pid = releasePointerId(for: touch) ?? 1
            dispatch(touch: touch, pointerId: pid, action: .cancel)
        }
    }

    private func dispatch(touch: UITouch, pointerId: UInt32, action: TouchPhaseAction) {
        let loc = touch.location(in: self)
        let viewSize = bounds.size

        switch inputMode {
        case .directMultiTouch:
            guard let mapped = VideoCoordinateMapper.mapToNormalized(
                point: loc,
                viewSize: viewSize,
                videoSize: videoSize
            ) else { return }
            let pressure = normalizedPressure(for: touch, action: action)
            callbacks?.onTouch(pointerId, action, mapped.xNorm, mapped.yNorm, pressure)

        case .absoluteMouse:
            guard let mapped = VideoCoordinateMapper.mapToAbsoluteMouse(
                point: loc,
                viewSize: viewSize,
                videoSize: videoSize
            ) else { return }
            callbacks?.onMouseAbs(mapped.x, mapped.y, mapped.refWidth, mapped.refHeight)
            // Forward touch phase alongside absolute positioning for click/drag semantics on hosts.
            if let norm = VideoCoordinateMapper.mapToNormalized(point: loc, viewSize: viewSize, videoSize: videoSize) {
                let pressure = normalizedPressure(for: touch, action: action)
                callbacks?.onTouch(pointerId, action, norm.xNorm, norm.yNorm, pressure)
            }
        }
    }

    private func normalizedPressure(for touch: UITouch, action: TouchPhaseAction) -> Float {
        if action == .up || action == .cancel {
            return 0.0
        }
        if touch.maximumPossibleForce > 0 {
            return Float(min(1.0, max(0.05, touch.force / touch.maximumPossibleForce)))
        }
        return 0.5
    }

    private func allocatePointerId(for touch: UITouch) -> UInt32 {
        let key = ObjectIdentifier(touch)
        if let existing = pointerIds[key] {
            return existing
        }
        let assigned = nextPointerId
        nextPointerId = nextPointerId == UInt32.max ? 1 : nextPointerId + 1
        pointerIds[key] = assigned
        return assigned
    }

    private func pointerId(for touch: UITouch) -> UInt32? {
        pointerIds[ObjectIdentifier(touch)]
    }

    private func releasePointerId(for touch: UITouch) -> UInt32? {
        pointerIds.removeValue(forKey: ObjectIdentifier(touch))
    }

    private func clearPointers(for touches: Set<UITouch>) {
        for touch in touches {
            pointerIds.removeValue(forKey: ObjectIdentifier(touch))
        }
    }
}

public struct TouchInputOverlayView: UIViewRepresentable {
    public let videoSize: CGSize
    public let inputMode: TouchInputMode
    public let isViewOnly: Bool
    public let callbacks: TouchInputCallbacks

    public init(
        videoSize: CGSize,
        inputMode: TouchInputMode,
        isViewOnly: Bool,
        callbacks: TouchInputCallbacks
    ) {
        self.videoSize = videoSize
        self.inputMode = inputMode
        self.isViewOnly = isViewOnly
        self.callbacks = callbacks
    }

    public func makeUIView(context: Context) -> TouchCaptureUIView {
        let view = TouchCaptureUIView()
        view.videoSize = videoSize
        view.inputMode = inputMode
        view.isViewOnly = isViewOnly
        view.callbacks = callbacks
        return view
    }

    public func updateUIView(_ uiView: TouchCaptureUIView, context: Context) {
        uiView.videoSize = videoSize
        uiView.inputMode = inputMode
        uiView.isViewOnly = isViewOnly
        uiView.callbacks = callbacks
    }
}

// MARK: - Landscape Virtual Shortcut Key Bar

public struct VirtualShortcutItem: Identifiable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let vkCode: Int16
    public let modifiers: LinkPulseKeyModifiers
    public let isStickyModifier: Bool

    public init(
        id: String,
        title: String,
        vkCode: Int16,
        modifiers: LinkPulseKeyModifiers = [],
        isStickyModifier: Bool = false
    ) {
        self.id = id
        self.title = title
        self.vkCode = vkCode
        self.modifiers = modifiers
        self.isStickyModifier = isStickyModifier
    }

    public static let defaultLandscapeBar: [VirtualShortcutItem] = [
        VirtualShortcutItem(id: "esc", title: "Esc", vkCode: LinkPulseVirtualKey.escape),
        VirtualShortcutItem(id: "tab", title: "Tab", vkCode: LinkPulseVirtualKey.tab),
        VirtualShortcutItem(id: "ctrl", title: "Ctrl", vkCode: LinkPulseVirtualKey.leftCtrl, modifiers: .ctrl, isStickyModifier: true),
        VirtualShortcutItem(id: "alt", title: "Alt", vkCode: LinkPulseVirtualKey.leftAlt, modifiers: .alt, isStickyModifier: true),
        VirtualShortcutItem(id: "win", title: "Win", vkCode: LinkPulseVirtualKey.leftWin, modifiers: [.meta, .extended], isStickyModifier: true),
        VirtualShortcutItem(id: "ctrl_c", title: "Ctrl+C", vkCode: LinkPulseVirtualKey.keyC, modifiers: .ctrl),
        VirtualShortcutItem(id: "ctrl_v", title: "Ctrl+V", vkCode: LinkPulseVirtualKey.keyV, modifiers: .ctrl),
        VirtualShortcutItem(id: "alt_tab", title: "Alt+Tab", vkCode: LinkPulseVirtualKey.tab, modifiers: .alt),
        VirtualShortcutItem(id: "left", title: "←", vkCode: LinkPulseVirtualKey.left, modifiers: .extended),
        VirtualShortcutItem(id: "up", title: "↑", vkCode: LinkPulseVirtualKey.up, modifiers: .extended),
        VirtualShortcutItem(id: "down", title: "↓", vkCode: LinkPulseVirtualKey.down, modifiers: .extended),
        VirtualShortcutItem(id: "right", title: "→", vkCode: LinkPulseVirtualKey.right, modifiers: .extended),
        VirtualShortcutItem(id: "del", title: "Del", vkCode: LinkPulseVirtualKey.delete, modifiers: .extended),
        VirtualShortcutItem(id: "f5", title: "F5", vkCode: LinkPulseVirtualKey.f5),
        VirtualShortcutItem(id: "f11", title: "F11", vkCode: LinkPulseVirtualKey.f11)
    ]
}

/// Horizontal translucent virtual shortcut bar designed for landscape iOS/iPadOS remote sessions.
public struct VirtualShortcutBarView: View {
    public let isViewOnly: Bool
    public let onSendKey: (_ vkCode: Int16, _ pressed: Bool, _ modifiers: LinkPulseKeyModifiers) -> Void

    @State private var stickyModifiers: LinkPulseKeyModifiers = []

    public init(
        isViewOnly: Bool,
        onSendKey: @escaping (Int16, Bool, LinkPulseKeyModifiers) -> Void
    ) {
        self.isViewOnly = isViewOnly
        self.onSendKey = onSendKey
    }

    public var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(VirtualShortcutItem.defaultLandscapeBar) { item in
                    let isActiveSticky = item.isStickyModifier && stickyModifiers.contains(item.modifiers)
                    Button {
                        handleTap(item)
                    } label: {
                        Text(item.title)
                            .font(.system(.caption, design: .rounded).weight(.semibold))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(isActiveSticky ? Color.accentColor : Color.white.opacity(0.14))
                            )
                            .foregroundStyle(isActiveSticky ? Color.white : Color.primary)
                    }
                    .buttonStyle(.plain)
                    .disabled(isViewOnly)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color.white.opacity(0.18), lineWidth: 0.75)
        )
        .opacity(isViewOnly ? 0.45 : 1.0)
    }

    private func handleTap(_ item: VirtualShortcutItem) {
        guard !isViewOnly else { return }
        if item.isStickyModifier {
            if stickyModifiers.contains(item.modifiers) {
                stickyModifiers.remove(item.modifiers)
                onSendKey(item.vkCode, false, stickyModifiers)
            } else {
                stickyModifiers.insert(item.modifiers)
                onSendKey(item.vkCode, true, stickyModifiers)
            }
            return
        }

        let combined = stickyModifiers.union(item.modifiers)
        onSendKey(item.vkCode, true, combined)
        onSendKey(item.vkCode, false, combined)

        if !stickyModifiers.isEmpty {
            releaseStickyModifiers()
        }
    }

    private func releaseStickyModifiers() {
        let active = stickyModifiers
        stickyModifiers = []
        if active.contains(.ctrl) {
            onSendKey(LinkPulseVirtualKey.leftCtrl, false, [])
        }
        if active.contains(.alt) {
            onSendKey(LinkPulseVirtualKey.leftAlt, false, [])
        }
        if active.contains(.meta) {
            onSendKey(LinkPulseVirtualKey.leftWin, false, .extended)
        }
    }
}
