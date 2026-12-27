import Foundation
import CoreVideo
import Metal
import MetalKit
import QuartzCore
import SwiftUI
import UIKit

// MARK: - Presented Frame Telemetry

public struct PresentedFrameMetrics: Equatable, Sendable {
    public let videoWidth: Int
    public let videoHeight: Int
    public let is10BitP010: Bool
    public let ptsUs: UInt64
    public let presentedTimeSec: Double
    public let totalFramesPresented: UInt64
}

// MARK: - Metal Uniforms (Must Match Embedded MSL Struct Byte-for-Byte)

private struct MetalRenderUniforms {
    var scale: SIMD2<Float>
    var uvOrigin: SIMD2<Float>
    var uvSize: SIMD2<Float>
    var yUvMin: SIMD2<Float>
    var yUvMax: SIMD2<Float>
    var uvUvMin: SIMD2<Float>
    var uvUvMax: SIMD2<Float>
    var colorMatrix: Int32 // 0 = BT.709, 1 = BT.601, 2 = BT.2020
    var fullRange: Int32   // 0 = video (limited), 1 = full
    var is10Bit: Int32     // 0 = 8-bit NV12 (R8/RG8), 1 = 10-bit P010 (R16/RG16)
    var padding: Int32 = 0
}

private let linkPulseMetalShaderSource = """
#include <metal_stdlib>
using namespace metal;

struct VertexOut {
    float4 position [[position]];
    float2 texCoord;
};

struct RenderUniforms {
    float2 scale;
    float2 uvOrigin;
    float2 uvSize;
    float2 yUvMin;
    float2 yUvMax;
    float2 uvUvMin;
    float2 uvUvMax;
    int colorMatrix;
    int fullRange;
    int is10Bit;
    int _padding;
};

vertex VertexOut lp_vertex_main(uint vid [[vertex_id]],
                                constant RenderUniforms &u [[buffer(0)]]) {
    const float2 positions[4] = {
        float2(-1.0, -1.0),
        float2( 1.0, -1.0),
        float2(-1.0,  1.0),
        float2( 1.0,  1.0),
    };
    const float2 uvs[4] = {
        float2(0.0, 1.0),
        float2(1.0, 1.0),
        float2(0.0, 0.0),
        float2(1.0, 0.0),
    };
    VertexOut out;
    out.position = float4(positions[vid] * u.scale, 0.0, 1.0);
    out.texCoord = u.uvOrigin + uvs[vid] * u.uvSize;
    return out;
}

fragment float4 lp_fragment_nv12(VertexOut in [[stage_in]],
                                 texture2d<float> yTex [[texture(0)]],
                                 texture2d<float> cbcrTex [[texture(1)]],
                                 constant RenderUniforms &u [[buffer(0)]]) {
    constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);
    float2 yCoord = clamp(in.texCoord, u.yUvMin, u.yUvMax);
    float2 uvCoord = clamp(in.texCoord, u.uvUvMin, u.uvUvMax);
    float ySample = yTex.sample(s, yCoord).r;
    float2 uvSample = cbcrTex.sample(s, uvCoord).rg;

    float y;
    float2 uv;
    if (u.is10Bit != 0) {
        constexpr float kCenter10 = 32768.0 / 65535.0;
        if (u.fullRange != 0) {
            y = ySample * (65535.0 / 65472.0);
            uv = (uvSample - float2(kCenter10, kCenter10)) * (65535.0 / 65472.0);
        } else {
            y = (ySample - (4096.0 / 65535.0)) * (65535.0 / 56064.0);
            uv = (uvSample - float2(kCenter10, kCenter10)) * (65535.0 / 57344.0);
        }
    } else {
        if (u.fullRange != 0) {
            y = ySample;
            uv = uvSample - float2(0.5, 0.5);
        } else {
            y = (ySample - (16.0 / 255.0)) * (255.0 / 219.0);
            uv = (uvSample - float2(0.5, 0.5)) * (255.0 / 224.0);
        }
    }

    float3 rgb;
    if (u.colorMatrix == 1) {
        // ITU-R BT.601
        rgb.r = y + 1.4020 * uv.y;
        rgb.g = y - 0.344136 * uv.x - 0.714136 * uv.y;
        rgb.b = y + 1.7720 * uv.x;
    } else if (u.colorMatrix == 2) {
        // ITU-R BT.2020
        rgb.r = y + 1.4746 * uv.y;
        rgb.g = y - 0.164553 * uv.x - 0.571353 * uv.y;
        rgb.b = y + 1.8814 * uv.x;
    } else {
        // ITU-R BT.709
        rgb.r = y + 1.5748 * uv.y;
        rgb.g = y - 0.187324 * uv.x - 0.468124 * uv.y;
        rgb.b = y + 1.8556 * uv.x;
    }
    return float4(saturate(rgb), 1.0);
}
"""

// MARK: - Zero-Copy CVMetalTextureCache NV12 / P010 Renderer

/// Renders zero-copy `CVPixelBuffer` (NV12 8-bit & P010 10-bit) frames via `CVMetalTextureCache`
/// onto an `MTKView` / `CAMetalLayer`, invoking `onFirstFramePresented` strictly inside
/// `MTLCommandBuffer.addPresentedHandler` once a frame is actually presented on screen.
public final class MetalVideoRenderer: NSObject, MTKViewDelegate {
    public var onFirstFramePresented: ((PresentedFrameMetrics) -> Void)?
    public var onFramePresented: ((PresentedFrameMetrics) -> Void)?
    public var onVideoSizeChanged: ((CGSize) -> Void)?

    private let device: MTLDevice?
    private let commandQueue: MTLCommandQueue?
    private let pipelineState: MTLRenderPipelineState?
    private var textureCache: CVMetalTextureCache?

    private let frameLock = NSLock()
    private var latestFrame: DecodedVideoFrame?
    private var hasReportedFirstFrame = false
    private var presentedCount: UInt64 = 0
    private var lastVideoSize: CGSize = .zero

    private weak var attachedView: MTKView?

    public override init() {
        let dev = MTLCreateSystemDefaultDevice()
        self.device = dev
        self.commandQueue = dev?.makeCommandQueue()
        self.pipelineState = dev.flatMap { Self.buildPipeline(device: $0) }
        super.init()

        if let dev {
            var cache: CVMetalTextureCache?
            let status = CVMetalTextureCacheCreate(kCFAllocatorDefault, nil, dev, nil, &cache)
            if status == kCVReturnSuccess {
                self.textureCache = cache
            }
        }
    }

    public func attach(to view: MTKView) {
        attachedView = view
        view.device = device
        view.colorPixelFormat = .bgra8Unorm
        view.framebufferOnly = true
        view.clearColor = MTLClearColor(red: 0.04, green: 0.05, blue: 0.07, alpha: 1.0)
        view.isPaused = true
        view.enableSetNeedsDisplay = false
        view.preferredFramesPerSecond = 120
        view.delegate = self

        if let metalLayer = view.layer as? CAMetalLayer {
            metalLayer.presentsWithTransaction = false
            metalLayer.maximumDrawableCount = 2
        }
    }

    /// Resets presentation state before starting or reconnecting a session so `onFirstFramePresented`
    /// fires strictly for the new session's first actually presented frame.
    public func resetPresentationState() {
        frameLock.lock()
        latestFrame = nil
        hasReportedFirstFrame = false
        presentedCount = 0
        lastVideoSize = .zero
        frameLock.unlock()

        if let textureCache {
            CVMetalTextureCacheFlush(textureCache, 0)
        }
    }

    /// Submits a freshly decoded zero-copy `CVPixelBuffer` and triggers immediate on-demand draw.
    public func enqueueDecodedFrame(_ frame: DecodedVideoFrame) {
        frameLock.lock()
        latestFrame = frame
        frameLock.unlock()

        DispatchQueue.main.async { [weak self] in
            self?.attachedView?.draw()
        }
    }

    // MARK: - MTKViewDelegate

    public func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {
        if size.width > 0 && size.height > 0 {
            view.draw()
        }
    }

    public func draw(in view: MTKView) {
        frameLock.lock()
        let frame = latestFrame
        frameLock.unlock()

        guard let frame,
              let commandQueue,
              let pipelineState,
              let textureCache,
              let renderPass = view.currentRenderPassDescriptor,
              let drawable = view.currentDrawable,
              let commandBuffer = commandQueue.makeCommandBuffer() else {
            return
        }

        let pixelBuffer = frame.pixelBuffer
        guard CVPixelBufferGetPlaneCount(pixelBuffer) >= 2 else { return }

        let pixelFormat = CVPixelBufferGetPixelFormatType(pixelBuffer)
        let is10Bit = Self.isTenBitFormat(pixelFormat)
        let isFullRange = Self.isFullRangeFormat(pixelFormat)
        let colorMatrix = Self.extractColorMatrix(pixelBuffer)

        let yWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0)
        let yHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
        let uvWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 1)
        let uvHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 1)
        guard yWidth > 0, yHeight > 0, uvWidth > 0, uvHeight > 0 else { return }

        let yFormat: MTLPixelFormat = is10Bit ? .r16Unorm : .r8Unorm
        let uvFormat: MTLPixelFormat = is10Bit ? .rg16Unorm : .rg8Unorm

        var yCvTex: CVMetalTexture?
        var uvCvTex: CVMetalTexture?

        let yStatus = CVMetalTextureCacheCreateTextureFromImage(
            kCFAllocatorDefault,
            textureCache,
            pixelBuffer,
            nil,
            yFormat,
            yWidth,
            yHeight,
            0,
            &yCvTex
        )
        let uvStatus = CVMetalTextureCacheCreateTextureFromImage(
            kCFAllocatorDefault,
            textureCache,
            pixelBuffer,
            nil,
            uvFormat,
            uvWidth,
            uvHeight,
            1,
            &uvCvTex
        )

        guard yStatus == kCVReturnSuccess,
              uvStatus == kCVReturnSuccess,
              let validYCvTex = yCvTex,
              let validUvCvTex = uvCvTex,
              let yTexture = CVMetalTextureGetTexture(validYCvTex),
              let uvTexture = CVMetalTextureGetTexture(validUvCvTex) else {
            return
        }

        let cleanRect = CVImageBufferGetCleanRect(pixelBuffer)
        let activeVideoW = cleanRect.width >= 1.0 ? cleanRect.width : Double(yWidth)
        let activeVideoH = cleanRect.height >= 1.0 ? cleanRect.height : Double(yHeight)

        let newVideoSize = CGSize(width: activeVideoW, height: activeVideoH)
        notifyVideoSizeIfChanged(newVideoSize)

        let drawableW = max(1.0, Double(view.drawableSize.width))
        let drawableH = max(1.0, Double(view.drawableSize.height))
        let viewport = VideoCoordinateMapper.computeViewport(
            viewSize: CGSize(width: drawableW, height: drawableH),
            videoSize: newVideoSize
        )

        let uvBounds = Self.computeCleanRectUvBounds(
            cleanRect: cleanRect,
            yPlane: (yWidth, yHeight),
            uvPlane: (uvWidth, uvHeight)
        )

        var uniforms = MetalRenderUniforms(
            scale: SIMD2<Float>(viewport?.ndcScaleX ?? 1.0, viewport?.ndcScaleY ?? 1.0),
            uvOrigin: uvBounds.uvOrigin,
            uvSize: uvBounds.uvSize,
            yUvMin: uvBounds.yMin,
            yUvMax: uvBounds.yMax,
            uvUvMin: uvBounds.uvMin,
            uvUvMax: uvBounds.uvMax,
            colorMatrix: colorMatrix,
            fullRange: isFullRange ? 1 : 0,
            is10Bit: is10Bit ? 1 : 0
        )

        guard let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: renderPass) else {
            return
        }
        encoder.setRenderPipelineState(pipelineState)
        encoder.setVertexBytes(&uniforms, length: MemoryLayout<MetalRenderUniforms>.stride, index: 0)
        encoder.setFragmentBytes(&uniforms, length: MemoryLayout<MetalRenderUniforms>.stride, index: 0)
        encoder.setFragmentTexture(yTexture, index: 0)
        encoder.setFragmentTexture(uvTexture, index: 1)
        encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        encoder.endEncoding()

        // Retain CVMetalTextures until GPU completes reading them.
        let retainedY = validYCvTex
        let retainedUv = validUvCvTex
        let reportedW = Int(activeVideoW.rounded())
        let reportedH = Int(activeVideoH.rounded())
        let ptsUs = frame.ptsUs

        commandBuffer.addCompletedHandler { _ in
            _ = retainedY
            _ = retainedUv
        }

        // Fire presentation callback strictly when the drawable is actually presented to the display.
        drawable.addPresentedHandler { [weak self] presentedDrawable in
            guard let self else { return }
            self.frameLock.lock()
            self.presentedCount += 1
            let count = self.presentedCount
            let isFirst = !self.hasReportedFirstFrame
            if isFirst {
                self.hasReportedFirstFrame = true
            }
            let firstHandler = self.onFirstFramePresented
            let perFrameHandler = self.onFramePresented
            self.frameLock.unlock()

            let metrics = PresentedFrameMetrics(
                videoWidth: reportedW,
                videoHeight: reportedH,
                is10BitP010: is10Bit,
                ptsUs: ptsUs,
                presentedTimeSec: presentedDrawable.presentedTime,
                totalFramesPresented: count
            )

            DispatchQueue.main.async {
                if isFirst {
                    firstHandler?(metrics)
                }
                perFrameHandler?(metrics)
            }
        }

        commandBuffer.present(drawable)
        commandBuffer.commit()
    }

    // MARK: - Helpers

    private func notifyVideoSizeIfChanged(_ newSize: CGSize) {
        frameLock.lock()
        let changed = (lastVideoSize != newSize)
        if changed {
            lastVideoSize = newSize
        }
        let callback = onVideoSizeChanged
        frameLock.unlock()

        if changed {
            DispatchQueue.main.async {
                callback?(newSize)
            }
        }
    }

    private static func buildPipeline(device: MTLDevice) -> MTLRenderPipelineState? {
        guard let library = try? device.makeLibrary(source: linkPulseMetalShaderSource, options: nil),
              let vertexFn = library.makeFunction(name: "lp_vertex_main"),
              let fragmentFn = library.makeFunction(name: "lp_fragment_nv12") else {
            return nil
        }

        let desc = MTLRenderPipelineDescriptor()
        desc.vertexFunction = vertexFn
        desc.fragmentFunction = fragmentFn
        desc.colorAttachments[0].pixelFormat = .bgra8Unorm
        return try? device.makeRenderPipelineState(descriptor: desc)
    }

    private static func isTenBitFormat(_ pixelFormat: OSType) -> Bool {
        pixelFormat == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
            || pixelFormat == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
    }

    private static func isFullRangeFormat(_ pixelFormat: OSType) -> Bool {
        pixelFormat == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            || pixelFormat == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
    }

    private static func extractColorMatrix(_ pixelBuffer: CVPixelBuffer) -> Int32 {
        guard let attachment = CVBufferCopyAttachment(
            pixelBuffer,
            kCVImageBufferYCbCrMatrixKey,
            nil
        ), CFGetTypeID(attachment) == CFStringGetTypeID() else {
            return 0 // BT.709 default
        }
        let matrix = attachment as! CFString
        if CFEqual(matrix, kCVImageBufferYCbCrMatrix_ITU_R_601_4) {
            return 1
        }
        if CFEqual(matrix, kCVImageBufferYCbCrMatrix_ITU_R_2020) {
            return 2
        }
        return 0
    }

    private struct CleanRectBounds {
        let uvOrigin: SIMD2<Float>
        let uvSize: SIMD2<Float>
        let yMin: SIMD2<Float>
        let yMax: SIMD2<Float>
        let uvMin: SIMD2<Float>
        let uvMax: SIMD2<Float>
    }

    /// Half-texel clean-aperture UV clamping eliminating macroblock padding bleed (e.g. 1080p in 1088p).
    private static func computeCleanRectUvBounds(
        cleanRect: CGRect,
        yPlane: (Int, Int),
        uvPlane: (Int, Int)
    ) -> CleanRectBounds {
        let yw = Double(yPlane.0)
        let yh = Double(yPlane.1)
        let uvw = Double(uvPlane.0)
        let uvh = Double(uvPlane.1)

        let cx: Double
        let cy: Double
        let cw: Double
        let ch: Double
        if cleanRect.width < 1.0
            || cleanRect.height < 1.0
            || cleanRect.origin.x < 0.0
            || cleanRect.origin.y < 0.0
            || cleanRect.maxX > yw + 0.5
            || cleanRect.maxY > yh + 0.5 {
            cx = 0; cy = 0; cw = yw; ch = yh
        } else {
            cx = min(max(0.0, cleanRect.origin.x), yw - 1.0)
            cy = min(max(0.0, cleanRect.origin.y), yh - 1.0)
            cw = min(max(1.0, cleanRect.width), yw - cx)
            ch = min(max(1.0, cleanRect.height), yh - cy)
        }

        var yMinX = (cx + 0.5) / yw
        var yMinY = (cy + 0.5) / yh
        var yMaxX = (cx + cw - 0.5) / yw
        var yMaxY = (cy + ch - 0.5) / yh
        if yMinX > yMaxX { let m = (cx + cw * 0.5) / yw; yMinX = m; yMaxX = m }
        if yMinY > yMaxY { let m = (cy + ch * 0.5) / yh; yMinY = m; yMaxY = m }

        var uvMinX = (cx / yw) + (0.5 / uvw)
        var uvMinY = (cy / yh) + (0.5 / uvh)
        var uvMaxX = ((cx + cw) / yw) - (0.5 / uvw)
        var uvMaxY = ((cy + ch) / yh) - (0.5 / uvh)
        if uvMinX > uvMaxX { let m = (cx + cw * 0.5) / yw; uvMinX = m; uvMaxX = m }
        if uvMinY > uvMaxY { let m = (cy + ch * 0.5) / yh; uvMinY = m; uvMaxY = m }

        return CleanRectBounds(
            uvOrigin: SIMD2<Float>(Float(cx / yw), Float(cy / yh)),
            uvSize: SIMD2<Float>(Float(cw / yw), Float(ch / yh)),
            yMin: SIMD2<Float>(Float(yMinX), Float(yMinY)),
            yMax: SIMD2<Float>(Float(yMaxX), Float(yMaxY)),
            uvMin: SIMD2<Float>(Float(uvMinX), Float(uvMinY)),
            uvMax: SIMD2<Float>(Float(uvMaxX), Float(uvMaxY))
        )
    }
}

// MARK: - SwiftUI Representable

public struct MetalRendererView: UIViewRepresentable {
    public let renderer: MetalVideoRenderer

    public init(renderer: MetalVideoRenderer) {
        self.renderer = renderer
    }

    public func makeUIView(context: Context) -> MTKView {
        let view = MTKView(frame: .zero, device: MTLCreateSystemDefaultDevice())
        renderer.attach(to: view)
        return view
    }

    public func updateUIView(_ uiView: MTKView, context: Context) {
        // Drawing is driven on-demand by decoded CVPixelBuffer arrival.
    }
}
