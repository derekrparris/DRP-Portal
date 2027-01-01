// SPDX-License-Identifier: Apache-2.0
import DRPFFI
import Metal
import MetalKit
import SwiftUI

/// Metal-backed remote framebuffer view.
///
/// The framebuffer lives in one `bgra8Unorm` texture. Dirty tiles from the
/// Rust core are uploaded with `replaceRegion`; the draw pass is a single
/// full-screen quad with an aspect-fit transform.
struct MetalCanvasView: UIViewRepresentable {
    let model: PortalSessionModel

    func makeCoordinator() -> Renderer { Renderer() }

    func makeUIView(context: Context) -> MTKView {
        let view = MTKView(frame: .zero, device: context.coordinator.device)
        view.delegate = context.coordinator
        view.framebufferOnly = false
        view.colorPixelFormat = .bgra8Unorm
        view.clearColor = MTLClearColor(red: 0.05, green: 0.05, blue: 0.07, alpha: 1)
        view.preferredFramesPerSecond = 60
        view.enableSetNeedsDisplay = false
        view.isPaused = false
        context.coordinator.attach(to: view)
        context.coordinator.model = model
        model.onTiles = { [weak coordinator = context.coordinator, weak model] in
            guard let coordinator, let model else { return }
            coordinator.consumeTiles(from: model)
        }
        model.onCursor = { [weak coordinator = context.coordinator, weak model] in
            guard let coordinator, let model else { return }
            coordinator.consumeCursor(from: model)
        }
        model.onVideoFrame = { [weak coordinator = context.coordinator, weak model] in
            guard let coordinator, let model else { return }
            coordinator.consumeVideoFrame(from: model)
        }
        // Tiles or frames can arrive between the streaming state and the
        // creation of this view; drain them now rather than waiting for the
        // next update (which a standard RFB server may never send).
        context.coordinator.consumeTiles(from: model)
        context.coordinator.consumeCursor(from: model)
        context.coordinator.consumeVideoFrame(from: model)
        return view
    }

    func updateUIView(_ uiView: MTKView, context: Context) {
        context.coordinator.model = model
        context.coordinator.consumeTiles(from: model)
        context.coordinator.consumeCursor(from: model)
        context.coordinator.consumeVideoFrame(from: model)
    }
}

/// MTKViewDelegate that owns the framebuffer texture and pipeline.
final class Renderer: NSObject, MTKViewDelegate {
    let device: MTLDevice
    private let queue: MTLCommandQueue
    private var pipeline: MTLRenderPipelineState?
    private var cursorPipeline: MTLRenderPipelineState?
    private var texture: MTLTexture?
    private var textureWidth = 0
    private var textureHeight = 0
    private var pending: [TileUpdateFfi] = []
    /// Framebuffer size the queued tiles belong to, so stale tiles from a
    /// previous size are dropped instead of written over the new texture.
    private var pendingSize = CGSize.zero
    private let lock = NSLock()
    weak var model: PortalSessionModel?

    // Remote cursor shape, drawn at the last pointer position.
    private var cursorTexture: MTLTexture?
    private var cursorWidth = 0
    private var cursorHeight = 0
    private var cursorHotspot = CGPoint.zero
    private var pendingCursor: CursorUpdateFfi?

    // Latest VideoToolbox-decoded frame (BGRA), uploaded to `texture`.
    private var pendingVideoFrame: CVPixelBuffer?

    override init() {
        guard let device = MTLCreateSystemDefaultDevice(),
              let queue = device.makeCommandQueue()
        else { fatalError("Metal is unavailable") }
        self.device = device
        self.queue = queue
        super.init()
        buildPipeline()
    }

    /// `MTKView.device` is main-actor isolated; this is called from
    /// `makeUIView`, which is main-actor too.
    @MainActor
    func attach(to view: MTKView) {
        view.device = device
    }

    /// Called on the main actor when the Rust core delivers dirty tiles.
    @MainActor
    func consumeTiles(from model: PortalSessionModel) {
        let tiles = model.pendingTiles
        guard !tiles.isEmpty else { return }
        model.pendingTiles.removeAll(keepingCapacity: true)
        let size = CGSize(width: model.desktopWidth, height: model.desktopHeight)
        lock.lock()
        if pendingSize != size {
            pending.removeAll(keepingCapacity: true)
            pendingSize = size
        }
        pending.append(contentsOf: tiles)
        lock.unlock()
    }

    /// Called on the main actor when the Rust core delivers a cursor shape.
    @MainActor
    func consumeCursor(from model: PortalSessionModel) {
        guard let cursor = model.cursor else { return }
        lock.lock()
        pendingCursor = cursor
        lock.unlock()
    }

    /// Called on the main actor when VideoToolbox delivers a decoded HEVC frame.
    @MainActor
    func consumeVideoFrame(from model: PortalSessionModel) {
        guard let frame = model.pendingVideoFrame else { return }
        model.pendingVideoFrame = nil
        lock.lock()
        pendingVideoFrame = frame
        lock.unlock()
    }

    private func buildPipeline() {
        let source = """
        #include <metal_stdlib>
        using namespace metal;
        struct VOut { float4 pos [[position]]; float2 uv; };
        vertex VOut vmain(uint vid [[vertex_id]],
                          constant float4 &rect [[buffer(0)]]) {
            // rect = (x0, y0, x1, y1) in clip space
            float2 p[4] = { float2(rect.x, rect.y), float2(rect.z, rect.y),
                             float2(rect.x, rect.w), float2(rect.z, rect.w) };
            float2 t[4] = { float2(0,1), float2(1,1), float2(0,0), float2(1,0) };
            VOut o; o.pos = float4(p[vid], 0, 1); o.uv = t[vid]; return o;
        }
        fragment float4 fmain(VOut in [[stage_in]], texture2d<float> tex [[texture(0)]]) {
            constexpr sampler s(mag_filter::linear, min_filter::linear);
            return tex.sample(s, in.uv);
        }
        struct CursorOut { float4 pos [[position]]; float2 uv; };
        vertex CursorOut vcursor(uint vid [[vertex_id]],
                                  constant float4 &rect [[buffer(0)]]) {
            // rect = (x0, y0, x1, y1) in clip space
            float2 p[4] = { float2(rect.x, rect.w), float2(rect.z, rect.w),
                             float2(rect.x, rect.y), float2(rect.z, rect.y) };
            float2 t[4] = { float2(0,0), float2(1,0), float2(0,1), float2(1,1) };
            CursorOut o; o.pos = float4(p[vid], 0, 1); o.uv = t[vid]; return o;
        }
        fragment float4 fcursor(CursorOut in [[stage_in]], texture2d<float> tex [[texture(0)]]) {
            constexpr sampler s(mag_filter::nearest, min_filter::nearest);
            float4 c = tex.sample(s, in.uv);
            // BGRA texture: alpha is in .a (Apple cursors carry a separate alpha plane)
            return float4(c.b, c.g, c.r, c.a);
        }
        """
        guard let library = try? device.makeLibrary(source: source, options: nil),
              let vertex = library.makeFunction(name: "vmain"),
              let fragment = library.makeFunction(name: "fmain")
        else { return }
        let descriptor = MTLRenderPipelineDescriptor()
        descriptor.vertexFunction = vertex
        descriptor.fragmentFunction = fragment
        descriptor.colorAttachments[0].pixelFormat = .bgra8Unorm
        pipeline = try? device.makeRenderPipelineState(descriptor: descriptor)

        if let cv = library.makeFunction(name: "vcursor"),
           let cf = library.makeFunction(name: "fcursor") {
            let cd = MTLRenderPipelineDescriptor()
            cd.vertexFunction = cv
            cd.fragmentFunction = cf
            cd.colorAttachments[0].pixelFormat = .bgra8Unorm
            cd.colorAttachments[0].isBlendingEnabled = true
            cd.colorAttachments[0].sourceRGBBlendFactor = .sourceAlpha
            cd.colorAttachments[0].destinationRGBBlendFactor = .oneMinusSourceAlpha
            cd.colorAttachments[0].sourceAlphaBlendFactor = .one
            cd.colorAttachments[0].destinationAlphaBlendFactor = .oneMinusSourceAlpha
            cursorPipeline = try? device.makeRenderPipelineState(descriptor: cd)
        }
    }

    private func ensureTexture(width: Int, height: Int) {
        guard width > 0, height > 0 else { return }
        if texture == nil || textureWidth != width || textureHeight != height {
            let descriptor = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .bgra8Unorm, width: width, height: height, mipmapped: false
            )
            descriptor.usage = [.shaderRead]
            #if os(macOS)
            descriptor.storageMode = .managed
            #endif
            texture = device.makeTexture(descriptor: descriptor)
            textureWidth = width
            textureHeight = height
        }
    }

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}

    func draw(in view: MTKView) {
        guard let model else { return }

        let modelWidth = model.desktopWidth
        let modelHeight = model.desktopHeight
        let viewport = model.viewport
        var contentSize = CGSize(width: modelWidth, height: modelHeight)

        // A decoded media-stream frame (BGRA) replaces the framebuffer picture.
        lock.lock()
        let videoFrame = pendingVideoFrame
        pendingVideoFrame = nil
        lock.unlock()
        if let videoFrame {
            contentSize = CGSize(
                width: CVPixelBufferGetWidth(videoFrame),
                height: CVPixelBufferGetHeight(videoFrame)
            )
            uploadVideoFrame(videoFrame)
        } else {
            ensureTexture(width: modelWidth, height: modelHeight)

            // Upload dirty tiles (only those for the current framebuffer size).
            lock.lock()
            let tiles: [TileUpdateFfi]
            if pendingSize == contentSize {
                tiles = pending
                pending.removeAll(keepingCapacity: true)
            } else {
                pending.removeAll(keepingCapacity: true)
                tiles = []
            }
            lock.unlock()
            if let texture, !tiles.isEmpty {
                for tile in tiles {
                    let region = MTLRegionMake2D(Int(tile.x), Int(tile.y), Int(tile.width), Int(tile.height))
                    tile.bgra.withUnsafeBytes { raw in
                        texture.replace(
                            region: region,
                            mipmapLevel: 0,
                            withBytes: raw.baseAddress!,
                            bytesPerRow: Int(tile.width) * 4
                        )
                    }
                }
            }
        }

        // Upload a pending cursor shape.
        lock.lock()
        let pending = pendingCursor
        pendingCursor = nil
        lock.unlock()
        if let pending {
            uploadCursor(pending)
        }

        guard let drawable = view.currentDrawable,
              let descriptor = view.currentRenderPassDescriptor,
              let pipeline,
              let texture,
              let command = queue.makeCommandBuffer()
        else { return }
        descriptor.colorAttachments[0].loadAction = .clear
        guard let encoder = command.makeRenderCommandEncoder(descriptor: descriptor) else { return }
        encoder.setRenderPipelineState(pipeline)
        var clip = AspectFit.clipRect(
            rect: viewport.contentRect(container: view.drawableSize, content: contentSize),
            container: view.drawableSize
        )
        encoder.setVertexBytes(&clip, length: MemoryLayout<SIMD4<Float>>.stride, index: 0)
        encoder.setFragmentTexture(texture, index: 0)
        encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)

        // Draw the remote cursor shape at the last pointer position, inside the
        // displayed (aspect-fit + zoom/pan) content rectangle.
        let drawableSize = view.drawableSize
        if let cursorPipeline, let cursorTexture, modelWidth > 0, modelHeight > 0,
           cursorWidth > 0, cursorHeight > 0,
           drawableSize.width > 0, drawableSize.height > 0 {
            let fit = viewport.contentRect(container: drawableSize, content: contentSize)
            let u0 = (CGFloat(model.pointerX) - cursorHotspot.x) / CGFloat(modelWidth)
            let v0 = (CGFloat(model.pointerY) - cursorHotspot.y) / CGFloat(modelHeight)
            let u1 = u0 + CGFloat(cursorWidth) / CGFloat(modelWidth)
            let v1 = v0 + CGFloat(cursorHeight) / CGFloat(modelHeight)
            let x0 = fit.minX + u0 * fit.width
            let y0 = fit.minY + v0 * fit.height
            let x1 = fit.minX + u1 * fit.width
            let y1 = fit.minY + v1 * fit.height
            // Clip space: x in [-1,1], y in [1,-1] (top-left origin)
            var rect = SIMD4<Float>(
                Float(x0 / drawableSize.width * 2 - 1),
                Float(1 - y1 / drawableSize.height * 2),
                Float(x1 / drawableSize.width * 2 - 1),
                Float(1 - y0 / drawableSize.height * 2)
            )
            encoder.setRenderPipelineState(cursorPipeline)
            encoder.setVertexBytes(&rect, length: MemoryLayout<SIMD4<Float>>.stride, index: 0)
            encoder.setFragmentTexture(cursorTexture, index: 0)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        }
        encoder.endEncoding()
        command.present(drawable)
        command.commit()
    }

    /// Upload a decoded CVPixelBuffer (32BGRA) into the framebuffer texture.
    private func uploadVideoFrame(_ pixelBuffer: CVPixelBuffer) {
        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }
        let w = CVPixelBufferGetWidth(pixelBuffer)
        let h = CVPixelBufferGetHeight(pixelBuffer)
        let bytesPerRow = CVPixelBufferGetBytesPerRow(pixelBuffer)
        guard let base = CVPixelBufferGetBaseAddress(pixelBuffer), w > 0, h > 0 else { return }
        ensureTexture(width: w, height: h)
        guard let texture else { return }
        texture.replace(
            region: MTLRegionMake2D(0, 0, w, h),
            mipmapLevel: 0,
            withBytes: base,
            bytesPerRow: bytesPerRow
        )
        // Tiles from the RFB framebuffer are stale for this frame.
        lock.lock()
        pending.removeAll()
        lock.unlock()
    }

    /// Create/upload the cursor texture from a `CursorUpdateFfi` (BGRA + alpha).
    private func uploadCursor(_ cursor: CursorUpdateFfi) {
        let w = Int(cursor.width)
        let h = Int(cursor.height)
        guard w > 0, h > 0, cursor.bgra.count >= w * h * 4 else { return }
        if cursorTexture == nil || cursorWidth != w || cursorHeight != h {
            let descriptor = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .bgra8Unorm, width: w, height: h, mipmapped: false
            )
            descriptor.usage = [.shaderRead]
            cursorTexture = device.makeTexture(descriptor: descriptor)
            cursorWidth = w
            cursorHeight = h
        }
        guard let cursorTexture else { return }
        let region = MTLRegionMake2D(0, 0, w, h)
        cursor.bgra.withUnsafeBytes { raw in
            cursorTexture.replace(
                region: region,
                mipmapLevel: 0,
                withBytes: raw.baseAddress!,
                bytesPerRow: w * 4
            )
        }
        cursorHotspot = CGPoint(x: Int(cursor.hotspotX), y: Int(cursor.hotspotY))
    }
}
