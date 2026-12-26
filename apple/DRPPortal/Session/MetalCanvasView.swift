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
        model.onTiles = { [weak coordinator = context.coordinator] in
            coordinator?.consumeTiles(from: model)
        }
        return view
    }

    func updateUIView(_ uiView: MTKView, context: Context) {
        context.coordinator.model = model
    }
}

/// MTKViewDelegate that owns the framebuffer texture and pipeline.
final class Renderer: NSObject, MTKViewDelegate {
    let device: MTLDevice
    private let queue: MTLCommandQueue
    private var pipeline: MTLRenderPipelineState?
    private var texture: MTLTexture?
    private var textureWidth = 0
    private var textureHeight = 0
    private var pending: [TileUpdateFfi] = []
    private let lock = NSLock()
    weak var model: PortalSessionModel?

    override init() {
        guard let device = MTLCreateSystemDefaultDevice(),
              let queue = device.makeCommandQueue()
        else { fatalError("Metal is unavailable") }
        self.device = device
        self.queue = queue
        super.init()
        buildPipeline()
    }

    func attach(to view: MTKView) {
        view.device = device
    }

    /// Called on the main actor when the Rust core delivers dirty tiles.
    func consumeTiles(from model: PortalSessionModel) {
        let tiles = model.pendingTiles
        guard !tiles.isEmpty else { return }
        model.pendingTiles.removeAll(keepingCapacity: true)
        lock.lock()
        pending.append(contentsOf: tiles)
        lock.unlock()
    }

    private func buildPipeline() {
        let source = """
        #include <metal_stdlib>
        using namespace metal;
        struct VOut { float4 pos [[position]]; float2 uv; };
        vertex VOut vmain(uint vid [[vertex_id]]) {
            float2 p[4] = { float2(-1,-1), float2(1,-1), float2(-1,1), float2(1,1) };
            float2 t[4] = { float2(0,1), float2(1,1), float2(0,0), float2(1,0) };
            VOut o; o.pos = float4(p[vid], 0, 1); o.uv = t[vid]; return o;
        }
        fragment float4 fmain(VOut in [[stage_in]], texture2d<float> tex [[texture(0)]]) {
            constexpr sampler s(mag_filter::linear, min_filter::linear);
            return tex.sample(s, in.uv);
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
            lock.lock()
            pending.removeAll()
            lock.unlock()
        }
    }

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {}

    func draw(in view: MTKView) {
        guard let model else { return }
        let width = model.desktopWidth
        let height = model.desktopHeight
        ensureTexture(width: width, height: height)

        // Upload dirty tiles.
        lock.lock()
        let tiles = pending
        pending.removeAll(keepingCapacity: true)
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

        guard let drawable = view.currentDrawable,
              let descriptor = view.currentRenderPassDescriptor,
              let pipeline,
              let texture,
              let command = queue.makeCommandBuffer()
        else { return }
        descriptor.colorAttachments[0].loadAction = .clear
        guard let encoder = command.makeRenderCommandEncoder(descriptor: descriptor) else { return }
        encoder.setRenderPipelineState(pipeline)
        encoder.setFragmentTexture(texture, index: 0)
        encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        encoder.endEncoding()
        command.present(drawable)
        command.commit()
    }
}
