// SPDX-License-Identifier: Apache-2.0
import CoreMedia
import CoreVideo
import DRPFFI
import Foundation
import OSLog
import VideoToolbox

/// VideoToolbox HEVC decoder for the Adaptive media stream.
///
/// The Rust core hands us complete HEVC access units as length-prefixed NAL
/// units (4-byte big-endian length before each NAL). Parameter sets (VPS/SPS/
/// PPS) arrive in-band in keyframe access units; we build the format
/// description from them and feed every access unit as a `CMSampleBuffer`.
/// Decoded frames come back as `CVPixelBuffer`s (4:4:4 8-bit, full range).
///
/// `@unchecked Sendable`: every mutable field is touched only on `queue`
/// (decode and invalidate both hop onto it), so the class is safe to capture
/// in the `@Sendable` queue closures.
final class HEVCDecoder: @unchecked Sendable {
    private static let log = Logger(subsystem: "com.drp.portal", category: "video")

    /// Called on the decoder's queue with each decoded frame.
    var onFrame: ((CVPixelBuffer, CMTime) -> Void)?

    private var session: VTDecompressionSession?
    private var formatDescription: CMVideoFormatDescription?
    private var vps: [UInt8]?
    private var sps: [UInt8]?
    private var pps: [UInt8]?
    private let queue = DispatchQueue(label: "com.drp.portal.hevc-decoder")
    private var frameCount = 0
    private var invalidated = false
    private(set) var lastError: String?

    /// Feed one access unit (length-prefixed NAL units).
    func decode(data: Data, timestamp: UInt32, isKeyframe: Bool) {
        queue.async { [weak self] in
            self?.decodeOnQueue(data: data, timestamp: timestamp, isKeyframe: isKeyframe)
        }
    }

    /// Reset for a new session: clears any previous parameter sets/state and
    /// re-enables decoding after `invalidate()`.
    func begin() {
        queue.sync {
            if let session {
                VTDecompressionSessionInvalidate(session)
            }
            session = nil
            formatDescription = nil
            vps = nil
            sps = nil
            pps = nil
            onFrame = nil
            frameCount = 0
            lastError = nil
            invalidated = false
        }
    }

    func invalidate() {
        queue.sync {
            if let session {
                VTDecompressionSessionInvalidate(session)
            }
            session = nil
            formatDescription = nil
            vps = nil
            sps = nil
            pps = nil
            onFrame = nil
            invalidated = true
        }
    }

    /// Number of frames decoded so far (read on the decoder queue).
    var decodedFrames: Int {
        queue.sync { frameCount }
    }

    private func decodeOnQueue(data: Data, timestamp: UInt32, isKeyframe: Bool) {
        guard !invalidated else { return }
        let nals = Self.splitLengthPrefixed(data)
        guard !nals.isEmpty else { return }

        // Harvest parameter sets from any access unit that carries them, but
        // rebuild the decoder only when they actually changed: in-band
        // parameter sets arrive with every keyframe.
        var parameterSetsChanged = false
        for nal in nals {
            guard let first = nal.first else { continue }
            switch (first >> 1) & 0x3f {
            case 32:
                if vps != nal {
                    vps = nal
                    parameterSetsChanged = true
                }
            case 33:
                if sps != nal {
                    sps = nal
                    parameterSetsChanged = true
                }
            case 34:
                if pps != nal {
                    pps = nal
                    parameterSetsChanged = true
                }
            default:
                break
            }
        }
        if parameterSetsChanged || formatDescription == nil {
            rebuildSessionIfPossible()
        }
        guard let session, let formatDescription else {
            // No parameter sets yet: drop until the first keyframe with them.
            return
        }

        // Build the sample buffer: AVCC-style length-prefixed NAL units,
        // excluding parameter sets (VideoToolbox reads them from the format
        // description).
        var payload = Data()
        for nal in nals {
            guard let first = nal.first else { continue }
            let nalType = (first >> 1) & 0x3f
            if nalType == 32 || nalType == 33 || nalType == 34 { continue }
            let len = UInt32(nal.count).bigEndian
            withUnsafeBytes(of: len) { raw in
                payload.append(contentsOf: raw)
            }
            payload.append(contentsOf: nal)
        }
        if payload.isEmpty { return }

        var blockBuffer: CMBlockBuffer?
        let status = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: payload.count,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: payload.count,
            flags: 0,
            blockBufferOut: &blockBuffer
        )
        guard status == kCMBlockBufferNoErr, let blockBuffer else {
            fail("CMBlockBufferCreateWithMemoryBlock failed: \(status)")
            return
        }
        payload.withUnsafeBytes { raw in
            _ = CMBlockBufferReplaceDataBytes(
                with: raw.baseAddress!, blockBuffer: blockBuffer,
                offsetIntoDestination: 0, dataLength: payload.count)
        }

        var sampleBuffer: CMSampleBuffer?
        var timing = CMSampleTimingInfo(
            duration: CMTime(value: 1, timescale: 24_000),
            presentationTimeStamp: CMTime(value: CMTimeValue(timestamp), timescale: 24_000),
            decodeTimeStamp: .invalid
        )
        var sampleSize = payload.count
        let sampleStatus = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: blockBuffer,
            formatDescription: formatDescription,
            sampleCount: 1,
            sampleTimingEntryCount: 1,
            sampleTimingArray: &timing,
            sampleSizeEntryCount: 1,
            sampleSizeArray: &sampleSize,
            sampleBufferOut: &sampleBuffer
        )
        guard sampleStatus == noErr, let sampleBuffer else {
            fail("CMSampleBufferCreateReady failed: \(sampleStatus)")
            return
        }

        let decodeStatus = VTDecompressionSessionDecodeFrame(
            session, sampleBuffer: sampleBuffer, flags: [],
            infoFlagsOut: nil
        ) { [weak self] status, flags, imageBuffer, pts, _ in
            guard let self else { return }
            // VideoToolbox calls this on its own thread; serialize all mutable
            // decoder state and delivery on the decoder queue.
            self.queue.async { [weak self] in
                guard let self, !self.invalidated else { return }
                if status != noErr {
                    self.fail("VTDecompressionSessionDecodeFrame: \(status) flags \(flags.rawValue)")
                    return
                }
                if let imageBuffer {
                    self.frameCount += 1
                    self.onFrame?(imageBuffer, pts)
                }
            }
        }
        if decodeStatus != noErr {
            fail("VTDecompressionSessionDecodeFrame call failed: \(decodeStatus)")
            if isKeyframe {
                // A failed keyframe may mean the session is stale; rebuild next time.
                rebuildSessionIfPossible()
            }
        }
    }

    private func rebuildSessionIfPossible() {
        guard let vps, let sps, let pps else { return }
        var description: CMFormatDescription?
        let status = vps.withUnsafeBufferPointer { vp in
            sps.withUnsafeBufferPointer { sp in
                pps.withUnsafeBufferPointer { pp in
                    CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        allocator: kCFAllocatorDefault,
                        parameterSetCount: 3,
                        parameterSetPointers: [vp.baseAddress!, sp.baseAddress!, pp.baseAddress!],
                        parameterSetSizes: [vps.count, sps.count, pps.count],
                        nalUnitHeaderLength: 4,
                        extensions: nil,
                        formatDescriptionOut: &description
                    )
                }
            }
        }
        guard status == noErr, let description else {
            fail("CMVideoFormatDescriptionCreateFromHEVCParameterSets failed: \(status)")
            formatDescription = nil
            return
        }
        // Ask VideoToolbox for BGRA output: the Metal renderer uploads it
        // straight into its bgra8Unorm texture. (The stream itself is HEVC
        // RExt 4:4:4; VideoToolbox does the colour conversion.)
        let attrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA,
            kCVPixelBufferIOSurfacePropertiesKey: [String: Any](),
        ]
        var newSession: VTDecompressionSession?
        let sessionStatus = VTDecompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            formatDescription: description,
            decoderSpecification: nil,
            imageBufferAttributes: attrs as CFDictionary,
            outputCallback: nil,
            decompressionSessionOut: &newSession
        )
        guard sessionStatus == noErr, let newSession else {
            fail("VTDecompressionSessionCreate failed: \(sessionStatus)")
            formatDescription = nil
            return
        }
        if let session {
            VTDecompressionSessionInvalidate(session)
        }
        self.formatDescription = description
        self.session = newSession
    }

    private func fail(_ message: String) {
        lastError = message
        Self.log.error("\(message, privacy: .public)")
    }

    /// Split length-prefixed NAL units (4-byte big-endian lengths).
    static func splitLengthPrefixed(_ data: Data) -> [[UInt8]] {
        var nals: [[UInt8]] = []
        var offset = 0
        let bytes = [UInt8](data)
        while offset + 4 <= bytes.count {
            let len = (Int(bytes[offset]) << 24) | (Int(bytes[offset + 1]) << 16)
                | (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
            offset += 4
            guard len > 0, offset + len <= bytes.count else { break }
            nals.append(Array(bytes[offset..<offset + len]))
            offset += len
        }
        return nals
    }
}
