// SPDX-License-Identifier: Apache-2.0
import AudioToolbox
import CoreAudio
import DRPFFI
import Foundation

/// AudioToolbox AAC-ELD decoder for the Adaptive media stream.
///
/// The Mac sends AAC-ELD (MPEG-4 object type 39), 48 kHz stereo, 480-sample
/// access units (10 ms), one per RTP packet. The AudioSpecificConfig is
/// `F8 E6 50 00` (object type 39, 48 kHz, stereo, 480-sample frames), which
/// the Mac never sends on the wire.
///
/// `@unchecked Sendable`: every mutable field is touched only on `queue`
/// (decode and invalidate both hop onto it), so the class is safe to capture
/// in the `@Sendable` queue closures.
final class AACELDDecoder: @unchecked Sendable {
    /// Called with decoded PCM (float32 interleaved stereo, 48 kHz).
    var onSamples: (([Float], Int) -> Void)?

    /// AudioSpecificConfig: object type 39 (AAC-ELD), 48 kHz, stereo, 480 samples.
    static let audioSpecificConfig: [UInt8] = [0xF8, 0xE6, 0x50, 0x00]
    static let sampleRate: Double = 48_000
    static let channels = 2
    static let frameSamples = 480

    private var converter: AudioConverterRef?
    private let queue = DispatchQueue(label: "com.drp.portal.aac-eld-decoder")
    private(set) var lastError: String?
    private var packetCount = 0
    private var currentInput = Data()
    private var invalidated = false

    /// Feed one AAC-ELD access unit.
    func decode(data: Data) {
        queue.async { [weak self] in
            self?.decodeOnQueue(data: data)
        }
    }

    func begin() {
        queue.sync {
            if let converter {
                AudioConverterDispose(converter)
            }
            converter = nil
            currentInput = Data()
            packetCount = 0
            lastError = nil
            onSamples = nil
            invalidated = false
        }
    }

    func invalidate() {
        queue.sync {
            if let converter {
                AudioConverterDispose(converter)
            }
            converter = nil
            currentInput = Data()
            onSamples = nil
            invalidated = true
        }
    }

    private func makeConverter() -> AudioConverterRef? {
        var inputDescription = AudioStreamBasicDescription(
            mSampleRate: Self.sampleRate,
            mFormatID: kAudioFormatMPEG4AAC_ELD,
            mFormatFlags: 0,
            mBytesPerPacket: 0,
            mFramesPerPacket: UInt32(Self.frameSamples),
            mBytesPerFrame: 0,
            mChannelsPerFrame: UInt32(Self.channels),
            mBitsPerChannel: 0,
            mReserved: 0
        )
        var outputDescription = AudioStreamBasicDescription(
            mSampleRate: Self.sampleRate,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked,
            mBytesPerPacket: UInt32(Self.channels * MemoryLayout<Float>.size),
            mFramesPerPacket: 1,
            mBytesPerFrame: UInt32(Self.channels * MemoryLayout<Float>.size),
            mChannelsPerFrame: UInt32(Self.channels),
            mBitsPerChannel: 32,
            mReserved: 0
        )
        var desc: AudioConverterRef?
        let status = AudioConverterNew(&inputDescription, &outputDescription, &desc)
        guard status == noErr, let desc else {
            lastError = "AudioConverterNew failed: \(status)"
            return nil
        }
        // Magic cookie = AudioSpecificConfig.
        Self.audioSpecificConfig.withUnsafeBufferPointer { ptr in
            _ = AudioConverterSetProperty(
                desc,
                kAudioConverterDecompressionMagicCookie,
                UInt32(ptr.count),
                ptr.baseAddress!
            )
        }
        return desc
    }

    private func decodeOnQueue(data: Data) {
        guard !invalidated else { return }
        if converter == nil {
            converter = makeConverter()
        }
        guard let converter else { return }
        currentInput = data
        packetCount += 1

        var outBuffer = [Float](repeating: 0, count: Self.frameSamples * Self.channels)
        var packetsDecoded: UInt32 = 0
        // The converter writes through `mData`, so the buffer's pointer must
        // outlive the call: take it from `withUnsafeMutableBufferPointer`
        // rather than passing `&outBuffer` (a temporary pointer).
        let status: OSStatus = outBuffer.withUnsafeMutableBufferPointer { out in
            var outDesc = AudioBufferList(
                mNumberBuffers: 1,
                mBuffers: AudioBuffer(
                    mNumberChannels: UInt32(Self.channels),
                    mDataByteSize: UInt32(out.count * MemoryLayout<Float>.size),
                    mData: out.baseAddress
                )
            )
            return withUnsafeMutablePointer(to: &outDesc) { ablPtr in
                AudioConverterFillComplexBuffer(
                    converter,
                    Self.inputProc,
                    Unmanaged.passUnretained(self).toOpaque(),
                    &packetsDecoded,
                    ablPtr,
                    nil
                )
            }
        }
        if status != noErr {
            lastError = "AudioConverterFillComplexBuffer failed: \(status)"
            return
        }
        if packetsDecoded > 0 {
            onSamples?(outBuffer, Int(packetsDecoded) * Self.frameSamples)
        }
    }

    /// AudioConverter input callback: hands the current access unit to the
    /// converter exactly once.
    private static let inputProc: AudioConverterComplexInputDataProc = {
        _, ioNumberDataPackets, ioData, _, userData in
        guard let userData else { return noErr }
        let decoder = Unmanaged<AACELDDecoder>.fromOpaque(userData).takeUnretainedValue()
        return decoder.provideInput(ioNumberDataPackets: ioNumberDataPackets, ioData: ioData)
    }

    private func provideInput(
        ioNumberDataPackets: UnsafeMutablePointer<UInt32>,
        ioData: UnsafeMutablePointer<AudioBufferList>
    ) -> OSStatus {
        guard !currentInput.isEmpty else {
            ioNumberDataPackets.pointee = 0
            return noErr
        }
        let data = currentInput
        currentInput = Data()
        ioNumberDataPackets.pointee = 1
        let buffers = UnsafeMutableAudioBufferListPointer(ioData)
        guard !buffers.isEmpty else {
            ioNumberDataPackets.pointee = 0
            return noErr
        }
        data.withUnsafeBytes { raw in
            if let base = raw.baseAddress, let dst = buffers[0].mData {
                memcpy(dst, base, min(data.count, Int(buffers[0].mDataByteSize)))
            }
        }
        buffers[0].mDataByteSize = UInt32(data.count)
        return noErr
    }
}
