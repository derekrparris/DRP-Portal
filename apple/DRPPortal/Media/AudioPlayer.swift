// SPDX-License-Identifier: Apache-2.0
import AVFoundation
import Foundation

/// Plays decoded AAC-ELD PCM (float32, 48 kHz, stereo) with AVAudioEngine.
///
/// The `AACELDDecoder` produces 480-sample frames (10 ms); each is scheduled as
/// a buffer on an `AVAudioPlayerNode` fed by an `AVAudioEngine` running at
/// 48 kHz stereo.
final class AudioPlayer {
    private let engine = AVAudioEngine()
    private let player = AVAudioPlayerNode()
    private var format: AVAudioFormat?
    private var attached = false
    private var started = false
    private let lock = NSLock()

    /// Start the audio engine lazily on the first frame.
    func play(samples: [Float], frames: Int) {
        lock.lock()
        defer { lock.unlock() }
        guard frames > 0, samples.count >= frames * 2 else { return }
        if format == nil {
            format = AVAudioFormat(
                commonFormat: .pcmFormatFloat32,
                sampleRate: 48_000,
                channels: 2,
                interleaved: false
            )
        }
        guard let format else { return }
        if !started {
            // Attach/connect only once: stop() leaves the graph in place and
            // attaching an already-attached node raises an ObjC exception.
            if !attached {
                engine.attach(player)
                engine.connect(player, to: engine.mainMixerNode, format: format)
                attached = true
            }
            do {
                try engine.start()
            } catch {
                return
            }
            player.play()
            started = true
        }
        guard let buffer = AVAudioPCMBuffer(
            pcmFormat: format, frameCapacity: AVAudioFrameCount(frames))
        else { return }
        buffer.frameLength = AVAudioFrameCount(frames)
        let channels = buffer.floatChannelData!
        for i in 0..<frames {
            channels[0][i] = samples[i * 2]
            channels[1][i] = samples[i * 2 + 1]
        }
        player.scheduleBuffer(buffer, completionHandler: nil)
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        if started {
            player.stop()
            engine.stop()
            started = false
        }
    }
}
