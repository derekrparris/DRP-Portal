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
    private var started = false
    private let lock = NSLock()

    /// Start the audio engine lazily on the first frame.
    func play(samples: [Float], frames: Int) {
        lock.lock()
        defer { lock.unlock() }
        guard frames > 0, samples.count >= frames * 2 else { return }
        if !started {
            let format = AVAudioFormat(
                commonFormat: .pcmFormatFloat32,
                sampleRate: 48_000,
                channels: 2,
                interleaved: false
            )!
            self.format = format
            engine.attach(player)
            engine.connect(player, to: engine.mainMixerNode, format: format)
            do {
                try engine.start()
            } catch {
                return
            }
            player.play()
            started = true
        }
        guard let format,
              let buffer = AVAudioPCMBuffer(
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
