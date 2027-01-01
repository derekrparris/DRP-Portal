// SPDX-License-Identifier: Apache-2.0
import DRPFFI
import Foundation
import Observation
import UIKit

/// Observable wrapper around the embedded tsnet node (`TailscaleManager`).
///
/// Lifecycle (ADR-0005): `start` is non-blocking and begins the login flow;
/// `status` polls `tailscale_status_json` for `AuthURL` / `BackendState`;
/// the UI opens `AuthURL` in `ASWebAuthenticationSession` and polls
/// `waitRunning`. The node is app-global: all sessions dial through it when
/// their host uses the Tailscale transport.
@MainActor
@Observable
final class TailscaleModel {
    /// What the UI should show.
    enum Phase: Equatable {
        case idle
        case starting
        case needsLogin(authURL: String?)
        case needsMachineAuth
        case running(ips: [String], dnsName: String)
        case stopped
        case failed(String)
    }

    private(set) var phase: Phase = .idle
    private(set) var hostname: String = ""
    private(set) var dnsName: String = ""
    private(set) var ips: [String] = []
    private(set) var peers: [TailscalePeerFfi] = []
    private(set) var authURL: String?
    private(set) var lastError: String?

    /// The app-global node. There is exactly one tsnet node per process: it
    /// owns the state-dir lock and every Tailscale-transport session dials
    /// through it.
    @MainActor static let shared = TailscaleModel()

    private let manager: TailscaleManager
    private var pollTask: Task<Void, Never>?
    private var waitTask: Task<Void, Never>?
    private var foregroundTask: Task<Void, Never>?

    init(manager: TailscaleManager = TailscaleManager()) {
        self.manager = manager
    }

    /// State directory in Application Support (excluded from backups).
    nonisolated static func stateDirectory() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        var dir = base.appendingPathComponent("tailscale", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
        return dir
    }

    /// The name this node shows up under in the Tailscale admin console.
    ///
    /// `UIDevice.current` is main-actor isolated in the current SDK, and the
    /// only caller (`start`) is main-actor too, so this stays on the actor.
    static func defaultHostname() -> String {
        let name = UIDevice.current.name
            .lowercased()
            .replacingOccurrences(of: " ", with: "-")
            .filter { $0.isLetter || $0.isNumber || $0 == "-" }
        return name.isEmpty ? "drp-portal" : "drp-portal-\(name)"
    }

    /// Start the node (or return the status of an already-running node).
    func start(controlURL: String? = nil) {
        guard phase != .starting else { return }
        phase = .starting
        lastError = nil
        let hostname = Self.defaultHostname()
        let dir = Self.stateDirectory().path
        self.hostname = hostname
        // `start` does not block; the Go side begins the login flow.
        do {
            let status = try manager.start(hostname: hostname, stateDir: dir, controlUrl: controlURL)
            apply(status)
            beginPolling()
        } catch {
            fail(error)
        }
    }

    /// Set an auth key for the next start (advanced / CI path).
    func setAuthKey(_ key: String) {
        manager.setAuthKey(key: key)
    }

    /// Refresh the status once.
    func refresh() {
        do {
            apply(try manager.status())
        } catch {
            fail(error)
        }
    }

    /// Poll `status` until the node is Running, or `timeout` elapses.
    func waitForRunning(timeout: TimeInterval = 600) {
        waitTask?.cancel()
        let manager = self.manager
        waitTask = Task { [weak self] in
            do {
                let status = try await Task.detached(priority: .userInitiated) {
                    try manager.waitRunning(timeoutMs: UInt64(timeout * 1000))
                }.value
                guard !Task.isCancelled, let self else { return }
                await MainActor.run { self.apply(status) }
            } catch {
                guard !Task.isCancelled, let self else { return }
                await MainActor.run { self.fail(error) }
            }
        }
    }

    /// Foreground hook: probe the loopback listener and restart the node if it
    /// is stale (the OS can reclaim it while suspended). Identity persists in
    /// the state dir, so no re-login is needed. The probe/restart can block
    /// for seconds, so it runs off the main actor.
    func onForeground() {
        guard phase != .idle, phase != .starting else { return }
        foregroundTask?.cancel()
        let manager = self.manager
        foregroundTask = Task { [weak self] in
            do {
                let status = try await Task.detached(priority: .userInitiated) {
                    try manager.onForeground()
                }.value
                guard !Task.isCancelled, let self else { return }
                await MainActor.run { self.apply(status) }
            } catch {
                guard !Task.isCancelled, let self else { return }
                // A stale node that cannot be revived: fall back to a fresh
                // start from the same state dir.
                await MainActor.run { self.start() }
            }
        }
    }

    /// Sign out: close the node and wipe its state directory.
    func signOut() {
        pollTask?.cancel()
        waitTask?.cancel()
        waitTask = nil
        foregroundTask?.cancel()
        foregroundTask = nil
        do {
            try manager.signOut()
            phase = .idle
            ips = []
            dnsName = ""
            peers = []
            authURL = nil
            lastError = nil
        } catch {
            fail(error)
        }
    }

    var isRunning: Bool { manager.isRunning() }

    // MARK: - Private

    private func beginPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self, !Task.isCancelled else { return }
                self.refresh()
                if case .running = self.phase { return }
            }
        }
    }

    private func apply(_ status: TailscaleStatusFfi) {
        hostname = status.hostname
        dnsName = status.dnsName
        ips = status.ips
        peers = status.peers
        authURL = status.authUrl
        switch status.state {
        case "Running":
            phase = .running(ips: status.ips, dnsName: status.dnsName)
        case "NeedsLogin":
            phase = .needsLogin(authURL: status.authUrl)
        case "NeedsMachineAuth":
            phase = .needsMachineAuth
        case "Stopped":
            phase = .stopped
        case "Starting", "NoState":
            phase = .starting
        default:
            phase = .stopped
        }
    }

    private func fail(_ error: Error) {
        lastError = error.localizedDescription
        phase = .failed(error.localizedDescription)
    }
}
