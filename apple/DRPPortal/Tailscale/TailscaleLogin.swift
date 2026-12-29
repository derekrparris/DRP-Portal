// SPDX-License-Identifier: Apache-2.0
import AuthenticationServices
import UIKit

/// Presents the Tailscale auth URL in an `ASWebAuthenticationSession`.
///
/// Tailscale's login flow ends on console.tailscale.com and never redirects
/// back to the app, so there is no callback URL to wait for: the session is
/// created with a nil callback scheme and dismissed by `cancel()` as soon as
/// the node reports `Running` (polled through `TailscaleManager.waitRunning`).
@MainActor
final class TailscaleLoginPresenter: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    /// Open `url`. Returns `false` when the session could not be started.
    @discardableResult
    func present(url: URL) -> Bool {
        cancel()
        let session = Self.makeSession(url: url)
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = false
        guard session.start() else {
            return false
        }
        self.session = session
        return true
    }

    /// Dismiss the auth sheet (e.g. once the node is Running).
    func cancel() {
        session?.cancel()
        session = nil
    }

    /// Build the session outside the main actor: `ASWebAuthenticationSession`'s
    /// completion handler is a plain ObjC block, and a closure literal written
    /// in a `@MainActor` context would inherit that isolation and trip the
    /// executor precondition when the system calls it off the main thread.
    nonisolated private static func makeSession(url: URL) -> ASWebAuthenticationSession {
        ASWebAuthenticationSession(url: url, callbackURLScheme: nil) { _, _ in
            // The user may finish or dismiss the browser at any time; the node
            // state is the source of truth and is polled separately.
        }
    }

    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        // Called on the main thread; fetch the key window synchronously.
        MainActor.assumeIsolated {
            UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap(\.windows)
                .first(where: \.isKeyWindow)
                ?? UIWindow()
        }
    }
}
