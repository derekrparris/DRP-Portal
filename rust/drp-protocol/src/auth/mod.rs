// SPDX-License-Identifier: Apache-2.0
//! Authentication branches for RFB and Apple Screen Sharing.
//!
//! Supported: None (1), VNC-DES (2), Apple DH (30), Apple SRP (33 / 36).
//! Kerberos (35) is recognised and skipped.

pub mod apple_dh;
pub mod apple_srp;
pub mod srp;
pub mod vnc;

use crate::handshake::SecurityType;

/// Credentials for a session. Held in memory only; never logged.
#[derive(Clone, Default)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// User preference for which auth branch to negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthPreference {
    /// Pick the strongest branch the server offers.
    #[default]
    Auto,
    /// Apple account authentication (SRP 36/33, then DH 30).
    Account,
    /// Classic VNC password (type 2).
    VncPassword,
}

/// Negotiated authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    None,
    VncAuth,
    AppleDh,
    AppleRsaSrp,
    AppleDirectSrp,
}

impl AuthMethod {
    pub fn security_type(self) -> SecurityType {
        match self {
            AuthMethod::None => SecurityType::None,
            AuthMethod::VncAuth => SecurityType::VncAuth,
            AuthMethod::AppleDh => SecurityType::AppleDh,
            AuthMethod::AppleRsaSrp => SecurityType::AppleRsaSrp,
            AuthMethod::AppleDirectSrp => SecurityType::AppleDirectSrp,
        }
    }

    pub fn name(self) -> &'static str {
        self.security_type().name()
    }
}

/// Choose an auth branch from the server's advertised list.
///
/// Auto order: RSA-SRP (33) → Apple DH (30) → Direct SRP (36) → VNC-DES (2) → None (1).
///
/// 33 is preferred because it is the branch macOS 15+ uses for account auth
/// and is verified against a live `screensharingd`. Direct SRP (36) is kept
/// as a fallback: its cleartext identity envelope framing is not yet confirmed
/// against a live server.
pub fn negotiate(offered: &[SecurityType], pref: AuthPreference) -> Option<AuthMethod> {
    let has = |t: SecurityType| offered.contains(&t);
    match pref {
        AuthPreference::Auto => {
            if has(SecurityType::AppleRsaSrp) {
                Some(AuthMethod::AppleRsaSrp)
            } else if has(SecurityType::AppleDh) {
                Some(AuthMethod::AppleDh)
            } else if has(SecurityType::AppleDirectSrp) {
                Some(AuthMethod::AppleDirectSrp)
            } else if has(SecurityType::VncAuth) {
                Some(AuthMethod::VncAuth)
            } else if has(SecurityType::None) {
                Some(AuthMethod::None)
            } else {
                None
            }
        }
        AuthPreference::Account => {
            if has(SecurityType::AppleRsaSrp) {
                Some(AuthMethod::AppleRsaSrp)
            } else if has(SecurityType::AppleDh) {
                Some(AuthMethod::AppleDh)
            } else if has(SecurityType::AppleDirectSrp) {
                Some(AuthMethod::AppleDirectSrp)
            } else {
                None
            }
        }
        AuthPreference::VncPassword => {
            if has(SecurityType::VncAuth) {
                Some(AuthMethod::VncAuth)
            } else {
                None
            }
        }
    }
}

/// Errors from an authentication branch.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("no supported authentication method offered (server offered: {0:?})")]
    NoSupportedMethod(Vec<SecurityType>),
    #[error("authentication failed: {0}")]
    Failed(String),
    #[error("malformed authentication message: {0}")]
    Malformed(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_prefers_rsa_srp_over_dh_over_vnc() {
        let apple = [
            SecurityType::AppleDh,
            SecurityType::AppleRsaSrp,
            SecurityType::AppleDirectSrp,
            SecurityType::AppleKerberos,
        ];
        assert_eq!(
            negotiate(&apple, AuthPreference::Auto),
            Some(AuthMethod::AppleRsaSrp)
        );
        assert_eq!(
            negotiate(&[SecurityType::AppleDirectSrp], AuthPreference::Auto),
            Some(AuthMethod::AppleDirectSrp)
        );
        assert_eq!(
            negotiate(&apple[..1], AuthPreference::Auto),
            Some(AuthMethod::AppleDh)
        );
        assert_eq!(
            negotiate(
                &[SecurityType::VncAuth, SecurityType::None],
                AuthPreference::Auto
            ),
            Some(AuthMethod::VncAuth)
        );
        assert_eq!(
            negotiate(&[SecurityType::None], AuthPreference::Auto),
            Some(AuthMethod::None)
        );
    }

    #[test]
    fn account_pref_never_falls_back_to_vnc() {
        assert_eq!(
            negotiate(
                &[SecurityType::VncAuth, SecurityType::None],
                AuthPreference::Account
            ),
            None
        );
    }

    #[test]
    fn vnc_pref_only_picks_vnc() {
        assert_eq!(
            negotiate(
                &[SecurityType::AppleDh, SecurityType::VncAuth],
                AuthPreference::VncPassword
            ),
            Some(AuthMethod::VncAuth)
        );
        assert_eq!(
            negotiate(&[SecurityType::AppleDh], AuthPreference::VncPassword),
            None
        );
    }

    #[test]
    fn credentials_debug_redacts_password() {
        let c = Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        };
        let s = format!("{c:?}");
        assert!(s.contains("derek"));
        assert!(!s.contains("hunter2"));
    }
}
