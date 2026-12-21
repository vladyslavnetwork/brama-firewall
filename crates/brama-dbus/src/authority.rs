// SPDX-License-Identifier: GPL-3.0-or-later
//! Non-interactive polkit checks (docs/architecture.md, «Рівні доступу», rule 2).
//!
//! The subject is this process's own unique name on the system bus, the same
//! sender firewalld checks. polkit keeps a retained authorization per process
//! (docs/recon.md §8), so the answer is valid for every connection of the
//! process.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use brama_core::keep::KeepClock;
use brama_core::{AccessLevel, AuthorizationChecks};
use futures_util::StreamExt;

use crate::proxies::polkit_authority::AuthorityProxy;
use crate::{Error, EventStream, Result};

/// polkit actions of firewalld that matter to the access level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirewallAction {
    Info,
    ConfigInfo,
    Config,
    All,
}

impl FirewallAction {
    pub fn id(self) -> &'static str {
        match self {
            Self::Info => "org.fedoraproject.FirewallD1.info",
            Self::ConfigInfo => "org.fedoraproject.FirewallD1.config.info",
            Self::Config => "org.fedoraproject.FirewallD1.config",
            Self::All => "org.fedoraproject.FirewallD1.all",
        }
    }
}

/// Result of one non-interactive `CheckAuthorization`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Check {
    /// Authorized, and for long enough to read everything.
    pub authorized: bool,
    /// Authorized only thanks to a retained (temporary) authorization, i.e.
    /// after a password; it will expire.
    pub temporary: bool,
}

pub trait AuthorityBackend {
    /// `CheckAuthorization` with flags = 0: never shows a dialog.
    fn check(&self, action: FirewallAction) -> impl Future<Output = Result<Check>>;

    /// Emits whenever polkit's authorizations may have changed (a retained
    /// authorization was obtained or expired, the policy changed).
    fn changes(&self) -> impl Future<Output = Result<EventStream<()>>>;

    fn access_level(&self) -> impl Future<Output = Result<AccessLevel>> {
        async {
            let config_info = self.check(FirewallAction::ConfigInfo).await?;
            let config = self.check(FirewallAction::Config).await?;
            Ok(AccessLevel::from_checks(AuthorizationChecks {
                config_info: config_info.authorized,
                config: config.authorized,
            }))
        }
    }

    /// The administrator chose firewalld's desktop polkit policy: runtime
    /// contents are readable without a password, not just after «Unlock».
    fn desktop_policy(&self) -> impl Future<Output = Result<bool>> {
        async {
            let check = self.check(FirewallAction::ConfigInfo).await?;
            Ok(check.authorized && !check.temporary)
        }
    }
}

const POLKIT: &str = "org.freedesktop.PolicyKit1";
const AUTHORITY_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const TEMPORARY_AUTHORIZATION: &str = "polkit.temporary_authorization_id";

#[derive(Debug, Clone)]
pub struct PolkitAuthority {
    connection: zbus::Connection,
    clock: Arc<Mutex<KeepClock>>,
}

impl PolkitAuthority {
    /// `keep` is how long polkit keeps an authorization
    /// ([`brama_core::keep::keep_time`]).
    pub fn new(connection: zbus::Connection, keep: Duration) -> Self {
        Self {
            connection,
            clock: Arc::new(Mutex::new(KeepClock::new(keep))),
        }
    }

    async fn proxy(&self) -> Result<AuthorityProxy<'static>> {
        Ok(AuthorityProxy::builder(&self.connection)
            .destination(POLKIT)
            .path(AUTHORITY_PATH)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?)
    }
}

impl AuthorityBackend for PolkitAuthority {
    async fn check(&self, action: FirewallAction) -> Result<Check> {
        let name = self
            .connection
            .unique_name()
            .ok_or_else(|| Error::InvalidData {
                service: "D-Bus",
                detail: "connection has no unique name".into(),
            })?
            .to_string();
        let name = zbus::Variant::from(name.as_str());
        let subject = ("system-bus-name", HashMap::from([("name", &name)]));
        let ((authorized, _challenge, details),) = self
            .proxy()
            .await?
            .check_authorization(&subject, action.id(), HashMap::new(), 0, "")
            .await?;
        let kept = details.get(TEMPORARY_AUTHORIZATION).filter(|_| authorized);
        // One about to end counts as ended: firewalld would ask for the
        // password in the middle of a read.
        let lasts = kept.is_none_or(|id| {
            self.clock
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lasts(id, Instant::now())
        });
        Ok(Check {
            authorized: authorized && lasts,
            temporary: kept.is_some() && lasts,
        })
    }

    async fn changes(&self) -> Result<EventStream<()>> {
        let stream = self.proxy().await?.receive_changed().await?;
        Ok(stream.map(|_| ()).boxed())
    }
}
