// SPDX-License-Identifier: GPL-3.0-or-later
//! Services the user makes: create, find, delete.
//!
//! firewalld keeps them in the permanent configuration and lets zones use
//! them only after a reload, which drops every runtime-only rule. The caller
//! shows those first ([`crate::runtime_only_rules`]).

use brama_core::{Layer, NewService, OwnRule, ZoneChange, ZoneItem};

use crate::listeners::ServiceCache;
use crate::{Error, FirewallBackend, Result};

/// Creates the service and reloads firewalld, so zones can use it.
pub async fn create_service<F: FirewallBackend>(firewall: &F, service: &NewService) -> Result<()> {
    firewall.add_service(service).await?;
    firewall.reload().await
}

/// The services that do not come with firewalld. Asking about each takes
/// firewalld a while, so the answer is kept until it reloads.
pub async fn own_services<F: FirewallBackend>(
    firewall: &F,
    cache: &ServiceCache,
) -> Result<Vec<String>> {
    if let Some(names) = cache.own() {
        return Ok(names);
    }
    let mut names = firewall.own_service_names().await?;
    names.sort();
    cache.set_own(names.clone());
    Ok(names)
}

/// Zones whose saved rules name the service, and those rules.
pub async fn zones_using<F: FirewallBackend>(
    firewall: &F,
    service: &str,
) -> Result<Vec<(String, Vec<ZoneItem>)>> {
    let mut using = Vec::new();
    for zone in firewall.zones().await? {
        let rules = match firewall.zone_rules_permanent(&zone).await {
            Ok(rules) => rules,
            // Exists only at runtime: gone with the reload anyway.
            Err(Error::Firewall { code, .. }) if code == "INVALID_ZONE" => continue,
            Err(err) => return Err(err),
        };
        let mut items = Vec::new();
        if rules.services.iter().any(|s| s == service) {
            items.push(ZoneItem::Service(service.to_owned()));
        }
        items.extend(
            rules
                .own_rules()
                .into_iter()
                .filter(|rule| names(rule, service))
                .map(ZoneItem::Rule),
        );
        if !items.is_empty() {
            using.push((zone, items));
        }
    }
    Ok(using)
}

fn names(rule: &OwnRule, service: &str) -> bool {
    matches!(
        rule,
        OwnRule::AllowFrom { access: brama_core::Access::Service(name), .. }
            if name.as_str() == service
    )
}

/// Deletes the service: first the saved rules that name it, because
/// firewalld would complain about them on every start, then the service
/// itself, then a reload.
pub async fn delete_service<F: FirewallBackend>(firewall: &F, service: &str) -> Result<()> {
    for (zone, items) in zones_using(firewall, service).await? {
        for item in items {
            let change = ZoneChange {
                layer: Layer::Permanent,
                item,
                enable: false,
                timeout: None,
            };
            match firewall.apply_change(&zone, &change).await {
                Ok(()) => {}
                Err(Error::Firewall { code, .. }) if code == "NOT_ENABLED" => {}
                Err(err) => return Err(err),
            }
        }
    }
    firewall.remove_service(service).await?;
    firewall.reload().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::apply_action;
    use crate::mock::MockFirewall;
    use brama_core::{Access, Layered, ServiceName, Source, ZoneAction, ZoneRules, parse_ports};
    use futures_executor::block_on;

    fn service(name: &str) -> NewService {
        NewService {
            name: ServiceName::new(name).expect("a name"),
            short: "SSH on 2222".into(),
            description: String::new(),
            ports: parse_ports("2222").expect("ports"),
        }
    }

    fn only_from(name: &str) -> OwnRule {
        OwnRule::AllowFrom {
            source: Source::parse("10.0.0.0/8").expect("a source"),
            access: Access::Service(ServiceName::new(name).expect("a name")),
        }
    }

    fn firewall() -> MockFirewall {
        let fw = MockFirewall::default();
        fw.set_zone("home", Layered::default());
        fw.set_zone("public", Layered::default());
        fw
    }

    #[test]
    fn a_service_from_start_to_end() {
        let fw = firewall();
        block_on(create_service(&fw, &service("ssh-2222"))).expect("creates");
        let info = block_on(fw.service_info("ssh-2222")).expect("the runtime knows it");
        assert_eq!(info.ports[0].to_string(), "2222/tcp");

        // The same name again.
        let again = block_on(create_service(&fw, &service("ssh-2222")));
        assert!(matches!(again, Err(Error::Firewall { code, .. }) if code == "NAME_CONFLICT"));

        for (zone, item) in [
            ("home", ZoneItem::Service("ssh-2222".into())),
            ("public", ZoneItem::Rule(only_from("ssh-2222"))),
            ("public", ZoneItem::Rule(only_from("ssh"))),
        ] {
            let failures = block_on(apply_action(&fw, zone, &ZoneAction::Enable(item)));
            assert!(failures.is_empty());
        }
        let using = block_on(zones_using(&fw, "ssh-2222")).expect("reads");
        let zones: Vec<&str> = using.iter().map(|(zone, _)| zone.as_str()).collect();
        assert_eq!(zones, ["home", "public"]);

        block_on(delete_service(&fw, "ssh-2222")).expect("deletes");
        assert!(block_on(fw.service_info("ssh-2222")).is_err());
        for rules in [
            fw.zone_layers("home").runtime,
            fw.zone_layers("home").permanent,
        ] {
            assert!(rules.services.is_empty());
        }
        // Rules of other services stay.
        assert_eq!(
            fw.zone_layers("public").runtime.own_rules(),
            [only_from("ssh")]
        );
    }

    #[test]
    fn services_of_firewalld_cannot_be_deleted() {
        let fw = firewall();
        fw.set_services("home", &["ssh"]);
        assert!(block_on(fw.remove_service("ssh")).is_err());
    }

    #[test]
    fn own_services_are_asked_once() {
        let fw = firewall();
        block_on(create_service(&fw, &service("b"))).expect("creates");
        block_on(create_service(&fw, &service("a"))).expect("creates");
        let cache = ServiceCache::default();
        let calls = fw.config_calls();
        for _ in 0..2 {
            assert_eq!(
                block_on(own_services(&fw, &cache)).expect("reads"),
                ["a", "b"]
            );
        }
        assert_eq!(fw.config_calls() - calls, 1);
        cache.clear();
        block_on(own_services(&fw, &cache)).expect("reads");
        assert_eq!(fw.config_calls() - calls, 2);
    }

    #[test]
    fn rules_go_to_both_layers_or_only_for_a_while() {
        let fw = firewall();
        let block = OwnRule::Block {
            source: Source::parse("10.0.0.5").expect("a source"),
        };
        let item = ZoneItem::Rule(block.clone());
        assert!(block_on(apply_action(&fw, "home", &ZoneAction::Enable(item.clone()))).is_empty());
        let layers = fw.zone_layers("home");
        assert_eq!(layers.runtime.own_rules(), std::slice::from_ref(&block));
        assert_eq!(layers.permanent.own_rules(), std::slice::from_ref(&block));

        assert!(
            block_on(apply_action(
                &fw,
                "home",
                &ZoneAction::Disable(item.clone())
            ))
            .is_empty()
        );
        assert_eq!(fw.zone_layers("home"), Layered::<ZoneRules>::default());

        let failures = block_on(apply_action(
            &fw,
            "public",
            &ZoneAction::OpenFor(item, 3600),
        ));
        assert!(failures.is_empty());
        let layers = fw.zone_layers("public");
        assert_eq!(layers.runtime.own_rules(), [block]);
        assert!(layers.permanent.own_rules().is_empty());
        let (_, change) = fw.changes().pop().expect("a change");
        assert_eq!(change.timeout, Some(3600));
    }
}
