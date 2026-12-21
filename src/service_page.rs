// SPDX-License-Identifier: GPL-3.0-or-later
//! «Details» of a service: what it opens, on which networks, who uses it,
//! and what can be done with it.

use std::rc::Rc;

use adw::prelude::*;
use brama_core::{
    Access, AccessLevel, Exposure, OwnRule, Port, ZoneChoice, ZoneItem, ZoneRules, ZoneTarget,
    group_listeners, programs,
};
use brama_dbus::{AuthorityBackend, Error, FirewallBackend, ServiceInfo};
use brama_sys::Snapshot;
use gettextrs::gettext;
use gtk::glib;

use crate::actions::Host;
use crate::backends::Backends;
use crate::detail_page::{BramaDetailPage, button_row, property_row};
use crate::labels;
use crate::{rule_dialogs, service_dialogs};

/// Everything one rendering depends on.
#[derive(Debug, Clone)]
struct Data {
    info: ServiceInfo,
    /// The rules in effect for the three types.
    rules: Vec<(ZoneChoice, ZoneRules)>,
    /// Programs that wait for connections on the service's ports.
    users: Vec<(String, Exposure)>,
    /// Made by the user; `None` while that is hidden.
    own: Option<bool>,
}

/// Opens the page over `from`. `zone` is the network type the user looks at,
/// if it is one Brama changes.
pub fn open(
    from: &impl IsA<gtk::Widget>,
    backends: &Rc<Backends>,
    name: &str,
    title: &str,
    zone: Option<ZoneChoice>,
) {
    let name = name.to_owned();
    let state = backends.clone();
    BramaDetailPage::open(from, backends, title, move |page| {
        let backends = state.clone();
        let name = name.clone();
        glib::spawn_future_local(glib::clone!(
            #[weak]
            page,
            async move {
                match load(&backends, &name).await {
                    Ok(Some(data)) => {
                        page.show(format!("{data:?}"), || {
                            groups(&page, &backends, &data, zone)
                        });
                    }
                    // Deleted meanwhile, or locked: nothing to show.
                    Ok(None) => page.leave(),
                    Err(err) => crate::actions::tell_failure(
                        &page,
                        &gettext("Could not read the service: {error}"),
                        &err,
                    ),
                }
            }
        ));
    });
}

async fn load(backends: &Backends, name: &str) -> brama_dbus::Result<Option<Data>> {
    let access = backends.authority.access_level().await?;
    if !access.can_read_runtime() {
        return Ok(None);
    }
    let info = match backends.firewall.service_info(name).await {
        Ok(info) => info,
        Err(Error::Firewall { code, .. }) if code == "INVALID_SERVICE" => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut rules = Vec::new();
    for choice in ZoneChoice::ALL {
        match backends.firewall.zone_rules_runtime(choice.zone()).await {
            Ok(zone) => rules.push((choice, zone)),
            Err(Error::Firewall { code, .. }) if code == "INVALID_ZONE" => {}
            Err(err) => return Err(err),
        }
    }
    let own = if access == AccessLevel::Unlocked {
        let names = brama_dbus::own_services(&backends.firewall, &backends.services).await?;
        Some(names.iter().any(|n| n == name))
    } else {
        None
    };
    let users = match backends.read_sockets().await {
        Ok(snapshot) => {
            let (_, firewall) = brama_dbus::load_firewall_state(
                &backends.firewall,
                &backends.authority,
                &backends.services,
            )
            .await?;
            backends
                .names
                .load(&backends.systemd, &snapshot.listeners)
                .await;
            users(backends, &info.ports, &snapshot, &firewall)
        }
        Err(err) => {
            eprintln!("brama-firewall: {err}");
            Vec::new()
        }
    };
    Ok(Some(Data {
        info,
        rules,
        users,
        own,
    }))
}

fn users(
    backends: &Backends,
    ports: &[Port],
    snapshot: &Snapshot,
    firewall: &brama_core::FirewallState,
) -> Vec<(String, Exposure)> {
    let groups = group_listeners(&snapshot.listeners, &snapshot.interfaces, firewall)
        .into_iter()
        .filter(|g| {
            let socket = &g.first.socket;
            ports
                .iter()
                .any(|p| p.protocol == socket.protocol && (p.start..=p.end).contains(&socket.port))
        })
        .collect();
    programs(groups)
        .iter()
        .filter_map(|p| Some((backends.names.program(p.first()?), p.exposure)))
        .collect()
}

/// Whether and for whom the service is open in a zone.
fn openness(name: &str, rules: &ZoneRules) -> String {
    if rules.target == ZoneTarget::Accept {
        return gettext("Open, as everything is let in");
    }
    if rules.services.iter().any(|s| s == name) {
        return gettext("Open for everyone on the network");
    }
    let from: Vec<String> = rules
        .own_rules()
        .iter()
        .filter_map(|rule| match rule {
            OwnRule::AllowFrom {
                source,
                access: Access::Service(service),
            } if service.as_str() == name => Some(source.to_string()),
            _ => None,
        })
        .collect();
    if from.is_empty() {
        gettext("Closed")
    } else {
        gettext("Open only for {sources}").replace("{sources}", &from.join(", "))
    }
}

fn groups(
    page: &BramaDetailPage,
    backends: &Rc<Backends>,
    data: &Data,
    zone: Option<ZoneChoice>,
) -> Vec<adw::PreferencesGroup> {
    let info = &data.info;
    let host = Host::new(page, BramaDetailPage::refresh);
    let mut groups = Vec::new();

    let actions = adw::PreferencesGroup::new();
    if let Some(choice) = zone {
        let row = button_row(
            &gettext("Allow Only From…"),
            glib::clone!(
                #[strong]
                host,
                #[strong]
                backends,
                #[strong(rename_to = name)]
                info.name,
                move |_| rule_dialogs::allow_from(
                    host.clone(),
                    backends.clone(),
                    choice.zone().to_owned(),
                    ZoneItem::Service(name.clone()),
                )
            ),
        );
        actions.add(&row);
    }
    let copy = button_row(
        &gettext("Create a Service Based on This…"),
        glib::clone!(
            #[strong]
            host,
            #[strong]
            backends,
            #[strong(rename_to = name)]
            info.name,
            move |_| service_dialogs::create(
                host.clone(),
                backends.clone(),
                Some(name.clone()),
                zone.map(|z| z.zone().to_owned()),
            )
        ),
    );
    actions.add(&copy);
    if data.own == Some(true) {
        let title = labels::service(&info.name, info.short.as_deref());
        let delete = button_row(
            &gettext("Delete This Service…"),
            glib::clone!(
                #[strong]
                host,
                #[strong]
                backends,
                #[strong(rename_to = name)]
                info.name,
                #[weak]
                page,
                move |_| service_dialogs::delete(
                    host.clone(),
                    backends.clone(),
                    name.clone(),
                    &title,
                    glib::clone!(
                        #[weak]
                        page,
                        move || page.leave()
                    ),
                )
            ),
        );
        delete.add_css_class("destructive-action");
        actions.add(&delete);
    }

    if !data.rules.is_empty() {
        let group = adw::PreferencesGroup::builder()
            .title(gettext("Where It Is Open"))
            .build();
        for (choice, rules) in &data.rules {
            group.add(
                &adw::ActionRow::builder()
                    .title(labels::zone_choice(*choice))
                    .subtitle(openness(&info.name, rules))
                    .use_markup(false)
                    .build(),
            );
        }
        groups.push(group);
    }

    let group = adw::PreferencesGroup::builder()
        .title(gettext("Programs That Use It"))
        .build();
    if data.users.is_empty() {
        group.add(
            &adw::ActionRow::builder()
                .title(gettext("No program uses it now"))
                .subtitle(gettext("Nothing answers, even where the service is open"))
                .build(),
        );
    }
    for (program, exposure) in &data.users {
        let row = adw::ActionRow::builder()
            .title(program)
            .subtitle(labels::exposure(*exposure))
            .use_markup(false)
            .activatable(true)
            .action_name("win.show-page")
            .action_target(&"listeners".to_variant())
            .build();
        row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        group.add(&row);
    }
    groups.push(group);
    groups.push(actions);

    let group = adw::PreferencesGroup::builder()
        .title(gettext("Technical Details"))
        .build();
    let ports: Vec<String> = info.ports.iter().map(ToString::to_string).collect();
    if !ports.is_empty() {
        group.add(&property_row(&gettext("Ports"), &ports.join(", ")));
    }
    if !info.protocols.is_empty() {
        group.add(&property_row(
            &gettext("Protocols"),
            &info.protocols.join(", "),
        ));
    }
    group.add(&property_row(&gettext("Name in firewalld"), &info.name));
    if let Some(text) = info.description.as_deref().filter(|d| !d.is_empty()) {
        group.add(&property_row(
            &gettext("Description"),
            &text.split_whitespace().collect::<Vec<_>>().join(" "),
        ));
    }
    groups.push(group);
    groups
}
