// SPDX-License-Identifier: GPL-3.0-or-later
//! «Details» of a program that waits for connections: every address it
//! waits on, and for each network whether it gets in and why.

use std::collections::HashMap;
use std::rc::Rc;

use adw::prelude::*;
use brama_core::{
    AccessLevel, Exposure, FirewallState, InterfaceVerdict, Listener, ListenerFix, ListenerGroup,
    Path, Program, ProgramKey, Reason, ServicePorts, ZoneItem, also_closed, close_access,
    group_listeners, programs,
};
use gettextrs::gettext;
use gtk::glib;

use crate::actions::{self, Host, TEMPORARY_SECONDS};
use crate::backends::Backends;
use crate::detail_page::{BramaDetailPage, property_row};
use crate::labels;

/// Opens the page of the program over `from`.
pub fn open(from: &impl IsA<gtk::Widget>, backends: &Rc<Backends>, key: &ProgramKey, title: &str) {
    let key = key.clone();
    let state = backends.clone();
    BramaDetailPage::open(from, backends, title, move |page| {
        let backends = state.clone();
        let key = key.clone();
        glib::spawn_future_local(glib::clone!(
            #[weak]
            page,
            async move {
                match load(&backends, &key).await {
                    Ok((access, firewall, program)) => {
                        let shown = format!("{access:?} {:?} {program:?}", firewall.services);
                        page.show(shown, || match &program {
                            Some(program) => groups(&page, &backends, program, &firewall),
                            None => vec![gone()],
                        });
                    }
                    Err(err) => actions::tell_failure(
                        &page,
                        &gettext("Could not read the state of the firewall: {error}"),
                        &err,
                    ),
                }
            }
        ));
    });
}

async fn load(
    backends: &Backends,
    key: &ProgramKey,
) -> brama_dbus::Result<(AccessLevel, FirewallState, Option<Program>)> {
    let (access, firewall) = brama_dbus::load_firewall_state(
        &backends.firewall,
        &backends.authority,
        &backends.services,
    )
    .await?;
    let program = match backends.read_sockets().await {
        Ok(snapshot) => programs(group_listeners(
            &snapshot.listeners,
            &snapshot.interfaces,
            &firewall,
        ))
        .into_iter()
        .find(|p| p.key == *key),
        Err(err) => {
            eprintln!("brama-firewall: {err}");
            None
        }
    };
    Ok((access, firewall, program))
}

/// The program ended, or waits for nothing any more.
fn gone() -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    group.add(
        &adw::ActionRow::builder()
            .title(gettext("The program no longer waits for connections"))
            .build(),
    );
    group
}

fn groups(
    page: &BramaDetailPage,
    backends: &Rc<Backends>,
    program: &Program,
    firewall: &FirewallState,
) -> Vec<adw::PreferencesGroup> {
    let mut groups = Vec::new();
    for socket in &program.sockets {
        let seen = &socket.visibility;
        let group = adw::PreferencesGroup::builder()
            .title(glib::markup_escape_text(&socket.first.socket.to_string()))
            .description(glib::markup_escape_text(&labels::exposure(seen.exposure)))
            .build();
        if let Some(reason) = &seen.reason {
            group.add(
                &adw::ActionRow::builder()
                    .title(reason_text(reason))
                    .use_markup(false)
                    .build(),
            );
        }
        // Direct paths first, then those that need a sender to route
        // through this computer, under a heading that says so.
        let mut heading = None;
        for verdict in &seen.interfaces {
            if heading != Some(verdict.path) && verdict.path != Path::Direct {
                let also = seen.interfaces.iter().any(|v| v.path == Path::Direct);
                group.add(&path_heading(verdict.path, also));
                heading = Some(verdict.path);
            }
            group.add(&verdict_row(
                page,
                backends,
                &socket.first,
                verdict,
                firewall,
            ));
        }
        groups.push(group);
    }

    if let Some(listener) = program.first() {
        let group = adw::PreferencesGroup::builder()
            .title(gettext("Technical Details"))
            .build();
        if let Some(unit) = &listener.owner.unit {
            group.add(&property_row(
                &gettext("Service of the system (unit)"),
                unit,
            ));
        }
        let mut pids: Vec<String> = program
            .sockets
            .iter()
            .filter_map(|s| s.first.process.as_ref())
            .map(|p| format!("{} ({})", p.name, p.pid))
            .collect();
        pids.sort();
        pids.dedup();
        if !pids.is_empty() {
            group.add(&property_row(&gettext("Process (PID)"), &pids.join(", ")));
        }
        group.add(&property_row(&gettext("Runs as"), &user(listener)));
        groups.push(group);
    }
    groups
}

/// The account the program runs as.
pub fn user(listener: &Listener) -> String {
    listener
        .user
        .clone()
        .unwrap_or_else(|| gettext("user {uid}").replace("{uid}", &listener.uid.to_string()))
}

/// When the service or port that lets the network in closes, if Brama
/// opened it for a while.
pub fn timed_until(backends: &Backends, verdict: &InterfaceVerdict) -> Option<i64> {
    let item = match &verdict.reason {
        Reason::Service(service) => ZoneItem::Service(service.clone()),
        Reason::Port(port) => ZoneItem::Port(*port),
        Reason::OnlyFrom(rule) => ZoneItem::Rule(rule.clone()),
        _ => return None,
    };
    backends.timed_until(verdict.zone.as_deref()?, &item)
}

fn verdict_row(
    page: &BramaDetailPage,
    backends: &Rc<Backends>,
    listener: &Listener,
    verdict: &InterfaceVerdict,
    firewall: &FirewallState,
) -> adw::ActionRow {
    let zone = match (&verdict.zone, verdict.via_default) {
        (Some(zone), false) => labels::zone(zone),
        (Some(zone), true) => gettext("treated as “{zone}”").replace("{zone}", &labels::zone(zone)),
        (None, _) => gettext("no type"),
    };
    let mut subtitle = reason_text(&verdict.reason);
    if let Some(until) = timed_until(backends, verdict) {
        subtitle = format!("{subtitle} — {}", labels::temporary_until(until));
    }
    let row = adw::ActionRow::builder()
        .title(format!("{} · {zone}", verdict.interface))
        .subtitle(subtitle)
        .use_markup(false)
        .build();
    row.add_prefix(&gtk::Image::from_icon_name(match verdict.exposure {
        Exposure::Exposed => "dialog-warning-symbolic",
        Exposure::Possibly | Exposure::Unknown => "dialog-question-symbolic",
        Exposure::Blocked | Exposure::LocalOnly => "security-high-symbolic",
    }));
    if let Some(fix) = ListenerFix::for_verdict(&listener.socket, verdict) {
        let opens = matches!(fix, ListenerFix::Allow { .. });
        let button = gtk::Button::builder()
            .label(if opens {
                gettext("Allow…")
            } else {
                gettext("Close…")
            })
            .valign(gtk::Align::Center)
            .css_classes([if opens { "flat" } else { "destructive-action" }])
            .build();
        let listener = listener.clone();
        let services = firewall.services.clone();
        button.connect_clicked(glib::clone!(
            #[weak]
            page,
            #[strong]
            backends,
            move |_| {
                let host = Host::new(&page, BramaDetailPage::refresh);
                if opens {
                    allow(&host, &backends, &fix, &listener.socket.to_string());
                } else {
                    let closing = [(fix.clone(), listener.clone())];
                    confirm_close(&host, &backends, &closing, true, &services);
                }
            }
        ));
        row.add_suffix(&button);
    }
    row
}

/// «Close Access» of the whole program.
pub fn close(
    host: &Host,
    backends: &Rc<Backends>,
    program: &Program,
    services: &HashMap<String, ServicePorts>,
) {
    let (fixes, complete) = close_access(program);
    let closing: Vec<(ListenerFix, Listener)> = fixes
        .into_iter()
        .filter_map(|fix| {
            // The socket the rule lets in, for what else the rule opens.
            let group = program.sockets.iter().find(|s| lets_in(s, &fix))?;
            Some((fix, group.first.clone()))
        })
        .collect();
    confirm_close(host, backends, &closing, complete, services);
}

fn lets_in(group: &ListenerGroup, fix: &ListenerFix) -> bool {
    group
        .visibility
        .interfaces
        .iter()
        .any(|v| ListenerFix::for_verdict(&group.first.socket, v).as_ref() == Some(fix))
}

/// Tells what closes, and what else closes with it, before it is done.
fn confirm_close(
    host: &Host,
    backends: &Rc<Backends>,
    closing: &[(ListenerFix, Listener)],
    complete: bool,
    services: &HashMap<String, ServicePorts>,
) {
    let mut lines = Vec::new();
    for (fix, listener) in closing {
        let what = match fix {
            ListenerFix::CloseService { service, .. } => {
                let mut what = labels::service(service, None);
                let others: Vec<String> = services
                    .get(service)
                    .map(|ports| also_closed(ports, &listener.socket))
                    .unwrap_or_default()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                if !others.is_empty() {
                    what.push_str(", ");
                    what.push_str(
                        &gettext("with the ports {ports}").replace("{ports}", &others.join(", ")),
                    );
                }
                what
            }
            ListenerFix::ClosePort { port, .. } => {
                gettext("Port {port}").replace("{port}", &port.to_string())
            }
            ListenerFix::RemoveRule { rule, .. } => labels::own_rule(rule),
            ListenerFix::Allow { .. } => continue,
        };
        lines.push(format!("• {}: {what}", labels::zone(fix.zone())));
    }
    let mut body = gettext(
        "Other devices will no longer be able to connect to the program. The program itself keeps working. This is what closes, by the type of network:",
    );
    body.push_str("\n\n");
    body.push_str(&lines.join("\n"));
    if !complete {
        body.push_str("\n\n");
        body.push_str(&gettext(
            "Virtual networks of other programs, such as Docker or LXD, still reach it: Brama does not change their rules.",
        ));
    }
    let dialog = adw::AlertDialog::new(Some(&gettext("Close Access?")), None);
    dialog.set_body(&body);
    dialog.add_responses(&[("cancel", &gettext("Cancel")), ("close", &gettext("Close"))]);
    dialog.set_response_appearance("close", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    let steps: Vec<_> = closing
        .iter()
        .map(|(fix, _)| (fix.zone().to_owned(), fix.action(None)))
        .collect();
    let host_ = host.clone();
    let backends = backends.clone();
    dialog.connect_response(Some("close"), move |_, _| {
        actions::run(
            host_.clone(),
            backends.clone(),
            steps.clone(),
            Some(gettext("The access is closed")),
        );
    });
    dialog.present(Some(&host.parent));
}

/// «Allow…»: opens a port for an hour or for good.
pub fn allow(host: &Host, backends: &Rc<Backends>, fix: &ListenerFix, what: &str) {
    let zone = labels::zone(fix.zone());
    let dialog = adw::AlertDialog::new(Some(&gettext("Let Other Devices In?")), None);
    dialog.set_body(
        &gettext("Devices on networks of the type “{zone}” will be able to connect to {what}. Opened for 1 hour, it closes by itself.")
            .replace("{zone}", &zone)
            .replace("{what}", what),
    );
    dialog.add_responses(&[
        ("cancel", &gettext("Cancel")),
        ("hour", &gettext("For 1 Hour")),
        ("always", &gettext("Permanently")),
    ]);
    dialog.set_response_appearance("hour", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("hour"));
    dialog.set_close_response("cancel");
    let fix = fix.clone();
    let host_ = host.clone();
    let backends = backends.clone();
    dialog.connect_response(None, move |_, response| {
        let action = match response {
            "hour" => fix.action(Some(TEMPORARY_SECONDS)),
            "always" => fix.action(None),
            _ => return,
        };
        let steps = vec![(fix.zone().to_owned(), action)];
        actions::run(host_.clone(), backends.clone(), steps, None);
    });
    dialog.present(Some(&host.parent));
}

/// The heading over routed paths.
/// `also`: the socket is reached directly through other interfaces too.
fn path_heading(path: Path, also: bool) -> adw::ActionRow {
    let (title, explanation) = match path {
        Path::RouteLocalnet => (
            if also {
                gettext("Also through forwarded local addresses")
            } else {
                gettext("Through forwarded local addresses")
            },
            gettext(
                "A program such as Docker made these networks pass on connections meant for this computer’s own address (route_localnet). A device on them can use that.",
            ),
        ),
        Path::Routed | Path::Direct => (
            if also {
                gettext("Also by a roundabout way")
            } else {
                gettext("By a roundabout way only")
            },
            gettext(
                "Only for those who send their traffic through this computer, such as containers, virtual machines or devices of a VPN.",
            ),
        ),
    };
    let row = adw::ActionRow::builder()
        .title(title)
        .subtitle(explanation)
        .use_markup(false)
        .activatable(false)
        .build();
    row.add_prefix(&gtk::Image::from_icon_name("mail-forward-symbolic"));
    row.add_css_class("dim-label");
    row
}

pub fn reason_text(reason: &Reason) -> String {
    match reason {
        Reason::Loopback => gettext("Waits for programs of this computer only"),
        Reason::NoNetwork => gettext("No network leads to it"),
        Reason::AddressNotAssigned => {
            gettext("Waits on an address this computer does not have now")
        }
        Reason::PanicMode => gettext("Closed: everything is blocked"),
        Reason::RulesHidden => gettext("Unlock to see"),
        Reason::NoZone => gettext("The network has no type"),
        Reason::ZoneAcceptsAll => gettext("Open: this type of network lets everything in"),
        Reason::Service(service) => gettext("Open: the service “{service}” is on")
            .replace("{service}", &labels::service(service, None)),
        Reason::Port(port) => {
            gettext("Open: the port {port} is on").replace("{port}", &port.to_string())
        }
        Reason::Protocol(protocol) => {
            gettext("Open: the whole protocol {protocol} is on").replace("{protocol}", protocol)
        }
        Reason::OnlyFrom(rule) => {
            gettext("Open only for {source}").replace("{source}", &rule.source().to_string())
        }
        Reason::AdvancedRules => {
            gettext("Rules of another program may let it in; Brama cannot tell")
        }
        Reason::SourceZone(zone) => {
            gettext("Open for the addresses of “{zone}”").replace("{zone}", &labels::zone(zone))
        }
        Reason::ServiceUnknown(service) => {
            gettext("The service “{service}” is on, but its ports could not be read")
                .replace("{service}", service)
        }
        Reason::NotAllowed => gettext("Closed: nothing lets it in"),
    }
}
