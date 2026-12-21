// SPDX-License-Identifier: GPL-3.0-or-later
//! Services of the user's own: creating one, from nothing or as a copy of
//! another, and deleting it. firewalld lets a zone use a new service only
//! after it loads its rules again, which loses the rules that are not
//! saved: those are listed first (docs/recon.md §14.6).

use std::rc::Rc;

use adw::prelude::*;
use brama_core::{NewService, PortError, PortsError, ZoneAction, ZoneItem, parse_ports};
use brama_dbus::ServiceInfo;
use gettextrs::gettext;
use gtk::glib;

use crate::actions::{self, Host};
use crate::backends::Backends;
use crate::failure::Failure;
use crate::labels;

pub fn port_error(error: PortError) -> String {
    match error {
        PortError::Empty => gettext("Enter a port."),
        PortError::NotANumber => gettext("Enter a number, or two numbers joined by a dash."),
        PortError::OutOfRange => gettext("Ports are numbered from 1 to 65535."),
        PortError::ReversedRange => gettext("The range must start with the smaller number."),
        PortError::UnknownProtocol => gettext("Choose TCP or UDP."),
    }
}

fn ports_error(error: &PortsError) -> String {
    match error {
        PortsError::Empty => String::new(),
        PortsError::Bad(word, err) => format!("{word}: {}", port_error(*err)),
    }
}

fn ports_text(info: &ServiceInfo) -> String {
    let ports: Vec<String> = info.ports.iter().map(ToString::to_string).collect();
    ports.join(", ")
}

/// «New Service». `based_on` is the service to copy, `zone` the network type
/// to turn the new one on in. The password comes first: all the services
/// are read, and nothing can be saved without it.
pub fn create(host: Host, backends: Rc<Backends>, based_on: Option<String>, zone: Option<String>) {
    glib::spawn_future_local(async move {
        if !actions::unlocked(&backends).await {
            host.tell_failure(&Failure::not_unlocked());
            (host.reload)();
            return;
        }
        match brama_dbus::available_services(&backends.firewall, true).await {
            Ok(services) => present(&host, &backends, services, based_on.as_deref(), zone),
            Err(err) => host.tell_failure(&Failure::new(
                &gettext("Could not list the services: {error}"),
                &err,
            )),
        }
        (host.reload)();
    });
}

fn present(
    host: &Host,
    backends: &Rc<Backends>,
    services: Vec<ServiceInfo>,
    based_on: Option<&str>,
    zone: Option<String>,
) {
    let group = adw::PreferencesGroup::builder()
        .description(gettext(
            "A service is a name for the ports a program uses. Give it a name you will recognise.",
        ))
        .build();
    let mut titles = vec![gettext("Nothing, start empty")];
    titles.extend(services.iter().map(|s| {
        format!(
            "{} ({})",
            labels::service(&s.name, s.short.as_deref()),
            s.name
        )
    }));
    let titles: Vec<&str> = titles.iter().map(String::as_str).collect();
    let base = adw::ComboRow::builder()
        .title(gettext("Based On"))
        .model(&gtk::StringList::new(&titles))
        .enable_search(true)
        .expression(gtk::PropertyExpression::new(
            gtk::StringObject::static_type(),
            None::<gtk::Expression>,
            "string",
        ))
        .search_match_mode(gtk::StringFilterMatchMode::Substring)
        .build();
    let name = adw::EntryRow::builder().title(gettext("Name")).build();
    let description = adw::EntryRow::builder()
        .title(gettext("Description (optional)"))
        .build();
    let ports = adw::EntryRow::builder()
        .title(gettext("Ports, such as 2222 or 6000-6010/udp"))
        .build();
    group.add(&base);
    group.add(&name);
    group.add(&description);
    group.add(&ports);
    let error = gtk::Label::builder()
        .xalign(0.0)
        .wrap(true)
        .visible(false)
        .css_classes(["error"])
        .build();
    let options = adw::PreferencesGroup::new();
    let enable = adw::SwitchRow::builder()
        .title(gettext("Turn it on right away"))
        .active(zone.is_some())
        .build();
    if let Some(zone) = &zone {
        enable.set_subtitle(
            &gettext("On networks of the type “{zone}”").replace("{zone}", &labels::zone(zone)),
        );
        options.add(&enable);
    }
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(12)
        .margin_bottom(24)
        .margin_start(12)
        .margin_end(12)
        .build();
    content.append(&group);
    content.append(&error);
    content.append(&options);
    let save = gtk::Button::builder()
        .label(gettext("Create"))
        .sensitive(false)
        .css_classes(["suggested-action"])
        .build();
    let header = adw::HeaderBar::new();
    header.pack_end(&save);
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&header);
    toolbar.set_content(Some(
        &gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .child(&content)
            .build(),
    ));
    let dialog = adw::Dialog::builder()
        .title(gettext("New Service"))
        .content_width(460)
        .child(&toolbar)
        .default_widget(&save)
        .build();

    let validate = {
        let name = name.clone();
        let ports = ports.clone();
        let error = error.clone();
        let save = save.clone();
        move || {
            let parsed = parse_ports(&ports.text());
            let message = parsed.as_ref().err().map(ports_error).unwrap_or_default();
            error.set_visible(!message.is_empty());
            if message.is_empty() {
                ports.remove_css_class("error");
            } else {
                ports.add_css_class("error");
            }
            error.set_label(&message);
            save.set_sensitive(parsed.is_ok() && !name.text().trim().is_empty());
        }
    };
    name.connect_changed({
        let validate = validate.clone();
        move |_| validate()
    });
    ports.connect_changed(move |_| validate());

    let services = Rc::new(services);
    let fill = {
        let services = services.clone();
        let name = name.clone();
        let description = description.clone();
        let ports = ports.clone();
        move |row: &adw::ComboRow| {
            let info = (row.selected() as usize)
                .checked_sub(1)
                .and_then(|i| services.get(i));
            let Some(info) = info else {
                return;
            };
            let title = info.short.clone().filter(|s| !s.is_empty());
            name.set_text(
                &gettext("{service} (copy)")
                    .replace("{service}", title.as_deref().unwrap_or(&info.name)),
            );
            // One line: the field has no more.
            let text = info.description.as_deref().unwrap_or_default();
            description.set_text(&text.split_whitespace().collect::<Vec<_>>().join(" "));
            ports.set_text(&ports_text(info));
        }
    };
    base.connect_selected_notify(fill);
    if let Some(index) = based_on.and_then(|b| services.iter().position(|s| s.name == b)) {
        base.set_selected(u32::try_from(index + 1).unwrap_or(0));
    }

    let taken: Vec<String> = services.iter().map(|s| s.name.clone()).collect();
    let host_ = host.clone();
    let backends = backends.clone();
    let shown = dialog.downgrade();
    let typed = name.clone();
    save.connect_clicked(move |_| {
        let Ok(ports) = parse_ports(&ports.text()) else {
            return;
        };
        let short = typed.text().trim().to_owned();
        let service = NewService {
            name: brama_core::service_name(&short, &taken),
            short,
            description: description.text().trim().to_owned(),
            ports,
        };
        let zone = zone.clone().filter(|_| enable.is_active());
        if let Some(dialog) = shown.upgrade() {
            dialog.close();
        }
        add(&host_, &backends, service, zone);
    });
    dialog.present(Some(&host.parent));
    name.grab_focus();
}

fn add(host: &Host, backends: &Rc<Backends>, service: NewService, zone: Option<String>) {
    let go = {
        let host = host.clone();
        let backends = backends.clone();
        Rc::new(move || {
            let backends = backends.clone();
            let service = service.clone();
            let zone = zone.clone();
            let done = gettext("“{service}” is created").replace("{service}", &service.short);
            actions::run_change(
                host.clone(),
                async move {
                    brama_dbus::create_service(&backends.firewall, &service).await?;
                    let Some(zone) = zone else {
                        return Ok(());
                    };
                    let action =
                        ZoneAction::Enable(ZoneItem::Service(service.name.as_str().to_owned()));
                    let failures =
                        brama_dbus::apply_action(&backends.firewall, &zone, &action).await;
                    match failures.into_iter().next() {
                        Some(failure) => Err(failure.error),
                        None => Ok(()),
                    }
                },
                gettext("Could not create the service: {error}"),
                Some(done),
            );
        })
    };
    actions::before_reload(
        host.clone(),
        backends.clone(),
        gettext("To add a service, the firewall loads its rules again."),
        go,
    );
}

/// Asks, then deletes a service of the user's own with the rules that name
/// it. `gone` is called when it worked.
pub fn delete(
    host: Host,
    backends: Rc<Backends>,
    service: String,
    title: &str,
    gone: impl Fn() + 'static,
) {
    let dialog = adw::AlertDialog::new(
        Some(&gettext("Delete “{service}”?").replace("{service}", title)),
        Some(&gettext(
            "The service is closed on every type of network, and its ports are forgotten. This cannot be undone.",
        )),
    );
    dialog.add_responses(&[
        ("cancel", &gettext("Cancel")),
        ("delete", &gettext("Delete")),
    ]);
    dialog.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    let parent = host.parent.clone();
    let gone = Rc::new(gone);
    dialog.connect_response(Some("delete"), move |_, _| {
        let go = {
            let host = host.clone();
            let backends = backends.clone();
            let service = service.clone();
            let gone = gone.clone();
            Rc::new(move || {
                let backends = backends.clone();
                let service = service.clone();
                let gone = gone.clone();
                actions::run_change(
                    host.clone(),
                    async move {
                        brama_dbus::delete_service(&backends.firewall, &service).await?;
                        gone();
                        Ok(())
                    },
                    gettext("Could not delete the service: {error}"),
                    None,
                );
            })
        };
        actions::before_reload(
            host.clone(),
            backends.clone(),
            gettext("To delete a service, the firewall loads its rules again."),
            go,
        );
    });
    dialog.present(Some(&parent));
}
