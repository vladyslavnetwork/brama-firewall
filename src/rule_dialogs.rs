// SPDX-License-Identifier: GPL-3.0-or-later
//! «Allow only from…» and «Block an address»: rules of the user's own, told
//! in words. What they become in firewalld is in `brama_core::own_rules`.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use brama_core::{
    Access, OwnRule, ServiceName, Source, SourceError, ZoneAction, ZoneChoice, ZoneItem, ZoneTarget,
};
use brama_dbus::{FirewallBackend, NetworkBackend};
use gettextrs::gettext;
use gtk::glib;

use crate::actions::{self, Host, TEMPORARY_SECONDS};
use crate::backends::Backends;
use crate::failure::Failure;
use crate::labels;

/// Why an address cannot be used, for the person who typed it.
pub fn source_error(error: SourceError) -> String {
    match error {
        SourceError::Empty => String::new(),
        SourceError::NotAnAddress => {
            gettext("Enter an address such as 192.168.1.7 or a network such as 192.168.1.0/24.")
        }
        SourceError::BadPrefix => gettext(
            "The number after “/” is wrong: up to 32 for addresses like 192.168.1.0, up to 128 for those with colons.",
        ),
        SourceError::Everyone => {
            gettext("This means every address there is. Choose a narrower one.")
        }
        SourceError::NotASender => {
            gettext("Nobody can connect from this address: it is not one of another device.")
        }
    }
}

fn duration_row() -> adw::SwitchRow {
    adw::SwitchRow::builder()
        .title(gettext("For 1 hour only"))
        .subtitle(gettext("Not saved; ends by itself"))
        .build()
}

fn list() -> gtk::ListBox {
    gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build()
}

/// The address field with its error below; the error keeps the response
/// `response` of the dialog disabled.
struct AddressField {
    row: adw::EntryRow,
    error: gtk::Label,
}

impl AddressField {
    fn new(title: &str) -> Self {
        let row = adw::EntryRow::builder().title(title).build();
        row.set_activates_default(true);
        let error = gtk::Label::builder()
            .xalign(0.0)
            .wrap(true)
            .visible(false)
            .css_classes(["error"])
            .build();
        Self { row, error }
    }

    /// Marks what is wrong; nothing while the field is empty.
    fn mark(&self, result: &Result<Source, SourceError>) {
        let message = match result {
            Ok(_) => String::new(),
            Err(err) => source_error(*err),
        };
        self.error.set_visible(!message.is_empty());
        if message.is_empty() {
            self.row.remove_css_class("error");
        } else {
            self.row.add_css_class("error");
        }
        self.error.set_label(&message);
    }
}

fn dialog(title: &str, body: &str, content: &gtk::Box, apply: &str) -> adw::AlertDialog {
    let dialog = adw::AlertDialog::new(Some(title), None);
    dialog.set_body(body);
    dialog.set_extra_child(Some(content));
    dialog.add_responses(&[("cancel", &gettext("Cancel")), ("apply", apply)]);
    dialog.set_default_response(Some("apply"));
    dialog.set_close_response("cancel");
    dialog
}

/// What «Allow only from…» offers besides a typed address.
struct Offer {
    /// The networks of the current connection.
    here: Vec<Source>,
    /// The service or port is open for everyone in the zone.
    open: bool,
}

/// «Allow only from…» for a service or a port of `zone`. The password comes
/// first: whether it is open for everyone already is hidden without it.
pub fn allow_from(host: Host, backends: Rc<Backends>, zone: String, item: ZoneItem) {
    let access = match &item {
        ZoneItem::Service(name) => match ServiceName::new(name) {
            Some(name) => Access::Service(name),
            None => return,
        },
        ZoneItem::Port(port) => Access::Port(*port),
        ZoneItem::Rule(_) => return,
    };
    glib::spawn_future_local(async move {
        if !actions::unlocked(&backends).await {
            host.tell_failure(&Failure::not_unlocked());
            (host.reload)();
            return;
        }
        match offer(&backends, &zone, &item).await {
            Ok(offer) => present_allow_from(&host, &backends, &zone, &item, &access, offer),
            Err(err) => host.tell_failure(&Failure::new(
                &gettext("Could not read the rules: {error}"),
                &err,
            )),
        }
        (host.reload)();
    });
}

async fn offer(backends: &Backends, zone: &str, item: &ZoneItem) -> brama_dbus::Result<Offer> {
    let runtime = backends.firewall.zone_rules_runtime(zone).await?;
    let permanent = backends.firewall.zone_rules_permanent(zone).await?;
    let interface = backends
        .network
        .primary_connection()
        .await?
        .and_then(|c| c.interface);
    // Without the interfaces only a typed address is offered.
    let here = match backends.read_sockets().await {
        Ok(snapshot) => snapshot
            .interfaces
            .iter()
            .find(|i| Some(&i.name) == interface.as_ref())
            .map(brama_core::Interface::neighbours)
            .unwrap_or_default(),
        Err(err) => {
            eprintln!("brama-firewall: {err}");
            Vec::new()
        }
    };
    Ok(Offer {
        here,
        open: runtime.contains(item)
            || permanent.contains(item)
            || runtime.target == ZoneTarget::Accept,
    })
}

fn present_allow_from(
    host: &Host,
    backends: &Rc<Backends>,
    zone: &str,
    item: &ZoneItem,
    access: &Access,
    offer: Offer,
) {
    let what = item_name(item);
    let sources = list();
    let field = AddressField::new(&gettext("Address or network"));
    let mut here_check = None;
    if !offer.here.is_empty() {
        let shown: Vec<String> = offer.here.iter().map(ToString::to_string).collect();
        let here = gtk::CheckButton::builder().active(true).build();
        let typed = gtk::CheckButton::builder().group(&here).build();
        let row = adw::ActionRow::builder()
            .title(gettext("Devices of this network"))
            .subtitle(shown.join(", "))
            .use_markup(false)
            .activatable_widget(&here)
            .build();
        row.add_prefix(&here);
        sources.append(&row);
        field.row.add_prefix(&typed);
        // Typing an address means that one is meant.
        field.row.connect_changed(glib::clone!(
            #[weak]
            typed,
            move |row| {
                if !row.text().is_empty() {
                    typed.set_active(true);
                }
            }
        ));
        here_check = Some(here);
    }
    sources.append(&field.row);

    let options = list();
    let replace = adw::SwitchRow::builder()
        .title(gettext("Close it for everyone else"))
        .subtitle(gettext(
            "It is open for everyone now, so a limit alone would change nothing",
        ))
        .active(true)
        .visible(offer.open)
        .build();
    options.append(&replace);
    let hour = duration_row();
    options.append(&hour);
    // Closing for everyone is saved; for an hour nobody could get in after.
    replace
        .bind_property("active", &hour, "sensitive")
        .invert_boolean()
        .sync_create()
        .build();
    if !offer.open {
        replace.set_active(false);
    }

    let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    content.append(&sources);
    content.append(&field.error);
    content.append(&options);
    let dialog = dialog(
        &gettext("Who May Use “{service}”?").replace("{service}", &what),
        &gettext("Only the devices you name here can connect. It applies to networks of the type “{zone}”.")
            .replace("{zone}", &labels::zone(zone)),
        &content,
        &gettext("Allow"),
    );
    dialog.set_response_appearance("apply", adw::ResponseAppearance::Suggested);

    let field = Rc::new(field);
    let here = offer.here;
    // The sources chosen, or why there are none.
    let chosen = {
        let field = field.clone();
        let here_check = here_check.clone();
        move || -> Result<Vec<Source>, SourceError> {
            if here_check.as_ref().is_some_and(|c| c.is_active()) {
                Ok(here.clone())
            } else {
                Source::parse(&field.row.text()).map(|source| vec![source])
            }
        }
    };
    let validate = {
        let chosen = chosen.clone();
        let field = field.clone();
        let dialog = dialog.downgrade();
        move || {
            let typed = Source::parse(&field.row.text());
            field.mark(&typed);
            if let Some(dialog) = dialog.upgrade() {
                dialog.set_response_enabled("apply", chosen().is_ok());
            }
        }
    };
    validate();
    field.row.connect_changed({
        let validate = validate.clone();
        move |_| validate()
    });
    if let Some(here) = &here_check {
        here.connect_toggled(move |_| validate());
    }

    let host_ = host.clone();
    let backends = backends.clone();
    let zone = zone.to_owned();
    let item = item.clone();
    let access = access.clone();
    dialog.connect_response(Some("apply"), move |_, _| {
        let Ok(sources) = chosen() else {
            return;
        };
        let close = replace.is_active();
        let rule = |source: &Source| {
            ZoneItem::Rule(OwnRule::AllowFrom {
                source: *source,
                access: access.clone(),
            })
        };
        let mut steps: Vec<(String, ZoneAction)> = sources
            .iter()
            .map(|source| {
                let action = if hour.is_active() && !close {
                    ZoneAction::OpenFor(rule(source), TEMPORARY_SECONDS)
                } else {
                    ZoneAction::Enable(rule(source))
                };
                (zone.clone(), action)
            })
            .collect();
        // Last, so nobody named loses the access meanwhile.
        if close {
            steps.push((zone.clone(), ZoneAction::Disable(item.clone())));
        }
        actions::run(host_.clone(), backends.clone(), steps, None);
    });
    dialog.present(Some(&host.parent));
}

/// «Remote login (SSH)», «Port 8080/tcp».
pub fn item_name(item: &ZoneItem) -> String {
    match item {
        ZoneItem::Service(name) => labels::service(name, None),
        ZoneItem::Port(port) => gettext("Port {port}").replace("{port}", &port.to_string()),
        ZoneItem::Rule(rule) => labels::own_rule(rule),
    }
}

/// «Block an address». `source` is given when it is known, as from
/// «Connection Attempts»; `zone` is the network type the user looks at.
pub fn block(host: &Host, backends: &Rc<Backends>, source: Option<Source>, zone: Option<&str>) {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    let field = Rc::new(AddressField::new(&gettext("Address or network")));
    if source.is_none() {
        let addresses = list();
        addresses.append(&field.row);
        content.append(&addresses);
        content.append(&field.error);
    }

    let options = list();
    let everywhere = gtk::CheckButton::builder().active(true).build();
    let row = adw::ActionRow::builder()
        .title(gettext("On all networks"))
        .subtitle(ZoneChoice::ALL.map(labels::zone_choice).join(", "))
        .activatable_widget(&everywhere)
        .build();
    row.add_prefix(&everywhere);
    options.append(&row);
    // Only the three types can be changed in Brama.
    let zone = zone.filter(|z| ZoneChoice::from_zone(z).is_some());
    if let Some(zone) = zone {
        let here = gtk::CheckButton::builder().group(&everywhere).build();
        let row = adw::ActionRow::builder()
            .title(
                gettext("Only on networks of the type “{zone}”")
                    .replace("{zone}", &labels::zone(zone)),
            )
            .use_markup(false)
            .activatable_widget(&here)
            .build();
        row.add_prefix(&here);
        options.append(&row);
    }
    let hour = duration_row();
    options.append(&hour);
    content.append(&options);

    let title = match &source {
        Some(source) => gettext("Block {address}?").replace("{address}", &source.to_string()),
        None => gettext("Block an Address"),
    };
    let dialog = dialog(
        &title,
        &gettext(
            "Nothing from this address will be let in, not even to services that are open for everyone. Connections that are open already last until they end.",
        ),
        &content,
        &gettext("Block"),
    );
    dialog.set_response_appearance("apply", adw::ResponseAppearance::Destructive);
    let chosen = Rc::new(RefCell::new(source));
    if source.is_none() {
        dialog.set_response_enabled("apply", false);
        let marked = field.clone();
        let chosen = chosen.clone();
        let shown = dialog.downgrade();
        field.row.connect_changed(move |row| {
            let typed = Source::parse(&row.text());
            marked.mark(&typed);
            if let Some(dialog) = shown.upgrade() {
                dialog.set_response_enabled("apply", typed.is_ok());
            }
            chosen.replace(typed.ok());
        });
    }

    let host_ = host.clone();
    let backends = backends.clone();
    let zone = zone.map(str::to_owned);
    dialog.connect_response(Some("apply"), move |_, _| {
        let Some(source) = *chosen.borrow() else {
            return;
        };
        let zones: Vec<String> = match &zone {
            Some(zone) if !everywhere.is_active() => vec![zone.clone()],
            _ => ZoneChoice::ALL.map(|c| c.zone().to_owned()).to_vec(),
        };
        let item = ZoneItem::Rule(OwnRule::Block { source });
        let steps = zones
            .into_iter()
            .map(|zone| {
                let action = if hour.is_active() {
                    ZoneAction::OpenFor(item.clone(), TEMPORARY_SECONDS)
                } else {
                    ZoneAction::Enable(item.clone())
                };
                (zone, action)
            })
            .collect();
        let done = labels::own_rule(&OwnRule::Block { source });
        actions::run(host_.clone(), backends.clone(), steps, Some(done));
    });
    dialog.present(Some(&host.parent));
}

/// Takes the block of an address back, for every type of network.
pub fn unblock(host: Host, backends: Rc<Backends>, source: Source) {
    let item = ZoneItem::Rule(OwnRule::Block { source });
    let steps = ZoneChoice::ALL
        .map(|choice| (choice.zone().to_owned(), ZoneAction::Disable(item.clone())))
        .to_vec();
    let done = gettext("{address} is no longer blocked").replace("{address}", &source.to_string());
    actions::run(host, backends, steps, Some(done));
}
