// SPDX-License-Identifier: GPL-3.0-or-later
//! «What is this network?» — asked when a network the user joined has no
//! zone yet. The same three choices as the switcher of the «Overview», each
//! explained; «Public» is recommended. Closing it without a choice leaves
//! the zone empty: the default zone applies and the next connection asks
//! again.

use adw::prelude::*;
use brama_core::{NetConnection, ZoneChoice};
use gettextrs::gettext;

use crate::labels;

/// The recommended choice for a network nothing is known about.
const RECOMMENDED: ZoneChoice = ZoneChoice::Public;

/// Shows the question over `parent`; `on_choice` gets the chosen zone.
pub fn present(
    parent: &impl IsA<gtk::Widget>,
    connection: &NetConnection,
    on_choice: impl Fn(ZoneChoice) + 'static,
) -> adw::AlertDialog {
    let dialog = adw::AlertDialog::new(
        Some(&gettext("You Connected to “{network}”").replace("{network}", &connection.name)),
        Some(&gettext(
            "What kind of network is it? The choice decides what other devices on it can reach on this computer.",
        )),
    );

    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    let mut group: Option<gtk::CheckButton> = None;
    let mut buttons = Vec::new();
    for choice in ZoneChoice::ALL {
        let title = if choice == RECOMMENDED {
            gettext("{zone} (recommended)").replace("{zone}", &labels::zone_choice(choice))
        } else {
            labels::zone_choice(choice)
        };
        let check = gtk::CheckButton::builder()
            .active(choice == RECOMMENDED)
            .valign(gtk::Align::Center)
            .build();
        check.set_group(group.as_ref());
        group.get_or_insert_with(|| check.clone());
        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(labels::zone_explanation(choice))
            .activatable_widget(&check)
            .build();
        row.add_prefix(&check);
        list.append(&row);
        buttons.push((choice, check));
    }
    dialog.set_extra_child(Some(&list));

    dialog.add_responses(&[
        ("later", &gettext("Not Now")),
        ("choose", &gettext("Choose")),
    ]);
    dialog.set_response_appearance("choose", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("choose"));
    dialog.set_close_response("later");
    dialog.connect_response(Some("choose"), move |_, _| {
        if let Some((choice, _)) = buttons.iter().find(|(_, check)| check.is_active()) {
            on_choice(*choice);
        }
    });
    dialog.present(Some(parent));
    dialog
}
