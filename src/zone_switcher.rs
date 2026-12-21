// SPDX-License-Identifier: GPL-3.0-or-later
//! Home / Work / Public switcher of one network, with an explanation line.
//!
//! The switcher never changes its own state after a click: it emits
//! `zone-selected`, becomes insensitive until the page re-renders it from the
//! state read after the resulting D-Bus signal (or from the old state, if the
//! change failed).

use std::cell::Cell;
use std::sync::OnceLock;

use adw::prelude::*;
use adw::subclass::prelude::*;
use brama_core::{SwitcherState, ZoneChoice};
use gettextrs::gettext;
use gtk::glib;
use gtk::glib::subclass::Signal;

use crate::labels;

mod imp {
    use super::*;

    #[derive(Debug, Default)]
    pub struct BramaZoneSwitcher {
        pub toggles: adw::ToggleGroup,
        pub note: gtk::Label,
        /// Set while the toggle group is changed from code, not by the user.
        pub rendering: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BramaZoneSwitcher {
        const NAME: &'static str = "BramaZoneSwitcher";
        type Type = super::BramaZoneSwitcher;
        type ParentType = gtk::Box;
    }

    impl ObjectImpl for BramaZoneSwitcher {
        fn signals() -> &'static [Signal] {
            static SIGNALS: OnceLock<Vec<Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| {
                vec![
                    Signal::builder("zone-selected")
                        .param_types([String::static_type()])
                        .build(),
                ]
            })
        }

        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();
            obj.set_orientation(gtk::Orientation::Vertical);
            obj.set_spacing(8);

            self.toggles.set_homogeneous(true);
            self.toggles.set_hexpand(true);
            for choice in ZoneChoice::ALL {
                self.toggles.add(
                    adw::Toggle::builder()
                        .name(choice.zone())
                        .label(labels::zone_choice(choice))
                        .build(),
                );
            }
            self.toggles.connect_active_name_notify(glib::clone!(
                #[weak(rename_to = imp)]
                self,
                move |toggles| {
                    if imp.rendering.get() {
                        return;
                    }
                    if let Some(name) = toggles.active_name() {
                        imp.obj().set_sensitive(false);
                        imp.obj()
                            .emit_by_name::<()>("zone-selected", &[&name.to_string()]);
                    }
                }
            ));

            self.note.set_wrap(true);
            self.note.set_xalign(0.0);
            self.note.add_css_class("dim-label");
            self.note.set_visible(false);

            obj.append(&self.toggles);
            obj.append(&self.note);
        }
    }

    impl WidgetImpl for BramaZoneSwitcher {}
    impl BoxImpl for BramaZoneSwitcher {}
}

glib::wrapper! {
    pub struct BramaZoneSwitcher(ObjectSubclass<imp::BramaZoneSwitcher>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl Default for BramaZoneSwitcher {
    fn default() -> Self {
        glib::Object::new()
    }
}

/// Why the zone firewalld applies differs from the chosen one.
pub struct Mismatch<'a> {
    pub interface: &'a str,
    pub expected: Option<&'a str>,
    pub effective: Option<&'a str>,
}

impl BramaZoneSwitcher {
    /// Shows the state read from NetworkManager and firewalld; makes the
    /// switcher usable again.
    pub fn render(
        &self,
        state: &SwitcherState,
        default_zone: Option<&str>,
        mismatch: Option<Mismatch<'_>>,
    ) {
        let imp = self.imp();
        imp.rendering.set(true);
        match state.selected() {
            Some(choice) => imp.toggles.set_active_name(Some(choice.zone())),
            None => imp.toggles.set_active(gtk::INVALID_LIST_POSITION),
        }
        imp.rendering.set(false);

        let mut lines = Vec::new();
        match state {
            SwitcherState::Selected(choice) => lines.push(labels::zone_explanation(*choice)),
            SwitcherState::NotChosen => lines.push(match default_zone {
                Some(zone) => gettext(
                    "You have not chosen the type of this network yet. For now it is treated as “{zone}”.",
                )
                .replace("{zone}", &labels::zone(zone)),
                None => gettext("You have not chosen the type of this network yet."),
            }),
            SwitcherState::Other(zone) => lines.push(
                gettext("This network has the special type “{zone}”, set by someone else.")
                    .replace("{zone}", zone),
            ),
        }
        if let Some(m) = mismatch {
            lines.push(match (m.effective, m.expected) {
                (Some(effective), Some(expected)) => gettext(
                    "But the firewall treats it as “{effective}”, not “{expected}”: another program changed it ({interface}).",
                )
                .replace("{effective}", &labels::zone(effective))
                .replace("{expected}", &labels::zone(expected))
                .replace("{interface}", m.interface),
                (None, _) => gettext("But the firewall does not know this network ({interface}).")
                    .replace("{interface}", m.interface),
                (Some(effective), None) => {
                    gettext("The firewall treats it as “{effective}” ({interface}).")
                        .replace("{effective}", &labels::zone(effective))
                        .replace("{interface}", m.interface)
                }
            });
        }
        imp.note.set_label(&lines.join("\n"));
        imp.note.set_visible(!lines.is_empty());
        self.set_sensitive(true);
    }

    pub fn connect_zone_selected<F: Fn(&Self, &str) + 'static>(&self, f: F) {
        self.connect_closure(
            "zone-selected",
            false,
            glib::closure_local!(move |switcher: &Self, zone: String| f(switcher, &zone)),
        );
    }
}
