// SPDX-License-Identifier: GPL-3.0-or-later
//! The «Zones» page.
//!
//! Like the overview, it shows only what a full re-read after a signal
//! returned, and reads within the access level checked without interaction.
//! A change is a user action: below Unlocked it first asks to unlock
//! (`authorizeAll`), then makes the change in the runtime and the permanent
//! configuration; whatever part failed is reported and shown as a
//! divergence after the re-read, never rolled back by guess.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use brama_core::{
    AccessLevel, COMMON_SERVICES, Layer, LayerState, Port, PortError, Presence, Protocol,
    ZoneAction, ZoneChoice, ZoneItem, ZoneSelection, ZoneTarget, other_zones, zone_users,
};
use brama_dbus::{ChangeFailure, Error, FirewallBackend, ServiceInfo, ZoneData};
use gettextrs::gettext;
use gtk::glib;

use crate::backends::Backends;
use crate::labels;

const RELOAD_DELAY: Duration = Duration::from_millis(150);
/// See the overview: the page locks itself quietly when the retained
/// authorization expires.
const UNLOCKED_RECHECK: Duration = Duration::from_secs(10);
/// «Open for 1 hour».
const TEMPORARY_SECONDS: u32 = 3600;

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/vladyslavnetwork/BramaFirewall/ui/zones.ui")]
    pub struct BramaZonesPage {
        #[template_child]
        pub zone_toggles: TemplateChild<adw::ToggleGroup>,
        #[template_child]
        pub other_zones: TemplateChild<gtk::DropDown>,
        #[template_child]
        pub zone_title: TemplateChild<gtk::Label>,
        #[template_child]
        pub zone_target: TemplateChild<gtk::Label>,
        #[template_child]
        pub trusted_warning: TemplateChild<gtk::Label>,
        #[template_child]
        pub zone_users: TemplateChild<gtk::Label>,
        #[template_child]
        pub read_only_note: TemplateChild<gtk::Label>,
        #[template_child]
        pub rules_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub unlock_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub runtime_note: TemplateChild<gtk::Label>,
        #[template_child]
        pub services_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub add_service_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub ports_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub add_port_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub advanced_group: TemplateChild<adw::PreferencesGroup>,

        pub backends: RefCell<Option<Rc<Backends>>>,
        pub data: RefCell<Option<ZoneData>>,
        /// `None` until the first read picks the default zone.
        pub selection: RefCell<Option<ZoneSelection>>,
        /// Selection the rows were last built for.
        pub rendered: RefCell<Option<ZoneSelection>>,
        pub other_names: RefCell<Vec<String>>,
        pub rows: RefCell<Vec<(adw::PreferencesGroup, gtk::Widget)>>,
        /// Set while widgets are changed from code, not by the user.
        pub rendering: Cell<bool>,
        pub busy: Cell<bool>,
        pub reload_scheduled: Cell<bool>,
        pub loading: Cell<bool>,
        pub reload_again: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BramaZonesPage {
        const NAME: &'static str = "BramaZonesPage";
        type Type = super::BramaZonesPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for BramaZonesPage {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();

            self.zone_toggles.connect_active_name_notify(glib::clone!(
                #[weak]
                obj,
                move |toggles| {
                    if obj.imp().rendering.get() {
                        return;
                    }
                    match toggles.active_name().as_deref() {
                        Some("other") => obj.select_other(),
                        Some(zone) => obj.select(ZoneSelection::from_zone(zone)),
                        None => {}
                    }
                }
            ));
            self.other_zones.connect_selected_notify(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    if !obj.imp().rendering.get() {
                        obj.select_other();
                    }
                }
            ));
            self.unlock_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| obj.unlock()
            ));
            self.add_port_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| obj.add_port_dialog()
            ));
            self.add_service_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| obj.add_service_dialog()
            ));

            glib::timeout_add_local(
                UNLOCKED_RECHECK,
                glib::clone!(
                    #[weak]
                    obj,
                    #[upgrade_or]
                    glib::ControlFlow::Break,
                    move || {
                        let unlocked = obj
                            .imp()
                            .data
                            .borrow()
                            .as_ref()
                            .is_some_and(|d| d.access == AccessLevel::Unlocked);
                        if unlocked {
                            obj.schedule_reload();
                        }
                        glib::ControlFlow::Continue
                    }
                ),
            );
        }
    }

    impl WidgetImpl for BramaZonesPage {}
    impl BinImpl for BramaZonesPage {}
}

glib::wrapper! {
    pub struct BramaZonesPage(ObjectSubclass<imp::BramaZonesPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl BramaZonesPage {
    pub fn set_backends(&self, backends: Rc<Backends>) {
        self.imp().backends.replace(Some(backends.clone()));
        self.reload();
        crate::watch::follow_changes(&backends, self, Self::schedule_reload);
    }

    fn backends(&self) -> Option<Rc<Backends>> {
        self.imp().backends.borrow().clone()
    }

    fn selection(&self) -> Option<ZoneSelection> {
        self.imp().selection.borrow().clone()
    }

    fn select(&self, selection: ZoneSelection) {
        self.imp().selection.replace(Some(selection));
        self.reload();
    }

    fn select_other(&self) {
        let imp = self.imp();
        imp.other_zones.set_visible(true);
        let index = imp.other_zones.selected();
        let zone = usize::try_from(index)
            .ok()
            .and_then(|i| imp.other_names.borrow().get(i).cloned());
        if let Some(zone) = zone {
            self.select(ZoneSelection::Other(zone));
        }
    }

    fn schedule_reload(&self) {
        let imp = self.imp();
        if imp.reload_scheduled.replace(true) {
            return;
        }
        glib::timeout_add_local_once(
            RELOAD_DELAY,
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move || {
                    page.imp().reload_scheduled.set(false);
                    page.reload();
                }
            ),
        );
    }

    fn reload(&self) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        if imp.loading.replace(true) {
            imp.reload_again.set(true);
            return;
        }
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                let mut selection = page.selection();
                if selection.is_none() {
                    // First read: start on the default zone if it is one of
                    // the three choices.
                    let default = backends.firewall.default_zone().await.ok();
                    let choice = default
                        .as_deref()
                        .and_then(ZoneChoice::from_zone)
                        .unwrap_or(ZoneChoice::Public);
                    selection = Some(ZoneSelection::Choice(choice));
                    page.imp().selection.replace(selection.clone());
                }
                let zone = selection
                    .as_ref()
                    .map_or(ZoneChoice::Public.zone(), |s| s.zone())
                    .to_owned();
                let result = brama_dbus::load_zone(
                    &backends.firewall,
                    &backends.network,
                    &backends.authority,
                    &zone,
                )
                .await;
                let imp = page.imp();
                imp.loading.set(false);
                match result {
                    Ok(data) => page.render(data),
                    Err(err) => page.toast(
                        &gettext("Could not read the zone: {error}")
                            .replace("{error}", &err.to_string()),
                    ),
                }
                if imp.reload_again.replace(false) {
                    page.reload();
                }
            }
        ));
    }

    fn render(&self, data: ZoneData) {
        let imp = self.imp();
        let Some(selection) = self.selection() else {
            return;
        };
        // Rebuilding unchanged rows would only move the keyboard focus away.
        if imp.rendered.borrow().as_ref() == Some(&selection)
            && imp.data.borrow().as_ref() == Some(&data)
        {
            return;
        }
        imp.rendered.replace(Some(selection.clone()));
        let editable = selection.editable();

        // Zone picker.
        imp.rendering.set(true);
        let others = other_zones(&data.zones);
        let names: Vec<&str> = others.iter().map(String::as_str).collect();
        imp.other_zones
            .set_model(Some(&gtk::StringList::new(&names)));
        match &selection {
            ZoneSelection::Choice(choice) => {
                imp.zone_toggles.set_active_name(Some(choice.zone()));
                imp.other_zones.set_visible(false);
            }
            ZoneSelection::Other(zone) => {
                imp.zone_toggles.set_active_name(Some("other"));
                imp.other_zones.set_visible(true);
                if let Some(index) = others.iter().position(|z| z == zone) {
                    imp.other_zones
                        .set_selected(u32::try_from(index).unwrap_or(gtk::INVALID_LIST_POSITION));
                }
            }
        }
        imp.other_names.replace(others);
        imp.rendering.set(false);

        // Header.
        let short = data
            .view
            .as_ref()
            .map(|v| v.runtime.short.clone())
            .filter(|s| !s.is_empty());
        let title = match &selection {
            ZoneSelection::Choice(choice) => labels::zone_choice(*choice),
            ZoneSelection::Other(zone) => match short {
                Some(short) => format!("{short} ({zone})"),
                None => zone.clone(),
            },
        };
        imp.zone_title.set_label(&title);
        let target = data.view.as_ref().map(|v| v.runtime.target);
        imp.zone_target
            .set_label(&target.map(labels::target).unwrap_or_default());
        imp.zone_target.set_visible(target.is_some());
        imp.trusted_warning
            .set_visible(target == Some(ZoneTarget::Accept) || selection.zone() == "trusted");
        imp.zone_users
            .set_label(&users_text(&data, selection.zone()));
        imp.read_only_note.set_visible(!editable);

        // Rules.
        for (group, row) in imp.rows.take() {
            group.remove(&row);
        }
        imp.add_service_button.set_visible(editable);
        imp.add_port_button.set_visible(editable);
        match &data.view {
            None => imp.rules_stack.set_visible_child_name("locked"),
            Some(view) => {
                imp.rules_stack.set_visible_child_name("rules");
                imp.runtime_note.set_visible(view.permanent.is_none());

                let mut services: Vec<(String, Option<Presence>)> = view
                    .services()
                    .into_iter()
                    .map(|(s, p)| (s, Some(p)))
                    .collect();
                if editable {
                    for common in COMMON_SERVICES {
                        let shown = services.iter().any(|(s, _)| s == common);
                        if !shown && data.services.contains_key(common) {
                            services.push((common.to_owned(), None));
                        }
                    }
                }
                if services.is_empty() {
                    let row = adw::ActionRow::builder()
                        .title(gettext("No services allowed"))
                        .css_classes(["dim-label"])
                        .build();
                    self.add_row(&imp.services_group, row.upcast());
                }
                for (service, presence) in services {
                    let row = self.service_row(
                        &selection,
                        &service,
                        data.services.get(&service),
                        presence,
                    );
                    self.add_row(&imp.services_group, row);
                }

                let ports = view.ports();
                if ports.is_empty() {
                    let row = adw::ActionRow::builder()
                        .title(gettext("No ports opened"))
                        .css_classes(["dim-label"])
                        .build();
                    self.add_row(&imp.ports_group, row.upcast());
                }
                for (port, presence) in ports {
                    let row = self.port_row(&selection, port, presence);
                    self.add_row(&imp.ports_group, row);
                }

                let advanced = advanced_rows(&view.runtime);
                imp.advanced_group.set_visible(!advanced.is_empty());
                for row in advanced {
                    self.add_row(&imp.advanced_group, row.upcast());
                }
            }
        }

        imp.data.replace(Some(data));
    }

    fn add_row(&self, group: &adw::PreferencesGroup, row: gtk::Widget) {
        group.add(&row);
        self.imp().rows.borrow_mut().push((group.clone(), row));
    }

    fn service_row(
        &self,
        selection: &ZoneSelection,
        service: &str,
        info: Option<&ServiceInfo>,
        presence: Option<Presence>,
    ) -> gtk::Widget {
        let title = labels::service(service, info.and_then(|i| i.short.as_deref()));
        let mut subtitle = service.to_owned();
        if let Some(info) = info.filter(|i| !i.ports.is_empty()) {
            let ports: Vec<String> = info.ports.iter().map(Port::to_string).collect();
            subtitle = format!("{subtitle} · {}", ports.join(", "));
        }
        if let Some(note) = presence.and_then(presence_note) {
            subtitle = format!("{subtitle} — {note}");
        }
        let item = ZoneItem::Service(service.to_owned());

        if !selection.editable() {
            let row = adw::ActionRow::builder()
                .title(&title)
                .subtitle(&subtitle)
                .build();
            return row.upcast();
        }

        let row = adw::SwitchRow::builder()
            .title(&title)
            .subtitle(&subtitle)
            .active(presence.is_some_and(Presence::is_active))
            .build();
        self.add_divergence_buttons(row.upcast_ref(), &item, presence, service);
        let zone = selection.zone().to_owned();
        row.connect_active_notify(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |row| {
                let action = if row.is_active() {
                    ZoneAction::Enable(item.clone())
                } else {
                    ZoneAction::Disable(item.clone())
                };
                row.set_sensitive(false);
                page.run_action(zone.clone(), action);
            }
        ));
        row.upcast()
    }

    fn port_row(&self, selection: &ZoneSelection, port: Port, presence: Presence) -> gtk::Widget {
        let row = adw::ActionRow::builder().title(port.to_string()).build();
        if let Some(note) = presence_note(presence) {
            row.set_subtitle(&note);
        }
        if selection.editable() {
            let item = ZoneItem::Port(port);
            self.add_divergence_buttons(&row, &item, Some(presence), &port.to_string());
            let remove = gtk::Button::builder()
                .icon_name("user-trash-symbolic")
                .valign(gtk::Align::Center)
                .tooltip_text(gettext("Remove port {port}").replace("{port}", &port.to_string()))
                .css_classes(["flat"])
                .build();
            let zone = selection.zone().to_owned();
            remove.connect_clicked(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |button| {
                    button.set_sensitive(false);
                    page.run_action(zone.clone(), ZoneAction::Disable(item.clone()));
                }
            ));
            row.add_suffix(&remove);
        }
        row.upcast()
    }

    /// [Save] [Remove] for a runtime-only element, [Apply] [Delete] for a
    /// permanent-only one.
    fn add_divergence_buttons(
        &self,
        row: &adw::ActionRow,
        item: &ZoneItem,
        presence: Option<Presence>,
        what: &str,
    ) {
        let Some(zone) = self.selection().map(|s| s.zone().to_owned()) else {
            return;
        };
        let buttons: Vec<(String, String, ZoneAction)> = match presence {
            Some(Presence::Known(LayerState::RuntimeOnly)) => vec![
                (
                    gettext("Save"),
                    gettext("Save {item}"),
                    ZoneAction::Save(item.clone()),
                ),
                (
                    gettext("Remove"),
                    gettext("Remove {item}"),
                    ZoneAction::RemoveRuntime(item.clone()),
                ),
            ],
            Some(Presence::Known(LayerState::PermanentOnly)) => vec![
                (
                    gettext("Apply"),
                    gettext("Apply {item}"),
                    ZoneAction::Apply(item.clone()),
                ),
                (
                    gettext("Delete"),
                    gettext("Delete {item}"),
                    ZoneAction::RemovePermanent(item.clone()),
                ),
            ],
            _ => return,
        };
        for (label, accessible, action) in buttons {
            let button = gtk::Button::builder()
                .label(&label)
                .valign(gtk::Align::Center)
                .build();
            button.update_property(&[gtk::accessible::Property::Label(
                &accessible.replace("{item}", what),
            )]);
            let zone = zone.clone();
            button.connect_clicked(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |button| {
                    button.set_sensitive(false);
                    page.run_action(zone.clone(), action.clone());
                }
            ));
            row.add_suffix(&button);
        }
    }

    /// A change the user asked for. Below Unlocked, the password is asked
    /// once for everything first; then the change runs in both layers.
    fn run_action(&self, zone: String, action: ZoneAction) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        if imp.busy.replace(true) {
            return;
        }
        let access = imp
            .data
            .borrow()
            .as_ref()
            .map_or(AccessLevel::Locked, |d| d.access);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                let unlocked = access == AccessLevel::Unlocked
                    || backends.firewall.authorize_all().await.is_ok();
                if unlocked {
                    let failures =
                        brama_dbus::apply_action(&backends.firewall, &zone, &action).await;
                    if let Some(message) = failure_message(&failures) {
                        page.toast(&message);
                    }
                } else {
                    page.toast(&gettext("Not unlocked"));
                }
                page.imp().busy.set(false);
                // Shows the real state, whatever happened; rebuilt even when
                // nothing changed, to undo the switch the user moved.
                page.imp().rendered.replace(None);
                page.reload();
            }
        ));
    }

    fn unlock(&self) {
        let Some(backends) = self.backends() else {
            return;
        };
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                if backends.firewall.authorize_all().await.is_err() {
                    page.toast(&gettext("Not unlocked"));
                }
                page.schedule_reload();
            }
        ));
    }

    fn add_port_dialog(&self) {
        let Some(zone) = self.selection().map(|s| s.zone().to_owned()) else {
            return;
        };
        let entry = gtk::Entry::builder()
            .placeholder_text(gettext("Port or range, e.g. 8080 or 6000-6010"))
            .activates_default(true)
            .hexpand(true)
            .build();
        entry.update_property(&[gtk::accessible::Property::Label(&gettext("Port"))]);
        let protocol = gtk::DropDown::from_strings(&["TCP", "UDP"]);
        protocol.update_property(&[gtk::accessible::Property::Label(&gettext("Protocol"))]);
        let error = gtk::Label::builder()
            .xalign(0.0)
            .wrap(true)
            .css_classes(["error"])
            .build();
        let fields = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        fields.append(&entry);
        fields.append(&protocol);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
        content.append(&fields);
        content.append(&error);

        let dialog = adw::AlertDialog::new(Some(&gettext("Add Port")), None);
        dialog.set_extra_child(Some(&content));
        dialog.add_responses(&[("cancel", &gettext("Cancel")), ("add", &gettext("Add"))]);
        dialog.set_response_appearance("add", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("add"));
        dialog.set_close_response("cancel");
        dialog.set_response_enabled("add", false);

        let parse = {
            let entry = entry.clone();
            let protocol = protocol.clone();
            move || {
                let proto = if protocol.selected() == 1 {
                    Protocol::Udp
                } else {
                    Protocol::Tcp
                };
                Port::parse(&entry.text(), proto)
            }
        };
        let validate = {
            let parse = parse.clone();
            let dialog = dialog.clone();
            let error = error.clone();
            let entry = entry.clone();
            move || {
                let result = parse();
                dialog.set_response_enabled("add", result.is_ok());
                let message = match result {
                    Ok(_) => String::new(),
                    Err(PortError::Empty) => String::new(),
                    Err(err) => port_error(err),
                };
                if message.is_empty() {
                    entry.remove_css_class("error");
                } else {
                    entry.add_css_class("error");
                }
                error.set_label(&message);
                error.set_visible(!message.is_empty());
            }
        };
        error.set_visible(false);
        entry.connect_changed({
            let validate = validate.clone();
            move |_| validate()
        });
        protocol.connect_selected_notify(move |_| validate());
        dialog.connect_response(
            Some("add"),
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_, _| {
                    if let Ok(port) = parse() {
                        page.run_action(zone.clone(), ZoneAction::Enable(ZoneItem::Port(port)));
                    }
                }
            ),
        );
        dialog.present(Some(self));
    }

    fn add_service_dialog(&self) {
        let imp = self.imp();
        let Some(zone) = self.selection().map(|s| s.zone().to_owned()) else {
            return;
        };
        let Some(backends) = self.backends() else {
            return;
        };
        let (details, active): (bool, Vec<String>) = match imp.data.borrow().as_ref() {
            Some(data) => (
                data.access.can_read_runtime(),
                data.view
                    .as_ref()
                    .map(|v| {
                        v.services()
                            .into_iter()
                            .filter(|(_, p)| p.is_active())
                            .map(|(s, _)| s)
                            .collect()
                    })
                    .unwrap_or_default(),
            ),
            None => return,
        };

        let temporary = adw::SwitchRow::builder()
            .title(gettext("Open for 1 hour only"))
            .subtitle(gettext("Not saved; closes again by itself"))
            .build();
        let options = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        options.append(&temporary);
        let search = gtk::SearchEntry::builder()
            .placeholder_text(gettext("Search services"))
            .build();
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        let spinner = adw::Spinner::builder().height_request(32).build();
        let scrolled = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&list)
            .build();
        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        content.append(&options);
        content.append(&search);
        content.append(&spinner);
        content.append(&scrolled);
        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&adw::HeaderBar::new());
        toolbar.set_content(Some(&content));
        let dialog = adw::Dialog::builder()
            .title(gettext("Add Service"))
            .content_width(480)
            .content_height(560)
            .child(&toolbar)
            .build();

        list.set_filter_func(glib::clone!(
            #[weak]
            search,
            #[upgrade_or]
            true,
            move |row| {
                let query = search.text().to_lowercase();
                query.is_empty() || row.widget_name().to_lowercase().contains(&query)
            }
        ));
        search.connect_search_changed(glib::clone!(
            #[weak]
            list,
            move |_| list.invalidate_filter()
        ));

        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            #[weak]
            dialog,
            async move {
                let services = brama_dbus::available_services(&backends.firewall, details).await;
                spinner.set_visible(false);
                let services = match services {
                    Ok(services) => services,
                    Err(err) => {
                        page.toast(
                            &gettext("Could not list the services: {error}")
                                .replace("{error}", &err.to_string()),
                        );
                        dialog.close();
                        return;
                    }
                };
                for info in services.into_iter().filter(|s| !active.contains(&s.name)) {
                    let title = labels::service(&info.name, info.short.as_deref());
                    let mut subtitle = info.name.clone();
                    if !info.ports.is_empty() {
                        let ports: Vec<String> = info.ports.iter().map(Port::to_string).collect();
                        subtitle = format!("{subtitle} · {}", ports.join(", "));
                    }
                    let row = adw::ActionRow::builder()
                        .title(&title)
                        .subtitle(&subtitle)
                        .build();
                    // Searched by name and description.
                    row.set_widget_name(&format!("{} {title}", info.name));
                    let add = gtk::Button::builder()
                        .label(gettext("Add"))
                        .valign(gtk::Align::Center)
                        .build();
                    add.update_property(&[gtk::accessible::Property::Label(
                        &gettext("Add {item}").replace("{item}", &info.name),
                    )]);
                    let name = info.name.clone();
                    let zone = zone.clone();
                    add.connect_clicked(glib::clone!(
                        #[weak]
                        page,
                        #[weak]
                        dialog,
                        #[weak]
                        temporary,
                        move |_| {
                            let item = ZoneItem::Service(name.clone());
                            let action = if temporary.is_active() {
                                ZoneAction::OpenFor(item, TEMPORARY_SECONDS)
                            } else {
                                ZoneAction::Enable(item)
                            };
                            dialog.close();
                            page.run_action(zone.clone(), action);
                        }
                    ));
                    row.add_suffix(&add);
                    row.set_activatable_widget(Some(&add));
                    list.append(&row);
                }
            }
        ));
        dialog.present(Some(self));
        search.grab_focus();
    }

    fn toast(&self, message: &str) {
        if let Some(window) = self.root().and_downcast::<crate::window::BramaWindow>() {
            window.add_toast(adw::Toast::new(message));
        } else {
            eprintln!("brama-firewall: {message}");
        }
    }
}

fn presence_note(presence: Presence) -> Option<String> {
    match presence {
        Presence::Known(LayerState::RuntimeOnly) => Some(gettext("only until restart")),
        Presence::Known(LayerState::PermanentOnly) => Some(gettext("saved, but not active")),
        Presence::Known(LayerState::Both) | Presence::Unknown => None,
    }
}

fn users_text(data: &ZoneData, zone: &str) -> String {
    let users = zone_users(&data.connections, zone, data.default_zone.as_deref());
    if users.is_empty() {
        return gettext("No active connection uses this zone.");
    }
    let names: Vec<String> = users
        .iter()
        .map(|user| {
            if user.via_default {
                gettext("{connection} (no zone chosen, so the default zone applies)")
                    .replace("{connection}", &user.name)
            } else {
                user.name.clone()
            }
        })
        .collect();
    gettext("Used by: {connections}").replace("{connections}", &names.join(", "))
}

fn advanced_rows(rules: &brama_core::ZoneRules) -> Vec<adw::ActionRow> {
    let row = |title: String, value: String| {
        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(value)
            .subtitle_selectable(true)
            .build();
        row.add_css_class("property");
        row
    };
    let mut rows = Vec::new();
    if rules.masquerade {
        rows.push(row(gettext("Masquerading"), gettext("On")));
    }
    for rule in &rules.rich_rules {
        rows.push(row(gettext("Rich rule"), rule.clone()));
    }
    for forward in &rules.forward_ports {
        let target = match (forward.to_address.is_empty(), forward.to_port.is_empty()) {
            (true, _) => forward.to_port.clone(),
            (false, true) => forward.to_address.clone(),
            (false, false) => format!("{}:{}", forward.to_address, forward.to_port),
        };
        rows.push(row(
            gettext("Port forwarding"),
            format!("{}/{} → {target}", forward.port, forward.protocol),
        ));
    }
    for source in &rules.sources {
        rows.push(row(gettext("Source"), source.clone()));
    }
    if !rules.icmp_blocks.is_empty() {
        rows.push(row(
            gettext("Blocked ICMP types"),
            rules.icmp_blocks.join(", "),
        ));
    }
    rows
}

fn port_error(error: PortError) -> String {
    match error {
        PortError::Empty => gettext("Enter a port."),
        PortError::NotANumber => gettext("Enter a number, or two numbers joined by a dash."),
        PortError::OutOfRange => gettext("Ports are numbered from 1 to 65535."),
        PortError::ReversedRange => gettext("The range must start with the smaller number."),
        PortError::UnknownProtocol => gettext("Choose TCP or UDP."),
    }
}

/// Explains which part of a change failed.
fn failure_message(failures: &[ChangeFailure]) -> Option<String> {
    let first = failures.first()?;
    if matches!(first.error, Error::Cancelled | Error::NotAuthorized(_)) {
        return Some(gettext("Not unlocked"));
    }
    let message = if failures.len() > 1 {
        gettext("The change failed: {error}")
    } else {
        match first.layer {
            Layer::Runtime => {
                gettext("The change applies after the next start, but not now: {error}")
            }
            Layer::Permanent => {
                gettext("The change applies now, but not after the next start: {error}")
            }
        }
    };
    Some(message.replace("{error}", &first.error.to_string()))
}
