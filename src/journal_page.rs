// SPDX-License-Identifier: GPL-3.0-or-later
//! The «Log» page: who knocked. Packets firewalld refused, from LogDenied
//! lines of the kernel journal, grouped «source → port».
//!
//! New packets come in through [`JournalWatch`] while the window is shown.
//! The LogDenied state is read like the zone rules, within the access level
//! checked without interaction; changing it is a user action, and because
//! firewalld reloads, the rules that would be lost are listed first and
//! nothing changes without that list (docs/recon.md §9.1).

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use brama_core::{
    AccessLevel, DenyCause, FirewallState, Group, GroupCause, GroupKey, ListenerFix,
    PacketProtocol, Period, Port, RuleOwner, RuntimeOnly, ServiceDrop, Target, Usec, ZoneChoice,
};
use brama_dbus::FirewallBackend;
use brama_sys::{PortNames, Snapshot};
use gettextrs::{gettext, ngettext};
use gtk::glib;

use crate::actions::TEMPORARY_SECONDS;
use crate::backends::Backends;
use crate::journal_watch::{JournalState, now};
use crate::labels;

const RELOAD_DELAY: Duration = Duration::from_millis(150);
/// Bursts of packets are drawn once.
const RENDER_DELAY: Duration = Duration::from_millis(300);
/// More rows make the page slow; the rest is counted, not drawn.
const MAX_ROWS: usize = 200;

/// The zone filter: everything, one zone, or rules of firewalld itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneFilter {
    All,
    Cause(GroupCause),
}

/// What one rendering depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    state: JournalState,
    access: AccessLevel,
    log_denied: Option<String>,
    period: Period,
    zone: ZoneFilter,
    search: String,
    hide_broadcasts: bool,
    groups: Vec<(GroupKey, u64, Usec)>,
    snapshot: Option<Snapshot>,
    services: Vec<String>,
}

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/vladyslavnetwork/BramaFirewall/ui/journal.ui")]
    pub struct BramaJournalPage {
        #[template_child]
        pub stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub log_denied_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub unlock_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub change_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub period_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub zone_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub search_row: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub broadcast_row: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub events_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub denied_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub denied_command: TemplateChild<gtk::Label>,
        #[template_child]
        pub failed_page: TemplateChild<adw::StatusPage>,

        pub backends: RefCell<Option<Rc<Backends>>>,
        pub firewall: RefCell<Option<(AccessLevel, FirewallState)>>,
        /// `None` while the system policy hides it.
        pub log_denied: RefCell<Option<String>>,
        pub snapshot: RefCell<Option<Snapshot>>,
        pub port_names: RefCell<Option<PortNames>>,
        pub rendered: RefCell<Option<Rendered>>,
        pub rows: RefCell<Vec<gtk::Widget>>,
        /// Entries of the zone filter after «All zones».
        pub zones: RefCell<Vec<GroupCause>>,
        pub expanded: RefCell<HashSet<GroupKey>>,
        pub busy: Cell<bool>,
        pub loading: Cell<bool>,
        pub polling: Cell<bool>,
        pub reload_again: Cell<bool>,
        pub reload_scheduled: Cell<bool>,
        pub render_scheduled: Cell<bool>,
        pub updating_zones: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BramaJournalPage {
        const NAME: &'static str = "BramaJournalPage";
        type Type = super::BramaJournalPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for BramaJournalPage {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();

            self.unlock_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| obj.unlock()
            ));
            self.change_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| obj.choose_log_denied()
            ));
            // The model comes after the properties in the template, so the
            // default period is chosen here.
            let default = Period::ALL
                .iter()
                .position(|p| *p == Period::default())
                .and_then(|i| u32::try_from(i).ok())
                .unwrap_or(0);
            self.period_row.set_selected(default);
            self.period_row.connect_selected_notify(glib::clone!(
                #[weak]
                obj,
                move |_| obj.period_changed()
            ));
            self.zone_row.connect_selected_notify(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    if !obj.imp().updating_zones.get() {
                        obj.schedule_render();
                    }
                }
            ));
            self.search_row.connect_changed(glib::clone!(
                #[weak]
                obj,
                move |_| obj.schedule_render()
            ));
            self.broadcast_row.connect_active_notify(glib::clone!(
                #[weak]
                obj,
                move |_| obj.schedule_render()
            ));
            self.denied_page.set_description(Some(&gettext(
                "To read the kernel journal, your account must be in the group “adm”, like the first account of Ubuntu by default. An administrator can add it with this command; it applies after you log in again.",
            )));
            self.denied_command.set_label(&format!(
                "sudo usermod -aG adm {}",
                glib::user_name().to_string_lossy()
            ));
            obj.set_zone_entries(Vec::new());
            // Sockets for «who listens»: fresh whenever the page is shown,
            // and re-read like on the «Listeners» page while it is.
            obj.connect_map(|page| page.schedule_reload());
            glib::timeout_add_local(
                crate::listeners_page::SOCKET_POLL,
                glib::clone!(
                    #[weak]
                    obj,
                    #[upgrade_or]
                    glib::ControlFlow::Break,
                    move || {
                        if obj.is_mapped() {
                            obj.poll_sockets();
                        }
                        glib::ControlFlow::Continue
                    }
                ),
            );
        }
    }

    impl WidgetImpl for BramaJournalPage {}
    impl BinImpl for BramaJournalPage {}
}

glib::wrapper! {
    pub struct BramaJournalPage(ObjectSubclass<imp::BramaJournalPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl BramaJournalPage {
    pub fn set_backends(&self, backends: Rc<Backends>) {
        self.imp().backends.replace(Some(backends.clone()));
        let page = self.downgrade();
        backends.journal.connect_changed(move || {
            let Some(page) = page.upgrade() else {
                return false;
            };
            page.schedule_render();
            true
        });
        backends.journal.set_period(self.period());
        self.reload();
        crate::watch::follow_changes(&backends, self, Self::schedule_reload);
    }

    fn backends(&self) -> Option<Rc<Backends>> {
        self.imp().backends.borrow().clone()
    }

    fn access(&self) -> AccessLevel {
        self.imp()
            .firewall
            .borrow()
            .as_ref()
            .map_or(AccessLevel::Locked, |(access, _)| *access)
    }

    fn period(&self) -> Period {
        let index = self.imp().period_row.selected() as usize;
        Period::ALL.get(index).copied().unwrap_or_default()
    }

    fn period_changed(&self) {
        if let Some(backends) = self.backends() {
            backends.journal.set_period(self.period());
        }
        self.schedule_render();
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

    /// Re-reads the firewall state, LogDenied and the sockets.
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
                let firewall = brama_dbus::load_firewall_state(
                    &backends.firewall,
                    &backends.authority,
                    &backends.services,
                )
                .await;
                let log_denied = match &firewall {
                    Ok((access, _)) if access.can_read_runtime() => {
                        backends.firewall.log_denied().await.ok()
                    }
                    _ => None,
                };
                let sockets = backends.read_sockets().await;
                let imp = page.imp();
                imp.loading.set(false);
                match firewall {
                    Ok(firewall) => {
                        imp.firewall.replace(Some(firewall));
                    }
                    Err(err) => page.toast(
                        &gettext("Could not read the firewall state: {error}")
                            .replace("{error}", &err.to_string()),
                    ),
                }
                imp.log_denied.replace(log_denied);
                imp.snapshot.replace(sockets.ok());
                page.render();
                if imp.reload_again.replace(false) {
                    page.reload();
                }
            }
        ));
    }

    fn poll_sockets(&self) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        if imp.loading.get() || imp.polling.replace(true) {
            return;
        }
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                let sockets = backends.read_sockets().await;
                let imp = page.imp();
                imp.polling.set(false);
                if let Ok(snapshot) = sockets {
                    imp.snapshot.replace(Some(snapshot));
                    // Skipped when nothing changed.
                    page.render();
                }
            }
        ));
    }

    fn schedule_render(&self) {
        let imp = self.imp();
        if imp.render_scheduled.replace(true) {
            return;
        }
        glib::timeout_add_local_once(
            RENDER_DELAY,
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move || {
                    page.imp().render_scheduled.set(false);
                    page.render();
                }
            ),
        );
    }

    fn zone_filter(&self) -> ZoneFilter {
        let imp = self.imp();
        let index = imp.zone_row.selected() as usize;
        match index.checked_sub(1) {
            None => ZoneFilter::All,
            Some(i) => imp
                .zones
                .borrow()
                .get(i)
                .cloned()
                .map_or(ZoneFilter::All, ZoneFilter::Cause),
        }
    }

    /// Fills the zone filter, keeping the selected entry.
    fn set_zone_entries(&self, entries: Vec<GroupCause>) {
        let imp = self.imp();
        if *imp.zones.borrow() == entries && imp.zone_row.model().is_some() {
            return;
        }
        let selected = self.zone_filter();
        let mut labels = vec![gettext("All zones")];
        labels.extend(entries.iter().map(cause_label));
        let model = gtk::StringList::new(&labels.iter().map(String::as_str).collect::<Vec<_>>());
        let index = match &selected {
            ZoneFilter::All => 0,
            ZoneFilter::Cause(cause) => {
                entries.iter().position(|c| c == cause).map_or(0, |i| i + 1)
            }
        };
        imp.updating_zones.set(true);
        imp.zones.replace(entries);
        imp.zone_row.set_model(Some(&model));
        imp.zone_row.set_selected(u32::try_from(index).unwrap_or(0));
        imp.updating_zones.set(false);
    }

    fn render(&self) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        let watch = &backends.journal;
        let state = watch.state();
        let access = self.access();
        let log_denied = imp.log_denied.borrow().clone();
        self.render_log_denied(access, log_denied.as_deref());

        match &state {
            JournalState::Denied => {
                imp.stack.set_visible_child_name("denied");
                return;
            }
            JournalState::Failed(error) => {
                imp.failed_page.set_description(Some(error));
                imp.stack.set_visible_child_name("failed");
                return;
            }
            JournalState::Loading | JournalState::Ready => {
                imp.stack.set_visible_child_name("log");
            }
        }

        let since = now().saturating_sub(self.period().usec());
        let log = watch.log();
        let all: Vec<&Group> = log.groups();
        let mut causes: Vec<GroupCause> = all.iter().map(|g| g.key.cause.clone()).collect();
        causes.sort();
        causes.dedup();
        self.set_zone_entries(causes);

        let zone = self.zone_filter();
        let search = imp.search_row.text().trim().to_lowercase();
        let hide_broadcasts = imp.broadcast_row.is_active();
        let shown: Vec<(&Group, u64)> = all
            .into_iter()
            .filter(|g| g.last >= since)
            .filter(|g| match &zone {
                ZoneFilter::All => true,
                ZoneFilter::Cause(cause) => &g.key.cause == cause,
            })
            .filter(|g| !(hide_broadcasts && g.broadcast))
            .filter(|g| {
                search.is_empty()
                    || g.key.src.to_string().contains(&search)
                    || g.destinations
                        .iter()
                        .any(|d| d.to_string().contains(&search))
            })
            .map(|g| (g, g.count_since(since)))
            .filter(|(_, count)| *count > 0)
            .collect();

        let firewall = imp.firewall.borrow().clone();
        let mut services: Vec<String> = firewall
            .as_ref()
            .map(|(_, state)| state.services.keys().cloned().collect())
            .unwrap_or_default();
        services.sort();
        let rendered = Rendered {
            state: state.clone(),
            access,
            log_denied,
            period: self.period(),
            zone,
            search,
            hide_broadcasts,
            groups: shown
                .iter()
                .map(|(g, count)| (g.key.clone(), *count, g.last))
                .collect(),
            snapshot: imp.snapshot.borrow().clone(),
            services,
        };
        if imp.rendered.borrow().as_ref() == Some(&rendered) {
            return;
        }

        for row in imp.rows.take() {
            imp.events_group.remove(&row);
        }
        let total: u64 = shown.iter().map(|(_, count)| count).sum();
        imp.events_group.set_description(Some(&match state {
            JournalState::Loading => gettext("Reading the journal…"),
            _ if shown.is_empty() => gettext("No refused packets in this period."),
            _ => {
                let count = u32::try_from(total).unwrap_or(u32::MAX);
                ngettext("{count} refused packet", "{count} refused packets", count)
                    .replace("{count}", &total.to_string())
            }
        }));
        for (group, count) in shown.iter().take(MAX_ROWS) {
            let row = self.group_row(group, *count, since, firewall.as_ref());
            imp.events_group.add(&row);
            imp.rows.borrow_mut().push(row.upcast());
        }
        if shown.len() > MAX_ROWS {
            let more = shown.len() - MAX_ROWS;
            let row = adw::ActionRow::builder()
                .title(
                    ngettext(
                        "{count} more group is not shown; narrow the filter",
                        "{count} more groups are not shown; narrow the filter",
                        u32::try_from(more).unwrap_or(u32::MAX),
                    )
                    .replace("{count}", &more.to_string()),
                )
                .build();
            row.add_css_class("dim-label");
            imp.events_group.add(&row);
            imp.rows.borrow_mut().push(row.upcast());
        }
        drop(log);
        imp.rendered.replace(Some(rendered));
    }

    fn render_log_denied(&self, access: AccessLevel, value: Option<&str>) {
        let imp = self.imp();
        let subtitle = match value {
            Some(value) => log_denied_text(value),
            None => gettext("Logging state unknown — the system policy hides it until you unlock"),
        };
        imp.log_denied_row.set_subtitle(&subtitle);
        imp.unlock_button
            .set_visible(value.is_none() && access == AccessLevel::Locked);
    }

    fn group_row(
        &self,
        group: &Group,
        count: u64,
        since: Usec,
        firewall: Option<&(AccessLevel, FirewallState)>,
    ) -> adw::ExpanderRow {
        let imp = self.imp();
        let key = &group.key;
        let title = format!("{} → {}", key.src, self.target_text(key, firewall));
        let mut parts = vec![
            format!("×{count}"),
            time_span(group.first.max(since), group.last),
            cause_label(&key.cause),
        ];
        if !group.interfaces.is_empty() {
            parts.push(
                group
                    .interfaces
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        if group.broadcast {
            parts.push(gettext("broadcast"));
        }
        let row = adw::ExpanderRow::builder()
            .title(title)
            .subtitle(parts.join(" · "))
            .use_markup(false)
            .build();
        row.add_prefix(&gtk::Image::from_icon_name(match key.cause {
            GroupCause::Zone(_) => "action-unavailable-symbolic",
            GroupCause::Service(_) => "dialog-information-symbolic",
        }));
        row.set_expanded(imp.expanded.borrow().contains(key));
        let expanded_key = key.clone();
        row.connect_expanded_notify(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |row| {
                let mut expanded = page.imp().expanded.borrow_mut();
                if row.is_expanded() {
                    expanded.insert(expanded_key.clone());
                } else {
                    expanded.remove(&expanded_key);
                }
            }
        ));

        if let GroupCause::Service(drop) = &key.cause {
            row.add_row(
                &adw::ActionRow::builder()
                    .title(service_drop_text(*drop))
                    .use_markup(false)
                    .build(),
            );
        }
        if let Target::Port(_) = key.target {
            for listener_row in self.listener_rows(group) {
                row.add_row(&listener_row);
            }
        }
        if let Some(fix) = allow_fix(group) {
            let zone = labels::zone(fix.zone());
            let action_row = adw::ActionRow::builder()
                .title(gettext("Allow this port in the zone {zone}").replace("{zone}", &zone))
                .use_markup(false)
                .build();
            let button = gtk::Button::builder()
                .label(gettext("Allow…"))
                .valign(gtk::Align::Center)
                .build();
            button.connect_clicked(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_| page.on_allow(&fix)
            ));
            action_row.add_suffix(&button);
            row.add_row(&action_row);
        }
        for event in group.recent.iter().rev() {
            let mut title = vec![time_of_day(event.time)];
            title.extend(event.in_interface.clone());
            if let Some(mac) = &event.mac {
                title.push(format!("MAC {mac}"));
            }
            let event_row = adw::ActionRow::builder()
                .title(title.join(" · "))
                .subtitle(event.raw.trim_end())
                .subtitle_selectable(true)
                .use_markup(false)
                .build();
            event_row.add_css_class("property");
            row.add_row(&event_row);
        }
        row
    }

    /// «22/tcp (ssh)», «icmp echo-request».
    fn target_text(
        &self,
        key: &GroupKey,
        firewall: Option<&(AccessLevel, FirewallState)>,
    ) -> String {
        match key.target {
            Target::Port(port) => {
                let base = format!("{port}/{}", key.protocol);
                match self.port_name(port, &key.protocol, firewall) {
                    Some(name) => format!("{base} ({name})"),
                    None => base,
                }
            }
            Target::Icmp(kind) => match icmp_name(&key.protocol, kind) {
                Some(name) => format!("{} {name}", key.protocol),
                None => format!("{} {kind}", key.protocol),
            },
            Target::Nothing => key.protocol.to_string(),
        }
    }

    /// The firewalld service of the port, otherwise the name in
    /// `/etc/services`.
    fn port_name(
        &self,
        port: u16,
        protocol: &PacketProtocol,
        firewall: Option<&(AccessLevel, FirewallState)>,
    ) -> Option<String> {
        let protocol = protocol.port_protocol()?;
        if let Some((_, state)) = firewall {
            let mut names: Vec<&String> = state
                .services
                .iter()
                .filter(|(_, ports)| {
                    ports
                        .ports
                        .iter()
                        .any(|p| p.protocol == protocol && (p.start..=p.end).contains(&port))
                })
                .map(|(name, _)| name)
                .collect();
            names.sort();
            if let Some(name) = names.first() {
                return Some((*name).clone());
            }
        }
        let mut names = self.imp().port_names.borrow_mut();
        names
            .get_or_insert_with(PortNames::read)
            .get(port, protocol)
            .map(str::to_owned)
    }

    /// Who listens on the port the packets were sent to.
    fn listener_rows(&self, group: &Group) -> Vec<adw::ActionRow> {
        let snapshot = self.imp().snapshot.borrow();
        let Some(snapshot) = snapshot.as_ref() else {
            return Vec::new();
        };
        let listeners: Vec<_> = snapshot
            .listeners
            .iter()
            .filter(|l| group.reaches(l))
            .collect();
        if listeners.is_empty() {
            let row = adw::ActionRow::builder()
                .title(gettext("Nobody listens on this port"))
                .subtitle(gettext(
                    "Without the firewall the connection would be refused as well.",
                ))
                .use_markup(false)
                .build();
            row.add_prefix(&gtk::Image::from_icon_name("network-offline-symbolic"));
            return vec![row];
        }
        listeners
            .into_iter()
            .map(|listener| {
                let program = listener
                    .process
                    .as_ref()
                    .map(|p| p.name.clone())
                    .or_else(|| listener.owner.unit.clone())
                    .unwrap_or_else(|| gettext("System process"));
                let row = adw::ActionRow::builder()
                    .title(gettext("Listening: {program}").replace("{program}", &program))
                    .subtitle(listener.socket.to_string())
                    .use_markup(false)
                    .activatable(true)
                    .action_name("win.show-page")
                    .action_target(&"listeners".to_variant())
                    .build();
                row.add_prefix(&gtk::Image::from_icon_name(
                    "network-transmit-receive-symbolic",
                ));
                row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                row
            })
            .collect()
    }

    fn on_allow(&self, fix: &ListenerFix) {
        let ListenerFix::Allow { port, .. } = fix else {
            return;
        };
        let dialog = adw::AlertDialog::new(
            Some(
                &gettext("Allow {socket} in {zone}?")
                    .replace("{socket}", &port.to_string())
                    .replace("{zone}", &labels::zone(fix.zone())),
            ),
            Some(&gettext(
                "Other computers on networks in this zone will be able to connect to it. Opened for 1 hour, it closes by itself.",
            )),
        );
        dialog.add_response("cancel", &gettext("Cancel"));
        dialog.add_response("hour", &gettext("For 1 Hour"));
        dialog.add_response("always", &gettext("Permanently"));
        dialog.set_response_appearance("hour", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("hour"));
        dialog.set_close_response("cancel");
        let fix = fix.clone();
        dialog.connect_response(
            None,
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_, response| {
                    let action = match response {
                        "hour" => fix.action(Some(TEMPORARY_SECONDS)),
                        "always" => fix.action(None),
                        _ => return,
                    };
                    page.run(fix.zone().to_owned(), action);
                }
            ),
        );
        dialog.present(Some(self));
    }

    fn run(&self, zone: String, action: brama_core::ZoneAction) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        if imp.busy.replace(true) {
            return;
        }
        let access = self.access();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                if let Some(message) =
                    crate::actions::perform(&backends, access, &zone, &action).await
                {
                    page.toast(&message);
                }
                page.imp().busy.set(false);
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
                if let Some(message) = crate::actions::unlock(&backends).await {
                    page.toast(&message);
                }
                page.schedule_reload();
            }
        ));
    }

    /// «Change…»: the user picks a value; nothing is asked or changed yet.
    fn choose_log_denied(&self) {
        let current = self.imp().log_denied.borrow().clone();
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Log Refused Packets?")),
            Some(&gettext(
                "Refused packets are written to the system journal, and this page shows them.",
            )),
        );
        let choices = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let mut first: Option<gtk::CheckButton> = None;
        let mut buttons = Vec::new();
        for (value, title, explanation) in [
            (
                "unicast",
                gettext("Packets to this computer (recommended)"),
                gettext("Connection attempts addressed to this computer."),
            ),
            (
                "all",
                gettext("All packets"),
                gettext(
                    "Also broadcasts to everyone on the network. On public networks they fill the journal with device discovery and similar noise.",
                ),
            ),
            (
                "off",
                gettext("Off"),
                gettext("Nothing is written; this page stays empty."),
            ),
        ] {
            let label = gtk::Label::builder()
                .label(format!(
                    "{}\n<small>{}</small>",
                    glib::markup_escape_text(&title),
                    glib::markup_escape_text(&explanation)
                ))
                .use_markup(true)
                .wrap(true)
                .xalign(0.0)
                .build();
            let button = gtk::CheckButton::builder().child(&label).build();
            match &first {
                Some(group) => button.set_group(Some(group)),
                None => first = Some(button.clone()),
            }
            let selected = current.as_deref().unwrap_or("unicast") == value
                || (value == "all"
                    && matches!(current.as_deref(), Some("broadcast" | "multicast")));
            button.set_active(selected);
            choices.append(&button);
            buttons.push((value, button));
        }
        dialog.set_extra_child(Some(&choices));
        dialog.add_response("cancel", &gettext("Cancel"));
        dialog.add_response("apply", &gettext("Apply"));
        dialog.set_response_appearance("apply", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("apply"));
        dialog.set_close_response("cancel");
        dialog.connect_response(
            Some("apply"),
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_, _| {
                    let chosen = buttons
                        .iter()
                        .find(|(_, button)| button.is_active())
                        .map(|(value, _)| (*value).to_owned());
                    if let Some(value) = chosen {
                        page.change_log_denied(value);
                    }
                }
            ),
        );
        dialog.present(Some(self));
    }

    /// Unlocks, lists what the reload would remove, asks when anything
    /// would be lost, then changes LogDenied.
    fn change_log_denied(&self, value: String) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        if imp.log_denied.borrow().as_deref() == Some(value.as_str()) {
            return;
        }
        if imp.busy.replace(true) {
            return;
        }
        let access = self.access();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                let unlocked = access == AccessLevel::Unlocked
                    || backends.firewall.authorize_all().await.is_ok();
                if !unlocked {
                    page.toast(&gettext("Not unlocked"));
                    page.imp().busy.set(false);
                    page.schedule_reload();
                    return;
                }
                let lost =
                    brama_dbus::runtime_only_rules(&backends.firewall, &backends.network).await;
                page.imp().busy.set(false);
                match lost {
                    Ok(lost) if lost.is_empty() => page.set_log_denied(value),
                    Ok(lost) => page.confirm_loss(value, &lost),
                    // Without the list nothing is changed.
                    Err(err) => page.toast(
                        &gettext("Could not read the rules that would be lost: {error}")
                            .replace("{error}", &err.to_string()),
                    ),
                }
                page.schedule_reload();
            }
        ));
    }

    fn confirm_loss(&self, value: String, lost: &[RuntimeOnly]) {
        let mut body = gettext(
            "Changing the logging restarts the firewall rules. These rules are not saved and will be lost:",
        );
        body.push('\n');
        for item in lost {
            body.push_str("\n• ");
            body.push_str(&runtime_only_text(item));
        }
        let dialog =
            adw::AlertDialog::new(Some(&gettext("Unsaved Rules Will Be Lost")), Some(&body));
        dialog.add_response("cancel", &gettext("Cancel"));
        dialog.add_response("change", &gettext("Change and Lose Them"));
        dialog.set_response_appearance("change", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.connect_response(
            Some("change"),
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_, _| page.set_log_denied(value.clone())
            ),
        );
        dialog.present(Some(self));
    }

    fn set_log_denied(&self, value: String) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        if imp.busy.replace(true) {
            return;
        }
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                let result = backends.firewall.set_log_denied(&value).await;
                page.imp().busy.set(false);
                match result {
                    Ok(()) => page.toast(
                        &gettext("Logging: {state}").replace("{state}", &log_denied_text(&value)),
                    ),
                    Err(brama_dbus::Error::Cancelled | brama_dbus::Error::NotAuthorized(_)) => {
                        page.toast(&gettext("Not unlocked"));
                    }
                    Err(err) => page.toast(
                        &gettext("The change failed: {error}").replace("{error}", &err.to_string()),
                    ),
                }
                page.schedule_reload();
            }
        ));
    }

    fn toast(&self, message: &str) {
        if let Some(window) = self.root().and_downcast::<crate::window::BramaWindow>() {
            window.add_toast(adw::Toast::new(message));
        } else {
            eprintln!("brama-firewall: {message}");
        }
    }
}

/// «Allow this port» for packets a zone of the switcher refused on the way
/// in to this computer.
fn allow_fix(group: &Group) -> Option<ListenerFix> {
    let GroupCause::Zone(zone) = &group.key.cause else {
        return None;
    };
    ZoneChoice::from_zone(zone)?;
    let Target::Port(port) = group.key.target else {
        return None;
    };
    let protocol = group.key.protocol.port_protocol()?;
    let incoming = group.recent.iter().any(|e| {
        matches!(
            e.cause,
            DenyCause::Zone {
                chain: brama_core::Chain::In,
                ..
            }
        )
    });
    incoming.then(|| ListenerFix::Allow {
        zone: zone.clone(),
        port: Port {
            start: port,
            end: port,
            protocol,
        },
    })
}

fn cause_label(cause: &GroupCause) -> String {
    match cause {
        GroupCause::Zone(zone) => labels::zone(zone),
        GroupCause::Service(ServiceDrop::InvalidState) => gettext("Invalid packets"),
        GroupCause::Service(ServiceDrop::ReversePath) => gettext("Spoofed sources"),
        GroupCause::Service(ServiceDrop::FinalReject) => gettext("No zone"),
        GroupCause::Service(ServiceDrop::Rfc3964) => gettext("6to4 addresses"),
    }
}

fn service_drop_text(drop: ServiceDrop) -> String {
    match drop {
        ServiceDrop::InvalidState => gettext(
            "The packet belongs to no valid connection, such as a reply to nothing or impossible TCP flags. firewalld drops these in every zone.",
        ),
        ServiceDrop::ReversePath => gettext(
            "The sender’s address is not reachable through the interface the packet came in on, which is typical for forged addresses. firewalld drops these in every zone.",
        ),
        ServiceDrop::FinalReject => {
            gettext("No zone took the packet, so the last rule of the firewall refused it.")
        }
        ServiceDrop::Rfc3964 => gettext(
            "IPv6 packets with 6to4 addresses of private IPv4 networks are refused in every zone.",
        ),
    }
}

pub fn log_denied_text(value: &str) -> String {
    match value {
        "off" => gettext("Off — refused packets are not written down"),
        "unicast" => gettext("Packets to this computer"),
        "broadcast" => gettext("Broadcasts only"),
        "multicast" => gettext("Multicasts only"),
        "all" => gettext("All packets, including broadcasts"),
        other => other.to_owned(),
    }
}

fn runtime_only_text(item: &RuntimeOnly) -> String {
    let owner = match &item.owner {
        RuleOwner::Zone(zone) => gettext("Zone {zone}").replace("{zone}", &labels::zone(zone)),
        RuleOwner::Policy(policy) => gettext("Policy {policy}").replace("{policy}", policy),
    };
    let what = match (item.key.as_str(), &item.permanent) {
        ("interfaces", Some(zone)) => gettext("interface {item} goes back to the zone {zone}")
            .replace("{zone}", &labels::zone(zone)),
        ("interfaces", None) => gettext("interface {item} leaves the zone"),
        ("services", _) => gettext("service {item}"),
        ("ports", _) => gettext("port {item}"),
        ("protocols", _) => gettext("protocol {item}"),
        ("source_ports", _) => gettext("source port {item}"),
        ("sources", _) => gettext("source {item}"),
        ("rules_str" | "rich_rules", _) => gettext("rule {item}"),
        ("forward_ports", _) => gettext("port forwarding {item}"),
        ("icmp_blocks", _) => gettext("blocked ICMP type {item}"),
        (key, Some(permanent)) => format!("{key}: {{item}} ({})", permanent),
        (key, None) => format!("{key}: {{item}}"),
    };
    format!("{owner}: {}", what.replace("{item}", &item.item))
}

/// Names of common ICMP types, as firewalld calls them.
fn icmp_name(protocol: &PacketProtocol, kind: u8) -> Option<&'static str> {
    match (protocol, kind) {
        (PacketProtocol::Icmp, 0) | (PacketProtocol::Icmpv6, 129) => Some("echo-reply"),
        (PacketProtocol::Icmp, 8) | (PacketProtocol::Icmpv6, 128) => Some("echo-request"),
        (PacketProtocol::Icmp, 3) | (PacketProtocol::Icmpv6, 1) => Some("destination-unreachable"),
        (PacketProtocol::Icmp, 11) | (PacketProtocol::Icmpv6, 3) => Some("time-exceeded"),
        (PacketProtocol::Icmp, 13) => Some("timestamp-request"),
        (PacketProtocol::Icmpv6, 133) => Some("router-solicitation"),
        (PacketProtocol::Icmpv6, 134) => Some("router-advertisement"),
        (PacketProtocol::Icmpv6, 135) => Some("neighbour-solicitation"),
        (PacketProtocol::Icmpv6, 136) => Some("neighbour-advertisement"),
        _ => None,
    }
}

fn local_time(time: Usec) -> Option<glib::DateTime> {
    glib::DateTime::from_unix_local(i64::try_from(time / 1_000_000).ok()?).ok()
}

fn format_time(time: Usec, pattern: &str) -> String {
    local_time(time)
        .and_then(|t| t.format(pattern).ok())
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn time_of_day(time: Usec) -> String {
    format_time(time, "%H:%M:%S")
}

/// «14:02–14:07»; with the date when it is not today.
fn time_span(first: Usec, last: Usec) -> String {
    let today = format_time(now(), "%F");
    let at = |time: Usec| {
        if format_time(time, "%F") == today {
            format_time(time, "%H:%M")
        } else {
            format_time(time, "%d.%m %H:%M")
        }
    };
    let (first, last) = (at(first), at(last));
    if first == last {
        first
    } else {
        format!("{first}–{last}")
    }
}
