// SPDX-License-Identifier: GPL-3.0-or-later
//! «Connection Attempts»: who tried to connect. Packets firewalld refused,
//! from LogDenied lines of the kernel journal, grouped «source → port».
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
    PacketProtocol, Period, Port, ServiceDrop, Source, Target, Usec, ZoneChoice, is_neighbour,
};
use brama_dbus::FirewallBackend;
use brama_sys::{PortNames, Snapshot};
use gettextrs::{gettext, ngettext};
use gtk::glib;

use crate::actions::{self, Host};
use crate::backends::Backends;
use crate::detail_page::{BramaDetailPage, button_row, property_row};
use crate::journal_watch::{JournalState, now};
use crate::labels;
use crate::{program_page, rule_dialogs};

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
        pub turn_on_button: TemplateChild<gtk::Button>,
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
        #[template_child]
        pub off_page: TemplateChild<adw::StatusPage>,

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

            self.turn_on_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    if let Some(backends) = obj.backends() {
                        crate::log_denied::turn_on(obj.host(), backends);
                    }
                }
            ));
            self.change_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    if let Some(backends) = obj.backends() {
                        let current = obj.imp().log_denied.borrow().clone();
                        crate::log_denied::choose(obj.host(), backends, current);
                    }
                }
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

    fn host(&self) -> Host {
        Host::new(self, Self::schedule_reload)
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
                if let Ok(snapshot) = &sockets {
                    backends
                        .names
                        .load(&backends.systemd, &snapshot.listeners)
                        .await;
                }
                let imp = page.imp();
                imp.loading.set(false);
                match firewall {
                    Ok(firewall) => {
                        imp.firewall.replace(Some(firewall));
                    }
                    Err(err) => actions::tell_failure(
                        &page,
                        &gettext("Could not read the state of the firewall: {error}"),
                        &err,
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
        let mut labels = vec![gettext("All")];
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
        imp.log_denied_row.set_subtitle(&match &log_denied {
            Some(value) => crate::log_denied::state_text(value),
            None => crate::log_denied::unknown_text(),
        });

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
        // Not an empty list: nobody may have been written down at all.
        if state == JournalState::Ready
            && all.iter().all(|g| g.last < since)
            && log_denied.as_deref().is_none_or(|value| value == "off")
        {
            self.render_off(log_denied.is_some());
            return;
        }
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
            _ if shown.is_empty() => gettext("Nobody tried in this period."),
            _ => {
                let count = u32::try_from(total).unwrap_or(u32::MAX);
                ngettext("{count} attempt refused", "{count} attempts refused", count)
                    .replace("{count}", &total.to_string())
            }
        }));
        for (group, count) in shown.iter().take(MAX_ROWS) {
            let row = self.group_row(&backends, group, *count, since, firewall.as_ref());
            imp.events_group.add(&row);
            imp.rows.borrow_mut().push(row.upcast());
        }
        if shown.len() > MAX_ROWS {
            let more = shown.len() - MAX_ROWS;
            let row = adw::ActionRow::builder()
                .title(
                    ngettext(
                        "{count} more row is not shown; choose a shorter period",
                        "{count} more rows are not shown; choose a shorter period",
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

    /// The page in place of the list while nothing is recorded, or while it
    /// is not known whether anything is.
    fn render_off(&self, known: bool) {
        let imp = self.imp();
        // The rows are built anew when the list returns.
        imp.rendered.replace(None);
        if known {
            imp.off_page
                .set_title(&gettext("Attempts Are Not Recorded"));
            imp.off_page.set_description(Some(&gettext(
                "The firewall does its work, but does not write down who tried to connect. Turn on recording to see them here.",
            )));
        } else {
            imp.off_page.set_title(&gettext("No Attempts Yet"));
            imp.off_page.set_description(Some(&gettext(
                "Perhaps the firewall does not write down who tried to connect: this is hidden until you enter a password.",
            )));
        }
        imp.stack.set_visible_child_name("off");
    }

    fn group_row(
        &self,
        backends: &Rc<Backends>,
        group: &Group,
        count: u64,
        since: Usec,
        firewall: Option<&(AccessLevel, FirewallState)>,
    ) -> adw::ExpanderRow {
        let imp = self.imp();
        let key = &group.key;
        let title = format!("{} → {}", key.src, self.target_text(key, firewall));
        let mut parts = Vec::new();
        parts.extend(self.sender_text(key.src));
        parts.push(
            ngettext(
                "{count} time",
                "{count} times",
                u32::try_from(count).unwrap_or(u32::MAX),
            )
            .replace("{count}", &count.to_string()),
        );
        parts.push(time_span(group.first.max(since), group.last));
        if group.broadcast {
            parts.push(gettext("to everyone on the network"));
        }
        let row = adw::ExpanderRow::builder()
            .title(&title)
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
            for listener_row in self.listener_rows(backends, group) {
                row.add_row(&listener_row);
            }
        }
        if let Some(fix) = allow_fix(group) {
            let what = title_of_target(&self.target_text(key, firewall));
            let allow = button_row(
                &gettext("Let It In…"),
                glib::clone!(
                    #[weak(rename_to = page)]
                    self,
                    #[strong]
                    backends,
                    move |_| program_page::allow(&page.host(), &backends, &fix, &what)
                ),
            );
            row.add_row(&allow);
        }
        // An address nobody can send from, or this computer's own, is not
        // one to block.
        if let Ok(source) = Source::host(key.src)
            && !self.is_own(key.src)
        {
            let zone = match &key.cause {
                GroupCause::Zone(zone) => Some(zone.clone()),
                GroupCause::Service(_) => None,
            };
            let block = button_row(
                &gettext("Block This Address…"),
                glib::clone!(
                    #[weak(rename_to = page)]
                    self,
                    #[strong]
                    backends,
                    move |_| {
                        rule_dialogs::block(&page.host(), &backends, Some(source), zone.as_deref());
                    }
                ),
            );
            block.add_css_class("destructive-action");
            row.add_row(&block);
        }
        let details = adw::ActionRow::builder()
            .title(gettext("Details"))
            .subtitle(gettext("Each attempt as the system recorded it"))
            .activatable(true)
            .build();
        details.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        details.connect_activated(glib::clone!(
            #[weak(rename_to = page)]
            self,
            #[strong]
            backends,
            #[strong]
            key,
            move |_| open_details(&page, &backends, &key, &title)
        ));
        row.add_row(&details);
        row
    }

    /// Whose address it is, as far as that is known.
    fn sender_text(&self, address: std::net::IpAddr) -> Option<String> {
        if self.is_own(address) {
            return Some(gettext("this computer"));
        }
        let snapshot = self.imp().snapshot.borrow();
        is_neighbour(&snapshot.as_ref()?.interfaces, address)
            .then(|| gettext("a device on your network"))
    }

    fn is_own(&self, address: std::net::IpAddr) -> bool {
        self.imp()
            .snapshot
            .borrow()
            .as_ref()
            .is_some_and(|s| s.interfaces.iter().any(|i| i.addresses.contains(&address)))
    }

    /// «Remote login (SSH)», «port 8081/tcp», «icmp echo-request».
    fn target_text(
        &self,
        key: &GroupKey,
        firewall: Option<&(AccessLevel, FirewallState)>,
    ) -> String {
        match key.target {
            Target::Port(port) => self
                .port_name(port, &key.protocol, firewall)
                .unwrap_or_else(|| {
                    gettext("port {port}").replace("{port}", &format!("{port}/{}", key.protocol))
                }),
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
                return Some(labels::service(name, None));
            }
        }
        let mut names = self.imp().port_names.borrow_mut();
        names
            .get_or_insert_with(PortNames::read)
            .get(port, protocol)
            .map(|name| {
                let port = Port {
                    start: port,
                    end: port,
                    protocol,
                };
                format!("{name} ({port})")
            })
    }

    /// Who listens on the port the packets were sent to.
    fn listener_rows(&self, backends: &Backends, group: &Group) -> Vec<adw::ActionRow> {
        let snapshot = self.imp().snapshot.borrow();
        let Some(snapshot) = snapshot.as_ref() else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let listeners: Vec<_> = snapshot
            .listeners
            .iter()
            .filter(|l| group.reaches(l))
            // One row for the sockets a program opens per interface.
            .filter(|l| seen.insert(l.key()))
            .collect();
        if listeners.is_empty() {
            let row = adw::ActionRow::builder()
                .title(gettext("No program here waits for this"))
                .subtitle(gettext("Nobody would answer even without the firewall."))
                .use_markup(false)
                .build();
            row.add_prefix(&gtk::Image::from_icon_name("network-offline-symbolic"));
            return vec![row];
        }
        listeners
            .into_iter()
            .map(|listener| {
                let row = adw::ActionRow::builder()
                    .title(
                        gettext("For the program: {program}")
                            .replace("{program}", &backends.names.program(listener)),
                    )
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
}

/// A port alone in the middle of a sentence is fine as it is.
fn title_of_target(target: &str) -> String {
    format!("“{target}”")
}

/// «Details»: why it was refused, and the newest raw records.
fn open_details(page: &BramaJournalPage, backends: &Rc<Backends>, key: &GroupKey, title: &str) {
    let key = key.clone();
    let state = backends.clone();
    BramaDetailPage::open(page, backends, title, move |page| {
        let log = state.journal.log();
        let group = log.groups().into_iter().find(|g| g.key == key);
        let shown = format!("{:?}", group.map(|g| (g.last, g.recent.len())));
        page.show(shown, || detail_groups(&key, group));
    });
}

fn detail_groups(key: &GroupKey, group: Option<&Group>) -> Vec<adw::PreferencesGroup> {
    let about = adw::PreferencesGroup::new();
    about.add(&property_row(&gettext("Sender"), &key.src.to_string()));
    let target = match key.target {
        Target::Port(port) => format!("{port}/{}", key.protocol),
        Target::Icmp(kind) => match icmp_name(&key.protocol, kind) {
            Some(name) => format!("{} {name}", key.protocol),
            None => format!("{} {kind}", key.protocol),
        },
        Target::Nothing => key.protocol.to_string(),
    };
    about.add(&property_row(&gettext("Port and protocol"), &target));
    about.add(&property_row(
        &gettext("Refused by the rules of"),
        &cause_label(&key.cause),
    ));
    let Some(group) = group else {
        // Older than the chosen period: the records are no longer kept.
        return vec![about];
    };
    let to: Vec<String> = group.destinations.iter().map(ToString::to_string).collect();
    if !to.is_empty() {
        about.add(&property_row(&gettext("Sent to"), &to.join(", ")));
    }
    if !group.interfaces.is_empty() {
        let interfaces: Vec<String> = group.interfaces.iter().cloned().collect();
        about.add(&property_row(
            &gettext("Came in through"),
            &interfaces.join(", "),
        ));
    }
    let raw = adw::PreferencesGroup::builder()
        .title(gettext("Latest Records"))
        .description(gettext("As the system journal keeps them"))
        .build();
    for event in group.recent.iter().rev() {
        let mut title = vec![time_of_day(event.time)];
        title.extend(event.in_interface.clone());
        if let Some(mac) = &event.mac {
            title.push(format!("MAC {mac}"));
        }
        raw.add(&property_row(&title.join(" · "), event.raw.trim_end()));
    }
    vec![about, raw]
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
        GroupCause::Service(ServiceDrop::ReversePath) => gettext("Forged senders"),
        GroupCause::Service(ServiceDrop::FinalReject) => gettext("No type"),
        GroupCause::Service(ServiceDrop::Rfc3964) => gettext("6to4 addresses"),
    }
}

fn service_drop_text(drop: ServiceDrop) -> String {
    match drop {
        ServiceDrop::InvalidState => gettext(
            "It belongs to no connection, like a reply to a question nobody asked. The firewall drops these on every network, and it is usually harmless.",
        ),
        ServiceDrop::ReversePath => gettext(
            "The sender’s address cannot be on the network it came from, which is typical for forged addresses. The firewall drops these on every network.",
        ),
        ServiceDrop::FinalReject => gettext(
            "The network it came from has no type, so the last rule of the firewall refused it.",
        ),
        ServiceDrop::Rfc3964 => gettext(
            "It has an IPv6 address made from a private IPv4 one (6to4). The firewall refuses these on every network.",
        ),
    }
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
