// SPDX-License-Identifier: GPL-3.0-or-later
//! «Apps on the Network»: programs that wait for connections, one row each,
//! and whether the current zones let other devices reach them.
//!
//! Sockets have no change signals, so they are read every few seconds, and
//! only while the page is shown. The firewall state is re-read after
//! signals, like on the other pages, within the access level checked
//! without interaction. Rows are rebuilt only when the data changed, so the
//! keyboard focus stays where it is.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use brama_core::{
    AccessLevel, Exposure, FirewallState, InterfaceVerdict, ListenerGroup, Program, ProgramKey,
    close_access, group_listeners, programs,
};
use brama_sys::Snapshot;
use gettextrs::{gettext, ngettext};
use gtk::glib;

use crate::actions::{self, Host};
use crate::backends::{Backends, bridge_ports};
use crate::detail_page::button_row;
use crate::labels;
use crate::program_page::{self, reason_text, timed_until};

const RELOAD_DELAY: Duration = Duration::from_millis(150);
/// Sockets are re-read this often while the page is shown.
pub const SOCKET_POLL: Duration = Duration::from_secs(5);
/// How many interfaces of a group its subtitle names.
const DEVICES_SHOWN: usize = 3;
/// See the overview: the page locks itself quietly when the retained
/// authorization expires.
const UNLOCKED_RECHECK: Duration = Duration::from_secs(10);

/// Everything one rendering depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Data {
    pub access: AccessLevel,
    pub firewall: FirewallState,
    pub snapshot: Snapshot,
    /// Interfaces of networks other programs set up for themselves.
    pub others: Vec<String>,
}

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/vladyslavnetwork/BramaFirewall/ui/listeners.ui")]
    pub struct BramaListenersPage {
        #[template_child]
        pub exposed_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub possibly_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub unknown_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub unlock_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub blocked_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub local_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub system_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub system_row: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub empty_page: TemplateChild<adw::StatusPage>,

        pub backends: RefCell<Option<Rc<Backends>>>,
        pub firewall: RefCell<Option<(AccessLevel, FirewallState)>>,
        pub snapshot: RefCell<Option<Snapshot>>,
        pub rendered: RefCell<Option<Data>>,
        pub rows: RefCell<Vec<(adw::PreferencesGroup, gtk::Widget)>>,
        pub others: RefCell<Vec<String>>,
        /// Rows the user opened.
        pub expanded: RefCell<HashSet<ProgramKey>>,
        pub reload_scheduled: Cell<bool>,
        pub loading: Cell<bool>,
        pub reload_again: Cell<bool>,
        pub polling: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BramaListenersPage {
        const NAME: &'static str = "BramaListenersPage";
        type Type = super::BramaListenersPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for BramaListenersPage {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();

            self.unlock_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    if let Some(backends) = obj.backends() {
                        actions::unlock(Host::new(&obj, Self::Type::schedule_reload), backends);
                    }
                }
            ));
            self.system_row.connect_active_notify(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    obj.imp().rendered.replace(None);
                    obj.render();
                }
            ));
            // Fresh sockets as soon as the page is shown.
            obj.connect_map(|page| page.poll());
            glib::timeout_add_local(
                SOCKET_POLL,
                glib::clone!(
                    #[weak]
                    obj,
                    #[upgrade_or]
                    glib::ControlFlow::Break,
                    move || {
                        if obj.is_mapped() {
                            obj.poll();
                        }
                        glib::ControlFlow::Continue
                    }
                ),
            );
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
                            .firewall
                            .borrow()
                            .as_ref()
                            .is_some_and(|(access, _)| *access == AccessLevel::Unlocked);
                        if unlocked && obj.is_mapped() {
                            obj.schedule_reload();
                        }
                        glib::ControlFlow::Continue
                    }
                ),
            );
        }
    }

    impl WidgetImpl for BramaListenersPage {}
    impl BinImpl for BramaListenersPage {}
}

glib::wrapper! {
    pub struct BramaListenersPage(ObjectSubclass<imp::BramaListenersPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl BramaListenersPage {
    pub fn set_backends(&self, backends: Rc<Backends>) {
        self.imp().backends.replace(Some(backends.clone()));
        self.reload();
        crate::watch::follow_changes(&backends, self, Self::schedule_reload);
    }

    fn backends(&self) -> Option<Rc<Backends>> {
        self.imp().backends.borrow().clone()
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

    /// Re-reads the firewall state and the sockets.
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
                let sockets = backends.read_sockets().await;
                // Unknown is taken for none: the row then says only that the
                // program is visible.
                let others = brama_dbus::load_connections(
                    &backends.firewall,
                    &backends.network,
                    &bridge_ports(),
                )
                .await
                .map(|active| {
                    active
                        .connections
                        .into_iter()
                        .filter(|c| !c.is_users())
                        .filter_map(|c| c.interface)
                        .collect()
                })
                .unwrap_or_default();
                let imp = page.imp();
                imp.others.replace(others);
                imp.loading.set(false);
                match firewall {
                    Ok(firewall) => {
                        let zones = firewall.1.zones.as_ref();
                        backends.reconcile_timed(|zone, item| {
                            zones?.get(zone).map(|rules| rules.contains(item))
                        });
                        imp.firewall.replace(Some(firewall));
                    }
                    Err(err) => actions::tell_failure(
                        &page,
                        &gettext("Could not read the state of the firewall: {error}"),
                        &err,
                    ),
                }
                page.take_sockets(sockets).await;
                if imp.reload_again.replace(false) {
                    page.reload();
                }
            }
        ));
    }

    /// Re-reads only the sockets.
    fn poll(&self) {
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
                page.imp().polling.set(false);
                page.take_sockets(sockets).await;
            }
        ));
    }

    async fn take_sockets(&self, sockets: Result<Snapshot, String>) {
        match sockets {
            Ok(snapshot) => {
                if let Some(backends) = self.backends() {
                    backends
                        .names
                        .load(&backends.systemd, &snapshot.listeners)
                        .await;
                }
                self.imp().snapshot.replace(Some(snapshot));
                self.render();
            }
            Err(err) => {
                eprintln!("brama-firewall: {err}");
                actions::tell(
                    self,
                    &gettext("Could not read which programs wait for connections"),
                );
            }
        }
    }

    fn render(&self) {
        let imp = self.imp();
        let Some((access, firewall)) = imp.firewall.borrow().clone() else {
            return;
        };
        let Some(snapshot) = imp.snapshot.borrow().clone() else {
            return;
        };
        let data = Data {
            access,
            firewall,
            snapshot,
            others: imp.others.borrow().clone(),
        };
        if imp.rendered.borrow().as_ref() == Some(&data) {
            return;
        }

        let Some(backends) = self.backends() else {
            return;
        };

        for (group, row) in imp.rows.take() {
            group.remove(&row);
        }
        // Applications may have been installed meanwhile.
        backends.names.forget_apps();

        let found = programs(group_listeners(
            &data.snapshot.listeners,
            &data.snapshot.interfaces,
            &data.firewall,
        ));
        let (system, mut shown): (Vec<_>, Vec<_>) =
            found.into_iter().partition(Program::can_be_folded);
        // What a real network reaches comes first.
        shown.sort_by_key(|p| {
            (
                std::cmp::Reverse(p.exposure),
                virtual_only(p, &data).is_some(),
            )
        });
        let mut used: HashSet<Exposure> = HashSet::new();
        for program in &shown {
            used.insert(program.exposure);
            let group = self.group(program.exposure);
            self.add_program(&group, &backends, program, &data);
        }
        for exposure in [
            Exposure::Exposed,
            Exposure::Possibly,
            Exposure::Unknown,
            Exposure::Blocked,
            Exposure::LocalOnly,
        ] {
            self.group(exposure).set_visible(used.contains(&exposure));
        }

        let count = u32::try_from(system.len()).unwrap_or(u32::MAX);
        imp.system_group.set_visible(count > 0);
        imp.system_row.set_subtitle(
            &ngettext(
                "{count} service, not visible from the network",
                "{count} services, none visible from the network",
                count,
            )
            .replace("{count}", &count.to_string()),
        );
        if imp.system_row.is_active() {
            for program in &system {
                self.add_program(&imp.system_group, &backends, program, &data);
            }
        }

        let locked = data.access == AccessLevel::Locked;
        imp.unknown_group.set_title(&if locked {
            gettext("Unlock to See")
        } else {
            gettext("Not Known")
        });
        imp.unlock_button.set_visible(locked);
        imp.empty_page
            .set_visible(data.snapshot.listeners.is_empty());

        imp.rendered.replace(Some(data));
    }

    fn add_program(
        &self,
        group: &adw::PreferencesGroup,
        backends: &Rc<Backends>,
        program: &Program,
        data: &Data,
    ) {
        let row = self.program_row(backends, program, data);
        group.add(&row);
        self.imp()
            .rows
            .borrow_mut()
            .push((group.clone(), row.upcast()));
    }

    fn group(&self, exposure: Exposure) -> adw::PreferencesGroup {
        let imp = self.imp();
        match exposure {
            Exposure::Exposed => imp.exposed_group.get(),
            Exposure::Possibly => imp.possibly_group.get(),
            Exposure::Unknown => imp.unknown_group.get(),
            Exposure::Blocked => imp.blocked_group.get(),
            Exposure::LocalOnly => imp.local_group.get(),
        }
    }

    fn program_row(
        &self,
        backends: &Rc<Backends>,
        program: &Program,
        data: &Data,
    ) -> adw::ExpanderRow {
        let title = program
            .first()
            .map(|listener| backends.names.program(listener))
            .unwrap_or_default();
        // The rule that lets the network in, if one does.
        let open = program
            .sockets
            .iter()
            .flat_map(|s| &s.visibility.interfaces)
            .filter(|v| v.exposure == program.exposure && v.exposure > Exposure::Unknown)
            // Its own network rather than one of containers.
            .min_by_key(|v| v.path);
        let mut verdict = match program.exposure {
            Exposure::Unknown if data.access != AccessLevel::Locked => gettext("Not known"),
            exposure => labels::exposure(exposure),
        };
        // «Visible from the network» must not read as «visible to the
        // Internet» when only containers or VPN peers get in.
        if open.is_some() && program.only_routed() {
            verdict = format!("{verdict} — {}", gettext("only by a roundabout way"));
        }
        // As are the networks of containers, told by name.
        if let Some(networks) = virtual_only(program, data) {
            verdict = gettext("Visible only from virtual networks ({networks})")
                .replace("{networks}", &networks);
        }
        if let Some(until) = open.and_then(|v| timed_until(backends, v)) {
            verdict = format!("{verdict} — {}", labels::temporary_until(until));
        }
        let row = adw::ExpanderRow::builder()
            .title(&title)
            .subtitle(verdict)
            .use_markup(false)
            .build();
        let key = program.key.clone();
        row.set_expanded(self.imp().expanded.borrow().contains(&key));
        row.connect_expanded_notify(glib::clone!(
            #[weak(rename_to = page)]
            self,
            #[strong]
            key,
            move |row| {
                let mut expanded = page.imp().expanded.borrow_mut();
                if row.is_expanded() {
                    expanded.insert(key.clone());
                } else {
                    expanded.remove(&key);
                }
            }
        ));

        if let Some(open) = open {
            row.add_row(&self.why_row(open));
            if !close_access(program).0.is_empty() {
                let program = program.clone();
                let services = data.firewall.services.clone();
                let close = button_row(
                    &gettext("Close Access…"),
                    glib::clone!(
                        #[weak(rename_to = page)]
                        self,
                        #[strong]
                        backends,
                        move |_| program_page::close(
                            &Host::new(&page, Self::schedule_reload),
                            &backends,
                            &program,
                            &services,
                        )
                    ),
                );
                close.add_css_class("destructive-action");
                row.add_row(&close);
            }
        }
        for socket in &program.sockets {
            row.add_row(
                &adw::ActionRow::builder()
                    .title(socket.first.socket.to_string())
                    .subtitle(socket_text(socket))
                    .use_markup(false)
                    .build(),
            );
        }
        let details = adw::ActionRow::builder()
            .title(gettext("Details"))
            .subtitle(gettext("Every address and network, and what decides"))
            .activatable(true)
            .build();
        details.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        details.connect_activated(glib::clone!(
            #[weak(rename_to = page)]
            self,
            #[strong]
            backends,
            move |_| program_page::open(&page, &backends, &key, &title)
        ));
        row.add_row(&details);
        row
    }

    /// «Why is it visible?», leading to the rule in «Networks & Protection».
    fn why_row(&self, verdict: &InterfaceVerdict) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(gettext("Why is it visible?"))
            .use_markup(false)
            .build();
        let reason = reason_text(&verdict.reason);
        let Some(zone) = verdict.zone.clone() else {
            row.set_subtitle(&reason);
            return row;
        };
        row.set_subtitle(&format!("{} — {reason}", labels::zone(&zone)));
        row.set_activatable(true);
        row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        row.connect_activated(move |row| {
            if let Some(window) = row.root().and_downcast::<crate::window::BramaWindow>() {
                window.open_zone(&zone);
            }
        });
        row
    }
}

/// The virtual networks a visible program is reached from, when no other
/// network reaches it.
fn virtual_only(program: &Program, data: &Data) -> Option<String> {
    let through = program.through();
    (program.exposure == Exposure::Exposed
        && !through.is_empty()
        && through.iter().all(|i| data.others.iter().any(|o| o == i)))
    .then(|| through.into_iter().collect::<Vec<_>>().join(", "))
}

fn socket_count(group: &ListenerGroup) -> u32 {
    u32::try_from(group.sockets).unwrap_or(u32::MAX)
}

fn sockets_text(count: u32) -> String {
    ngettext("{count} socket", "{count} sockets", count).replace("{count}", &count.to_string())
}

/// What is known about the sockets of one address.
fn socket_text(group: &ListenerGroup) -> String {
    let listener = &group.first;
    let mut parts = vec![labels::exposure(group.visibility.exposure)];
    match group.devices.as_slice() {
        [] if group.sockets > 1 => parts.push(sockets_text(socket_count(group))),
        [] => {}
        [device] => parts.push(gettext("only on {interface}").replace("{interface}", device)),
        devices => {
            // The details list all of them.
            let mut shown = devices[..devices.len().min(DEVICES_SHOWN)].join(", ");
            if devices.len() > DEVICES_SHOWN {
                shown.push_str(", …");
            }
            parts.push(
                gettext("on {interfaces} ({count})")
                    .replace("{interfaces}", &shown)
                    .replace("{count}", &devices.len().to_string()),
            );
        }
    }
    parts.push(program_page::user(listener));
    if let Some(process) = &listener.process {
        parts.push(gettext("PID {pid}").replace("{pid}", &process.pid.to_string()));
    }
    parts.extend(listener.owner.unit.clone());
    parts.join(" · ")
}

/// The «Visible from the network» counter of the overview: `None` when the
/// zone rules are hidden.
pub fn exposed_count(
    access: AccessLevel,
    firewall: &FirewallState,
    snapshot: &Snapshot,
) -> Option<usize> {
    if access == AccessLevel::Locked {
        return None;
    }
    // The same programs as in the section «Visible from the Network».
    let found = programs(group_listeners(
        &snapshot.listeners,
        &snapshot.interfaces,
        firewall,
    ));
    Some(
        found
            .iter()
            .filter(|p| p.exposure == Exposure::Exposed)
            .count(),
    )
}
