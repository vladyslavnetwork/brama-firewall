// SPDX-License-Identifier: GPL-3.0-or-later
//! The «Listeners» page: who listens on the network and whether the current
//! zones let other computers reach it.
//!
//! Sockets have no change signals, so they are read every few seconds, and
//! only while the page is shown. The firewall state is re-read after
//! signals, like on the other pages, within the access level checked
//! without interaction. Rows are rebuilt only when the data changed, so the
//! keyboard focus stays where it is.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use brama_core::{
    AccessLevel, Exposure, FirewallState, InterfaceVerdict, Listener, ListenerFix, ListenerGroup,
    ListenerKey, Path, Reason, ZoneItem, also_closed, group_listeners,
};
use brama_sys::Snapshot;
use gettextrs::{gettext, ngettext};
use gtk::{gio, glib};

use crate::actions::TEMPORARY_SECONDS;
use crate::backends::Backends;
use crate::labels;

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
        pub empty_page: TemplateChild<adw::StatusPage>,

        pub backends: RefCell<Option<Rc<Backends>>>,
        pub firewall: RefCell<Option<(AccessLevel, FirewallState)>>,
        pub snapshot: RefCell<Option<Snapshot>>,
        pub rendered: RefCell<Option<Data>>,
        pub rows: RefCell<Vec<(adw::PreferencesGroup, gtk::Widget)>>,
        /// Rows the user opened.
        pub expanded: RefCell<HashSet<ListenerKey>>,
        /// Names of installed applications by desktop file ID.
        pub apps: RefCell<Option<HashMap<String, String>>>,
        pub busy: Cell<bool>,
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
                move |_| obj.unlock()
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

    fn access(&self) -> AccessLevel {
        self.imp()
            .firewall
            .borrow()
            .as_ref()
            .map_or(AccessLevel::Locked, |(access, _)| *access)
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
                let imp = page.imp();
                imp.loading.set(false);
                match firewall {
                    Ok(firewall) => {
                        let zones = firewall.1.zones.as_ref();
                        backends.reconcile_timed(|zone, item| {
                            zones?.get(zone).map(|rules| rules.contains(item))
                        });
                        imp.firewall.replace(Some(firewall));
                    }
                    Err(err) => page.toast(
                        &gettext("Could not read the firewall state: {error}")
                            .replace("{error}", &err.to_string()),
                    ),
                }
                page.take_sockets(sockets);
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
                page.take_sockets(sockets);
            }
        ));
    }

    fn take_sockets(&self, sockets: Result<Snapshot, String>) {
        match sockets {
            Ok(snapshot) => {
                self.imp().snapshot.replace(Some(snapshot));
                self.render();
            }
            Err(err) => self.toast(
                &gettext("Could not read the listening sockets: {error}").replace("{error}", &err),
            ),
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
        };
        if imp.rendered.borrow().as_ref() == Some(&data) {
            return;
        }

        for (group, row) in imp.rows.take() {
            group.remove(&row);
        }
        // Applications may have been installed meanwhile.
        imp.apps.replace(None);

        let own_uid = brama_sys::current_uid();
        let mut counts: HashMap<Exposure, u32> = HashMap::new();
        let listeners = group_listeners(
            &data.snapshot.listeners,
            &data.snapshot.interfaces,
            &data.firewall,
        );
        for listener in &listeners {
            let exposure = listener.visibility.exposure;
            // Sockets, not rows: a row may stand for several.
            *counts.entry(exposure).or_default() += socket_count(listener);
            let group = self.group(exposure);
            let row = self.listener_row(listener, own_uid, &data);
            group.add(&row);
            imp.rows.borrow_mut().push((group, row.upcast()));
        }

        for exposure in [
            Exposure::Exposed,
            Exposure::Possibly,
            Exposure::Unknown,
            Exposure::Blocked,
            Exposure::LocalOnly,
        ] {
            let group = self.group(exposure);
            let count = counts.get(&exposure).copied().unwrap_or(0);
            group.set_visible(count > 0);
            group.set_description(Some(&sockets_text(count)));
        }
        let locked = data.access == AccessLevel::Locked;
        imp.unknown_group.set_title(&if locked {
            gettext("Unknown — the Zone Rules Are Hidden")
        } else {
            gettext("Unknown")
        });
        imp.unlock_button.set_visible(locked);
        imp.empty_page
            .set_visible(data.snapshot.listeners.is_empty());

        imp.rendered.replace(Some(data));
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

    fn listener_row(&self, group: &ListenerGroup, own_uid: u32, data: &Data) -> adw::ExpanderRow {
        let listener = &group.first;
        let seen = &group.visibility;
        let (title, title_is_unit) = self.title(listener, own_uid);
        let row = adw::ExpanderRow::builder()
            .title(title)
            .subtitle(subtitle(group, title_is_unit))
            .use_markup(false)
            .build();
        let key = listener.key();
        row.set_expanded(self.imp().expanded.borrow().contains(&key));
        row.connect_expanded_notify(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |row| {
                let mut expanded = page.imp().expanded.borrow_mut();
                if row.is_expanded() {
                    expanded.insert(key.clone());
                } else {
                    expanded.remove(&key);
                }
            }
        ));

        if let Some(reason) = &seen.reason {
            let detail = adw::ActionRow::builder()
                .title(reason_text(reason))
                .use_markup(false)
                .build();
            row.add_row(&detail);
        }
        // Direct paths first, then those that need a sender to route
        // through this computer, under a heading that says so.
        let mut heading = None;
        for verdict in &seen.interfaces {
            if heading != Some(verdict.path) && verdict.path != Path::Direct {
                let also = seen.interfaces.iter().any(|v| v.path == Path::Direct);
                row.add_row(&path_heading(verdict.path, also));
                heading = Some(verdict.path);
            }
            row.add_row(&self.verdict_row(listener, verdict, data));
        }
        row
    }

    /// When the service or port that lets the network in closes, if Brama
    /// opened it for a while.
    fn timed_until(&self, verdict: &InterfaceVerdict) -> Option<i64> {
        let item = match &verdict.reason {
            Reason::Service(service) => ZoneItem::Service(service.clone()),
            Reason::Port(port) => ZoneItem::Port(*port),
            _ => return None,
        };
        self.backends()?
            .timed_until(verdict.zone.as_deref()?, &item)
    }

    fn verdict_row(
        &self,
        listener: &Listener,
        verdict: &InterfaceVerdict,
        data: &Data,
    ) -> adw::ActionRow {
        let zone = match (&verdict.zone, verdict.via_default) {
            (Some(zone), false) => labels::zone(zone),
            (Some(zone), true) => {
                gettext("{zone} (default zone)").replace("{zone}", &labels::zone(zone))
            }
            (None, _) => gettext("no zone"),
        };
        let mut subtitle = reason_text(&verdict.reason);
        if let Some(until) = self.timed_until(verdict) {
            subtitle = format!("{subtitle} — {}", labels::temporary_until(until));
        }
        let row = adw::ActionRow::builder()
            .title(format!("{} · {zone}", verdict.interface))
            .subtitle(subtitle)
            .use_markup(false)
            .build();
        let icon = match verdict.exposure {
            Exposure::Exposed => "dialog-warning-symbolic",
            Exposure::Possibly | Exposure::Unknown => "dialog-question-symbolic",
            Exposure::Blocked | Exposure::LocalOnly => "security-high-symbolic",
        };
        row.add_prefix(&gtk::Image::from_icon_name(icon));

        if let Some(fix) = ListenerFix::for_verdict(&listener.socket, verdict) {
            let zone = labels::zone(fix.zone());
            let label = match &fix {
                ListenerFix::CloseService { .. } => gettext("Close in {zone}…"),
                ListenerFix::ClosePort { .. } => gettext("Close Port in {zone}"),
                ListenerFix::Allow { .. } => gettext("Allow in {zone}…"),
            }
            .replace("{zone}", &zone);
            let button = gtk::Button::builder()
                .label(label)
                .valign(gtk::Align::Center)
                .build();
            if matches!(fix, ListenerFix::Allow { .. }) {
                button.add_css_class("flat");
            } else {
                button.add_css_class("destructive-action");
            }
            let listener = listener.clone();
            let services = data.firewall.services.clone();
            button.connect_clicked(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_| page.on_fix(&listener, &fix, &services)
            ));
            row.add_suffix(&button);
        }
        row
    }

    /// The row title and whether it is the unit's name.
    fn title(&self, listener: &Listener, own_uid: u32) -> (String, bool) {
        let unit = listener.owner.unit.clone();
        if listener.uid == own_uid {
            if let Some(name) = listener
                .owner
                .app_id
                .as_deref()
                .and_then(|id| self.app_name(id))
            {
                return (name, false);
            }
            if let Some(process) = &listener.process {
                return (process.name.clone(), false);
            }
        }
        match unit {
            Some(unit) => (unit, true),
            None if listener.uid == own_uid => (gettext("Unknown program"), false),
            None => (gettext("System process"), false),
        }
    }

    fn app_name(&self, app_id: &str) -> Option<String> {
        let imp = self.imp();
        let mut apps = imp.apps.borrow_mut();
        let apps = apps.get_or_insert_with(|| {
            gio::AppInfo::all()
                .into_iter()
                .filter_map(|app| Some((app.id()?.to_string(), app.display_name().to_string())))
                .collect()
        });
        apps.get(&format!("{app_id}.desktop")).cloned()
    }

    fn on_fix(
        &self,
        listener: &Listener,
        fix: &ListenerFix,
        services: &HashMap<String, brama_core::ServicePorts>,
    ) {
        let zone = fix.zone().to_owned();
        let zone_name = labels::zone(&zone);
        let socket = listener.socket.to_string();
        match fix {
            ListenerFix::ClosePort { .. } => self.run(zone, fix.action(None)),
            ListenerFix::CloseService { service, .. } => {
                let mut body = gettext(
                    "Other computers will no longer reach {socket} through the zone {zone}.",
                )
                .replace("{socket}", &socket)
                .replace("{zone}", &zone_name);
                let others = services
                    .get(service)
                    .map(|ports| also_closed(ports, &listener.socket))
                    .unwrap_or_default();
                if !others.is_empty() {
                    let list: Vec<String> = others.iter().map(ToString::to_string).collect();
                    body.push_str("\n\n");
                    body.push_str(
                        &gettext("Turning off the service {service} also closes: {ports}.")
                            .replace("{service}", service)
                            .replace("{ports}", &list.join(", ")),
                    );
                }
                let dialog = adw::AlertDialog::new(
                    Some(
                        &gettext("Close {service} in {zone}?")
                            .replace("{service}", service)
                            .replace("{zone}", &zone_name),
                    ),
                    Some(&body),
                );
                dialog.add_response("cancel", &gettext("Cancel"));
                dialog.add_response("close", &gettext("Close"));
                dialog.set_response_appearance("close", adw::ResponseAppearance::Destructive);
                dialog.set_default_response(Some("cancel"));
                dialog.set_close_response("cancel");
                let action = fix.action(None);
                dialog.connect_response(
                    Some("close"),
                    glib::clone!(
                        #[weak(rename_to = page)]
                        self,
                        move |_, _| page.run(zone.clone(), action.clone())
                    ),
                );
                dialog.present(Some(self));
            }
            ListenerFix::Allow { .. } => {
                let dialog = adw::AlertDialog::new(
                    Some(
                        &gettext("Allow {socket} in {zone}?")
                            .replace("{socket}", &socket)
                            .replace("{zone}", &zone_name),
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
        }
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

    fn toast(&self, message: &str) {
        if let Some(window) = self.root().and_downcast::<crate::window::BramaWindow>() {
            window.add_toast(adw::Toast::new(message));
        } else {
            eprintln!("brama-firewall: {message}");
        }
    }
}

/// The heading over routed paths in an opened row.
/// `also`: the socket is reached directly through other interfaces too.
fn path_heading(path: Path, also: bool) -> adw::ActionRow {
    let (title, explanation) = match path {
        Path::RouteLocalnet => (
            if also {
                gettext("Also reachable through route_localnet")
            } else {
                gettext("Reachable through route_localnet")
            },
            gettext(
                "These interfaces accept packets for 127.0.0.0/8 (route_localnet is on, as Docker or kube-proxy set it). A sender on them that routes such packets through this computer reaches the socket.",
            ),
        ),
        Path::Routed | Path::Direct => (
            if also {
                gettext("Also reachable through routing")
            } else {
                gettext("Reachable through routing")
            },
            gettext(
                "Through these interfaces only if a sender on them routes through this computer, for example containers, virtual machines or VPN peers.",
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

fn socket_count(group: &ListenerGroup) -> u32 {
    u32::try_from(group.sockets).unwrap_or(u32::MAX)
}

fn sockets_text(count: u32) -> String {
    ngettext("{count} socket", "{count} sockets", count).replace("{count}", &count.to_string())
}

/// `0.0.0.0:22/tcp · root · ssh.socket`.
fn subtitle(group: &ListenerGroup, title_is_unit: bool) -> String {
    let listener = &group.first;
    let seen = &group.visibility;
    let mut parts = vec![listener.socket.to_string()];
    // «Visible from the network» must not read as «visible to the Internet»
    // when only a routed path lets it in.
    if seen.exposure > Exposure::Blocked && seen.only_routed() {
        parts.push(gettext("through routing only"));
    }
    match group.devices.as_slice() {
        [] if group.sockets > 1 => parts.push(sockets_text(socket_count(group))),
        [] => {}
        [device] => parts.push(gettext("only on {interface}").replace("{interface}", device)),
        devices => {
            // The opened row lists all of them.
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
    parts.push(
        listener
            .user
            .clone()
            .unwrap_or_else(|| gettext("user {uid}").replace("{uid}", &listener.uid.to_string())),
    );
    if let Some(process) = &listener.process {
        parts.push(gettext("PID {pid}").replace("{pid}", &process.pid.to_string()));
    }
    if let Some(unit) = &listener.owner.unit
        && !title_is_unit
    {
        parts.push(unit.clone());
    }
    parts.join(" · ")
}

fn reason_text(reason: &Reason) -> String {
    match reason {
        Reason::Loopback => gettext("Listens only on this computer’s own address"),
        Reason::NoNetwork => gettext("No network interface can reach it"),
        Reason::AddressNotAssigned => gettext("Bound to an address no interface has"),
        Reason::PanicMode => gettext("Blocked: panic mode blocks all connections"),
        Reason::RulesHidden => gettext("The zone’s rules are hidden by the system policy"),
        Reason::NoZone => gettext("The interface is in no zone"),
        Reason::ZoneAcceptsAll => gettext("Allowed: the zone allows all incoming connections"),
        Reason::Service(service) => {
            gettext("Allowed by the service {service}").replace("{service}", service)
        }
        Reason::Port(port) => {
            gettext("Allowed by the port {port}").replace("{port}", &port.to_string())
        }
        Reason::Protocol(protocol) => {
            gettext("Allowed: the zone allows the whole protocol {protocol}")
                .replace("{protocol}", protocol)
        }
        Reason::AdvancedRules => gettext("The zone has advanced rules — check them manually"),
        Reason::SourceZone(zone) => gettext("The zone {zone} allows it for its source addresses")
            .replace("{zone}", &labels::zone(zone)),
        Reason::ServiceUnknown(service) => {
            gettext("The zone allows the service {service}, whose ports could not be read")
                .replace("{service}", service)
        }
        Reason::NotAllowed => gettext("Blocked: no rule of the zone allows it"),
    }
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
    // The same sockets as in the section «Visible from the network».
    let groups = group_listeners(&snapshot.listeners, &snapshot.interfaces, firewall);
    Some(
        groups
            .iter()
            .filter(|g| g.visibility.exposure == Exposure::Exposed)
            .map(|g| g.sockets)
            .sum(),
    )
}
