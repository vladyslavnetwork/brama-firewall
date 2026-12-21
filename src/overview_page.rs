// SPDX-License-Identifier: GPL-3.0-or-later
//! The «Overview» page.
//!
//! State comes only from a full re-read ([`brama_dbus::load_overview`]) after
//! a D-Bus signal; user actions never update the display themselves. Reading
//! stays within the access level checked without interaction, so the page
//! never brings up a password dialog on its own. Only «Unlock», «Turn Off»
//! (panic) and «Block Everything» may, because the user asked for them.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use brama_core::{
    AccessLevel, Allowed, Banner, FirewallState, NetConnection, Overview, Period, SwitcherState,
    TRUSTED_ZONE, ZoneOrigin,
};
use brama_dbus::FirewallBackend;
use brama_sys::Snapshot;
use gettextrs::{gettext, ngettext};
use gtk::glib;

use crate::backends::{Backends, bridge_ports};
use crate::journal_watch::{JournalState, now};
use crate::labels;
use crate::zone_switcher::{BramaZoneSwitcher, Mismatch};

/// Signals often come in bursts (one zone change touches NetworkManager and
/// firewalld); they are merged into one re-read.
const RELOAD_DELAY: Duration = Duration::from_millis(150);
/// While unlocked, the access level is re-checked this often, so the page
/// locks itself quietly when polkit's retained authorization (5 minutes)
/// expires. The check is non-interactive.
const UNLOCKED_RECHECK: Duration = Duration::from_secs(10);

/// What the banner button does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BannerAction {
    None,
    DisablePanic,
    Unlock,
    ExplainUfw,
}

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/vladyslavnetwork/BramaFirewall/ui/overview.ui")]
    pub struct BramaOverviewPage {
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub current_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub network_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub primary_switcher: TemplateChild<BramaZoneSwitcher>,
        #[template_child]
        pub no_network_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub others_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub services_lock: TemplateChild<gtk::Image>,
        #[template_child]
        pub services_value: TemplateChild<gtk::Label>,
        #[template_child]
        pub exposed_lock: TemplateChild<gtk::Image>,
        #[template_child]
        pub exposed_value: TemplateChild<gtk::Label>,
        #[template_child]
        pub blocked_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub blocked_value: TemplateChild<gtk::Label>,
        #[template_child]
        pub panic_button: TemplateChild<gtk::Button>,

        pub backends: RefCell<Option<Rc<Backends>>>,
        pub model: RefCell<Option<Overview>>,
        /// For the «visible from the network» counter.
        pub firewall: RefCell<Option<(AccessLevel, FirewallState)>>,
        pub sockets: RefCell<Option<Snapshot>>,
        pub polling: Cell<bool>,
        pub other_rows: RefCell<Vec<adw::ActionRow>>,
        pub(super) banner_action: Cell<Option<BannerAction>>,
        /// Connection shown in the open zone dialog, with its switcher.
        pub dialog: RefCell<Option<(String, adw::Dialog, BramaZoneSwitcher)>>,
        pub reload_scheduled: Cell<bool>,
        pub loading: Cell<bool>,
        pub reload_again: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BramaOverviewPage {
        const NAME: &'static str = "BramaOverviewPage";
        type Type = super::BramaOverviewPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            BramaZoneSwitcher::ensure_type();
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for BramaOverviewPage {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();

            self.primary_switcher.connect_zone_selected(glib::clone!(
                #[weak]
                obj,
                move |switcher, zone| {
                    let uuid = obj
                        .imp()
                        .model
                        .borrow()
                        .as_ref()
                        .and_then(|m| m.primary.as_ref())
                        .map(|c| c.uuid.clone());
                    if let Some(uuid) = uuid {
                        obj.set_zone(uuid, zone.to_owned(), switcher.clone());
                    }
                }
            ));

            self.banner.connect_button_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| obj.on_banner_button()
            ));
            self.panic_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| obj.confirm_panic()
            ));

            // Sockets have no signals: the counter is refreshed while shown.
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
                            .model
                            .borrow()
                            .as_ref()
                            .is_some_and(|m| m.access == AccessLevel::Unlocked);
                        if unlocked {
                            obj.schedule_reload();
                        }
                        glib::ControlFlow::Continue
                    }
                ),
            );
        }
    }

    impl WidgetImpl for BramaOverviewPage {}
    impl BinImpl for BramaOverviewPage {}
}

glib::wrapper! {
    pub struct BramaOverviewPage(ObjectSubclass<imp::BramaOverviewPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl BramaOverviewPage {
    /// Starts reading and following the system state.
    pub fn set_backends(&self, backends: Rc<Backends>) {
        self.imp().backends.replace(Some(backends.clone()));
        let page = self.downgrade();
        backends.journal.connect_changed(move || {
            let Some(page) = page.upgrade() else {
                return false;
            };
            page.render_blocked();
            true
        });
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
                // An unreadable ufw.conf is taken for no ufw: the banner
                // speaks only of what is known.
                let ufw_conf = brama_sys::read_ufw_conf().unwrap_or_else(|err| {
                    eprintln!("brama-firewall: {}: {err}", brama_core::ufw::UFW_CONF);
                    None
                });
                let result = brama_dbus::load_overview(
                    &backends.firewall,
                    &backends.network,
                    &backends.authority,
                    &backends.systemd,
                    &bridge_ports(),
                    ufw_conf.as_deref(),
                )
                .await;
                let firewall = brama_dbus::load_firewall_state(
                    &backends.firewall,
                    &backends.authority,
                    &backends.services,
                )
                .await;
                let sockets = backends.read_sockets().await;
                let imp = page.imp();
                imp.loading.set(false);
                match result {
                    Ok(overview) => page.render(overview),
                    Err(err) => page.toast(
                        &gettext("Could not read the network state: {error}")
                            .replace("{error}", &err.to_string()),
                    ),
                }
                // The counter shows «—» when either part could not be read.
                imp.firewall.replace(firewall.ok());
                imp.sockets.replace(sockets.ok());
                page.render_exposed();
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
                page.imp().polling.set(false);
                page.imp().sockets.replace(sockets.ok());
                page.render_exposed();
            }
        ));
    }

    fn render_exposed(&self) {
        let imp = self.imp();
        let firewall = imp.firewall.borrow();
        let sockets = imp.sockets.borrow();
        let (count, locked) = match (firewall.as_ref(), sockets.as_ref()) {
            (Some((access, state)), Some(snapshot)) => (
                crate::listeners_page::exposed_count(*access, state, snapshot),
                *access == AccessLevel::Locked,
            ),
            _ => (None, false),
        };
        match count {
            Some(count) => imp.exposed_value.set_label(&count.to_string()),
            None => imp.exposed_value.set_label("—"),
        }
        imp.exposed_lock.set_visible(locked);
    }

    /// Packets refused in the last hour, from the journal.
    fn render_blocked(&self) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        let journal = &backends.journal;
        let (value, subtitle) = match journal.state() {
            JournalState::Ready => {
                let since = now().saturating_sub(Period::Hour.usec());
                let count = journal.log().count_since(since);
                (
                    count.to_string(),
                    ngettext(
                        "Packet",
                        "Packets",
                        u32::try_from(count).unwrap_or(u32::MAX),
                    ),
                )
            }
            JournalState::Denied => (
                "—".to_owned(),
                gettext("The system journal is not readable"),
            ),
            JournalState::Loading | JournalState::Failed(_) => ("—".to_owned(), gettext("Packets")),
        };
        imp.blocked_value.set_label(&value);
        imp.blocked_row.set_subtitle(&subtitle);
    }

    fn render(&self, overview: Overview) {
        let imp = self.imp();
        let default_zone = overview.default_zone.as_deref();

        // Banner, by priority.
        let (action, title, button, danger) = match overview.banner() {
            Some(Banner::Panic) => (
                BannerAction::DisablePanic,
                gettext("Panic mode: all network traffic is blocked"),
                Some(gettext("Turn Off")),
                true,
            ),
            Some(Banner::Ufw) => (
                BannerAction::ExplainUfw,
                gettext("ufw is active too: what Brama shows may be wrong"),
                Some(gettext("Details")),
                true,
            ),
            Some(Banner::Trusted { name }) => (
                BannerAction::None,
                gettext("“{network}” is in the trusted zone: all incoming connections are allowed")
                    .replace("{network}", &name),
                None,
                true,
            ),
            Some(Banner::Locked) => (
                BannerAction::Unlock,
                gettext("Rule details are hidden by the system policy"),
                Some(gettext("Unlock")),
                false,
            ),
            None => (BannerAction::None, String::new(), None, false),
        };
        imp.banner_action.set(Some(action));
        imp.banner.set_title(&title);
        imp.banner.set_button_label(button.as_deref());
        imp.banner.set_revealed(!title.is_empty());
        if danger {
            imp.banner.add_css_class("brama-danger");
        } else {
            imp.banner.remove_css_class("brama-danger");
        }

        // Current network.
        match &overview.primary {
            Some(primary) => {
                imp.current_group.set_visible(true);
                imp.no_network_page.set_visible(false);
                imp.network_row.set_title(&primary.name);
                imp.network_row.set_subtitle(&connection_subtitle(primary));
                imp.primary_switcher.render(
                    &SwitcherState::from_configured_zone(primary.configured_zone.as_deref()),
                    default_zone,
                    mismatch(primary, default_zone),
                );
            }
            None => {
                imp.current_group.set_visible(false);
                imp.no_network_page.set_visible(true);
            }
        }

        // Other active connections.
        for row in imp.other_rows.take() {
            imp.others_group.remove(&row);
        }
        for connection in &overview.others {
            let row = adw::ActionRow::builder()
                .title(&connection.name)
                .subtitle(other_subtitle(connection, default_zone))
                .build();
            // NetworkManager does not choose the zone of a connection it
            // only shows (an LXD or Docker bridge): nothing to open.
            if !connection.is_users() {
                imp.others_group.add(&row);
                imp.other_rows.borrow_mut().push(row);
                continue;
            }
            row.set_activatable(true);
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let uuid = connection.uuid.clone();
            row.connect_activated(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_| page.open_zone_dialog(&uuid)
            ));
            imp.others_group.add(&row);
            imp.other_rows.borrow_mut().push(row);
        }
        imp.others_group.set_visible(!overview.others.is_empty());

        // Allowed services.
        match overview.allowed {
            Some(Allowed::Everything) => {
                imp.services_value.set_label(&gettext("Everything allowed"));
                imp.services_lock.set_visible(false);
            }
            Some(Allowed::Services(count)) => {
                imp.services_value.set_label(&count.to_string());
                imp.services_lock.set_visible(false);
            }
            None => {
                imp.services_value.set_label("—");
                imp.services_lock
                    .set_visible(overview.access.hides_rule_details());
            }
        }

        imp.panic_button.set_visible(!overview.panic);

        // The open zone dialog follows its connection.
        let dialog = imp.dialog.borrow().clone();
        if let Some((uuid, dialog, switcher)) = dialog {
            match overview.connection(&uuid) {
                Some(connection) => switcher.render(
                    &SwitcherState::from_configured_zone(connection.configured_zone.as_deref()),
                    default_zone,
                    mismatch(connection, default_zone),
                ),
                None => {
                    dialog.close();
                }
            }
        }

        imp.model.replace(Some(overview));
    }

    fn set_zone(&self, uuid: String, zone: String, switcher: BramaZoneSwitcher) {
        let Some(backends) = self.backends() else {
            return;
        };
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                if let Err(err) = backends.set_network_zone(&uuid, &zone).await {
                    page.toast(
                        &gettext("Could not change the zone: {error}")
                            .replace("{error}", &err.to_string()),
                    );
                    // Show the state as it still is.
                    page.rerender_switcher(&uuid, &switcher);
                }
                // On success the display changes with the signal that follows.
            }
        ));
    }

    fn rerender_switcher(&self, uuid: &str, switcher: &BramaZoneSwitcher) {
        let model = self.imp().model.borrow();
        let Some(overview) = model.as_ref() else {
            switcher.set_sensitive(true);
            return;
        };
        match overview.connection(uuid) {
            Some(connection) => switcher.render(
                &SwitcherState::from_configured_zone(connection.configured_zone.as_deref()),
                overview.default_zone.as_deref(),
                mismatch(connection, overview.default_zone.as_deref()),
            ),
            None => switcher.set_sensitive(true),
        }
    }

    fn open_zone_dialog(&self, uuid: &str) {
        let imp = self.imp();
        let Some(connection) = imp
            .model
            .borrow()
            .as_ref()
            .and_then(|m| m.connection(uuid).cloned())
        else {
            return;
        };

        let switcher = BramaZoneSwitcher::default();
        switcher.set_margin_top(12);
        switcher.set_margin_bottom(24);
        switcher.set_margin_start(24);
        switcher.set_margin_end(24);
        let subtitle = gtk::Label::builder()
            .label(connection_subtitle(&connection))
            .css_classes(["dim-label"])
            .build();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
        content.append(&subtitle);
        content.append(&switcher);
        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&adw::HeaderBar::new());
        toolbar.set_content(Some(&content));

        let dialog = adw::Dialog::builder()
            .title(&connection.name)
            .content_width(420)
            .child(&toolbar)
            .build();

        let uuid = uuid.to_owned();
        switcher.connect_zone_selected(glib::clone!(
            #[weak(rename_to = page)]
            self,
            #[strong]
            uuid,
            move |switcher, zone| page.set_zone(uuid.clone(), zone.to_owned(), switcher.clone())
        ));
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| {
                page.imp().dialog.replace(None);
            }
        ));

        imp.dialog
            .replace(Some((uuid.clone(), dialog.clone(), switcher.clone())));
        self.rerender_switcher(&uuid, &switcher);
        dialog.present(Some(self));
    }

    fn on_banner_button(&self) {
        let Some(backends) = self.backends() else {
            return;
        };
        let action = self.imp().banner_action.get();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                match action {
                    Some(BannerAction::Unlock) => {
                        if backends.firewall.authorize_all().await.is_err() {
                            page.toast(&gettext("Not unlocked"));
                        }
                        // The access level is re-read either way.
                        page.schedule_reload();
                    }
                    Some(BannerAction::DisablePanic) => {
                        if let Err(err) = backends.firewall.disable_panic().await {
                            page.toast(
                                &gettext("Could not turn off panic mode: {error}")
                                    .replace("{error}", &err.to_string()),
                            );
                        }
                    }
                    Some(BannerAction::ExplainUfw) => page.explain_ufw(),
                    Some(BannerAction::None) | None => {}
                }
            }
        ));
    }

    /// Why two firewalls at once make the overview unreliable, and how to
    /// keep only firewalld. Brama does not touch ufw.
    fn explain_ufw(&self) {
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Two Firewalls Are Active")),
            Some(&gettext(
                "ufw and firewalld both filter network traffic, and a connection must pass both. A port that Brama shows as reachable from outside may be blocked by ufw, and the zones chosen here are not the whole story.\n\nBrama works with firewalld only and does not change ufw. To keep firewalld alone, turn ufw off with the administrator password:",
            )),
        );
        let command = gtk::Label::builder()
            .label("sudo ufw disable")
            .selectable(true)
            .css_classes(["monospace"])
            .build();
        dialog.set_extra_child(Some(&command));
        dialog.add_response("close", &gettext("Close"));
        dialog.present(Some(self));
    }

    fn confirm_panic(&self) {
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Block All Network Traffic?")),
            // One literal: xgettext must see exactly the string used at run time.
            Some(&gettext(
                "Every connection is cut at once, in both directions: VPN, SSH sessions, LXD containers and virtual machines, downloads and calls. Nothing gets in or out until panic mode is turned off.\n\nThe block is temporary and ends with a reboot.",
            )),
        );
        dialog.add_responses(&[
            ("cancel", &gettext("Cancel")),
            ("block", &gettext("Block Everything")),
        ]);
        dialog.set_response_appearance("block", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.connect_response(
            Some("block"),
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_, _| page.enable_panic()
            ),
        );
        dialog.present(Some(self));
    }

    fn enable_panic(&self) {
        let Some(backends) = self.backends() else {
            return;
        };
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                if let Err(err) = backends.firewall.enable_panic().await {
                    page.toast(
                        &gettext("Could not turn on panic mode: {error}")
                            .replace("{error}", &err.to_string()),
                    );
                }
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

fn connection_subtitle(connection: &NetConnection) -> String {
    let kind = labels::connection_kind(&connection.kind);
    match &connection.interface {
        Some(interface) => format!("{kind} · {interface}"),
        None => kind,
    }
}

fn other_subtitle(connection: &NetConnection, default_zone: Option<&str>) -> String {
    let filtered = connection.zone(default_zone);
    let origin = filtered.as_ref().map(|(_, origin)| origin);
    if connection.external || connection.bridge.is_some() {
        // «External bridge · Trusted (all incoming allowed)», «Port of the
        // bridge lxdbr0 · Trusted (all incoming allowed)»
        let kind = match &connection.bridge {
            Some(bridge) => gettext("Port of the bridge {bridge}").replace("{bridge}", bridge),
            None => labels::external_kind(&connection.kind),
        };
        let zone = match &filtered {
            Some((zone, _)) if zone == TRUSTED_ZONE => labels::trusted_zone_note(),
            Some((zone, _)) => labels::zone(zone),
            None => gettext("No zone"),
        };
        let zone = match origin {
            Some(ZoneOrigin::Unbound) => with_origin(zone, &ZoneOrigin::Unbound),
            _ => zone,
        };
        // Its name is usually the interface; the title shows it already.
        return match &connection.interface {
            Some(interface) if *interface != connection.name => {
                format!("{interface} · {kind} · {zone}")
            }
            _ => format!("{kind} · {zone}"),
        };
    }
    let zone = match filtered {
        Some((zone, origin)) => {
            let zone = gettext("Zone: {zone}").replace("{zone}", &labels::zone(&zone));
            match origin {
                ZoneOrigin::Unbound => with_origin(zone, &origin),
                _ => zone,
            }
        }
        None => gettext("No zone"),
    };
    format!("{} · {zone}", connection_subtitle(connection))
}

fn with_origin(zone: String, origin: &ZoneOrigin) -> String {
    match labels::zone_origin(origin) {
        Some(origin) => format!("{zone} ({origin})"),
        None => zone,
    }
}

fn mismatch<'a>(
    connection: &'a NetConnection,
    default_zone: Option<&'a str>,
) -> Option<Mismatch<'a>> {
    if !connection.zone_mismatch(default_zone) {
        return None;
    }
    Some(Mismatch {
        interface: connection.interface.as_deref()?,
        expected: connection.expected_zone(default_zone),
        effective: connection.effective_zone.as_deref(),
    })
}
