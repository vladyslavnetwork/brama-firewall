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
    AccessLevel, Allowed, Banner, FirewallState, Guard, NetConnection, Overview, Period,
    SwitcherState, TRUSTED_ZONE, ZoneOrigin,
};
use brama_dbus::FirewallBackend;
use brama_sys::Snapshot;
use gettextrs::{gettext, ngettext};
use gtk::{gio, glib};

use crate::backends::{Backends, bridge_ports, ufw_conf};
use crate::indicator::{guard_icon, guard_text};
use crate::journal_watch::{JournalState, now};
use crate::labels;
use crate::settings::{self, BACKGROUND_KEY};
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
        pub state_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub state_icon: TemplateChild<gtk::Image>,
        #[template_child]
        pub background_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub background_button: TemplateChild<gtk::Button>,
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
        pub services_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub services_value: TemplateChild<gtk::Label>,
        #[template_child]
        pub exposed_row: TemplateChild<adw::ActionRow>,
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
        /// LogDenied; `None` while the system policy hides it.
        pub recording: RefCell<Option<String>>,
        pub polling: Cell<bool>,
        pub other_rows: RefCell<Vec<gtk::Widget>>,
        /// «Virtual Networks» was opened.
        pub virtual_open: Cell<bool>,
        pub settings: RefCell<Option<gio::Settings>>,
        pub ufw_monitor: RefCell<Option<gio::FileMonitor>>,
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

            self.services_row.connect_activated(glib::clone!(
                #[weak]
                obj,
                move |_| obj.open_current_zone()
            ));
            self.background_button.connect_clicked(glib::clone!(
                #[weak]
                obj,
                move |_| {
                    if let Some(settings) = obj.imp().settings.borrow().as_ref() {
                        settings::set_boolean(settings, BACKGROUND_KEY, true);
                    }
                }
            ));
            if let Some(settings) = settings::open() {
                settings.connect_changed(
                    Some(BACKGROUND_KEY),
                    glib::clone!(
                        #[weak]
                        obj,
                        move |_, _| obj.render_background()
                    ),
                );
                self.settings.replace(Some(settings));
            }
            obj.render_background();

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
        let page = self.downgrade();
        self.imp()
            .ufw_monitor
            .replace(crate::watch::follow_ufw(move || {
                if let Some(page) = page.upgrade() {
                    page.schedule_reload();
                }
            }));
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
                let result = brama_dbus::load_overview(
                    &backends.firewall,
                    &backends.network,
                    &backends.authority,
                    &backends.systemd,
                    &bridge_ports(),
                    ufw_conf().as_deref(),
                )
                .await;
                let firewall = brama_dbus::load_firewall_state(
                    &backends.firewall,
                    &backends.authority,
                    &backends.services,
                )
                .await;
                let recording = match &firewall {
                    Ok((access, _)) if access.can_read_runtime() => {
                        backends.firewall.log_denied().await.ok()
                    }
                    _ => None,
                };
                let sockets = backends.read_sockets().await;
                let imp = page.imp();
                imp.loading.set(false);
                imp.recording.replace(recording);
                match result {
                    Ok(overview) => page.render(overview),
                    Err(err) => page.render_error(&err),
                }
                // The counter is empty when either part could not be read.
                imp.firewall.replace(firewall.ok());
                imp.sockets.replace(sockets.ok());
                page.render_exposed();
                page.render_blocked();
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

    /// Whether Brama stays when the window is closed.
    fn render_background(&self) {
        let imp = self.imp();
        let on = imp
            .settings
            .borrow()
            .as_ref()
            .is_some_and(|settings| settings.boolean(BACKGROUND_KEY));
        let row = &imp.background_row;
        if on {
            row.set_title(&gettext("Brama is watching in the background"));
            row.set_subtitle(&gettext(
                "It asks about new networks and tells when something changes, even with the window closed.",
            ));
        } else {
            row.set_title(&gettext("Background mode is off"));
            row.set_subtitle(&gettext(
                "The firewall works anyway, but nobody asks about new networks or tells about changes.",
            ));
        }
        imp.background_button.set_visible(!on);
    }

    /// The state in one line, the first thing on the page.
    fn render_state(&self, guard: Option<&Guard>) {
        let imp = self.imp();
        let (icon, class) = match guard {
            Some(guard) => (
                guard_icon(guard),
                match guard {
                    Guard::Fine => "success",
                    Guard::Warning(_) => "warning",
                    Guard::Blocked => "error",
                },
            ),
            None => ("dialog-question-symbolic".to_owned(), "warning"),
        };
        imp.state_icon.set_icon_name(Some(&icon));
        imp.state_icon.set_css_classes(&["lowres-icon", class]);
    }

    fn render_error(&self, error: &brama_dbus::Error) {
        let imp = self.imp();
        self.render_state(None);
        imp.state_row
            .set_title(&gettext("Not known whether the firewall works"));
        imp.state_row
            .set_subtitle(&crate::failure::sentence(&crate::failure::reason(error)));
        crate::actions::tell_failure(
            self,
            &gettext("Could not read the state of the firewall: {error}"),
            error,
        );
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
        imp.exposed_value
            .set_label(&count.map(|c| c.to_string()).unwrap_or_default());
        imp.exposed_row.set_subtitle(&match count {
            None if locked => gettext("Unlock to see"),
            None => gettext("Not known"),
            Some(0) => gettext("No other device can connect to a program here"),
            Some(_) => gettext("Other devices can connect to them"),
        });
    }

    /// Attempts refused in the last hour, from the journal.
    fn render_blocked(&self) {
        let imp = self.imp();
        let Some(backends) = self.backends() else {
            return;
        };
        let journal = &backends.journal;
        let recording = imp.recording.borrow().clone();
        let (value, subtitle) = match journal.state() {
            JournalState::Ready => {
                let since = now().saturating_sub(Period::Hour.usec());
                let count = journal.log().count_since(since);
                match recording.as_deref() {
                    // Nothing is written down: «0» would say nobody tried.
                    Some("off") if count == 0 => (
                        String::new(),
                        gettext("The firewall does not record who tried to connect"),
                    ),
                    None if count == 0 => (
                        String::new(),
                        gettext("Unlock to see whether attempts are recorded"),
                    ),
                    _ => (
                        count.to_string(),
                        ngettext(
                            "Attempt to connect",
                            "Attempts to connect",
                            u32::try_from(count).unwrap_or(u32::MAX),
                        ),
                    ),
                }
            }
            JournalState::Denied => (
                String::new(),
                gettext("Your account may not read the system journal"),
            ),
            JournalState::Loading | JournalState::Failed(_) => {
                (String::new(), gettext("Not known"))
            }
        };
        imp.blocked_value.set_label(&value);
        imp.blocked_row.set_subtitle(&subtitle);
    }

    fn render(&self, overview: Overview) {
        let imp = self.imp();
        let default_zone = overview.default_zone.as_deref();

        let connections: Vec<NetConnection> = overview.connections().cloned().collect();
        let guard = Guard::new(overview.panic, overview.ufw_active, &connections, None);
        self.render_state(Some(&guard));
        imp.state_row.set_title(&guard_text(&guard));
        imp.state_row.set_subtitle(&match &guard {
            Guard::Fine => gettext("Only what you allowed is let in."),
            Guard::Warning(_) => String::new(),
            Guard::Blocked => gettext("Nothing gets in or out of this computer."),
        });

        // Banner, by priority.
        let (action, title, button, danger) = match overview.banner() {
            Some(Banner::Panic) => (
                BannerAction::DisablePanic,
                gettext("Everything is blocked: there is no network until you unblock it"),
                Some(gettext("Unblock")),
                true,
            ),
            Some(Banner::Ufw) => (
                BannerAction::ExplainUfw,
                gettext("A second firewall (ufw) is on: what Brama shows may be wrong"),
                Some(gettext("Details")),
                true,
            ),
            Some(Banner::Trusted { name }) => (
                BannerAction::None,
                gettext(
                    "Any device on “{network}” can connect to this computer: nothing is closed",
                )
                .replace("{network}", &name),
                None,
                true,
            ),
            Some(Banner::Locked) => (
                BannerAction::Unlock,
                gettext("To see and change the rules, press “Unlock”. A password will be needed."),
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
        let (users, virtual_ones): (Vec<_>, Vec<_>) =
            overview.others.iter().partition(|c| c.is_users());
        for connection in users {
            let row = adw::ActionRow::builder()
                .title(&connection.name)
                .subtitle(other_subtitle(connection, default_zone))
                .use_markup(false)
                .activatable(true)
                .build();
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let uuid = connection.uuid.clone();
            row.connect_activated(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_| page.open_zone_dialog(&uuid)
            ));
            self.add_other(row.upcast());
        }
        // Networks of containers and virtual machines: nothing to choose.
        if !virtual_ones.is_empty() {
            let rows = virtual_ones
                .into_iter()
                .map(|c| (c.name.clone(), other_subtitle(c, default_zone)))
                .collect();
            let row = virtual_networks(rows, imp.virtual_open.get());
            row.connect_expanded_notify(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |row| page.imp().virtual_open.set(row.is_expanded())
            ));
            self.add_other(row.upcast());
        }
        imp.others_group.set_visible(!overview.others.is_empty());

        // Allowed services.
        let (value, subtitle) = match overview.allowed {
            Some(Allowed::Everything) => (
                gettext("All"),
                gettext("This network type lets everything in"),
            ),
            Some(Allowed::Services(count)) => (
                count.to_string(),
                gettext("Turned on for this type of network"),
            ),
            None if overview.access.hides_rule_details() => {
                (String::new(), gettext("Unlock to see"))
            }
            None => (String::new(), gettext("Not known")),
        };
        imp.services_value.set_label(&value);
        imp.services_row.set_subtitle(&subtitle);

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

    fn add_other(&self, row: gtk::Widget) {
        let imp = self.imp();
        imp.others_group.add(&row);
        imp.other_rows.borrow_mut().push(row);
    }

    /// «Networks & Protection» on the type of the current network.
    fn open_current_zone(&self) {
        let zone = self.imp().model.borrow().as_ref().and_then(|m| {
            let primary = m.primary.as_ref()?;
            Some(primary.zone(m.default_zone.as_deref())?.0)
        });
        let Some(window) = self.root().and_downcast::<crate::window::BramaWindow>() else {
            return;
        };
        match zone {
            Some(zone) => window.open_zone(&zone),
            None => window.push_section("zones"),
        }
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
                    crate::actions::tell_failure(
                        &page,
                        &gettext("Could not change the type of the network: {error}"),
                        &err,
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
        match action {
            // The access level is re-read either way.
            Some(BannerAction::Unlock) => crate::actions::unlock(
                crate::actions::Host::new(self, Self::schedule_reload),
                backends,
            ),
            Some(BannerAction::DisablePanic) => self.set_panic(false),
            Some(BannerAction::ExplainUfw) => self.explain_ufw(),
            Some(BannerAction::None) | None => {}
        }
    }

    /// Why two firewalls at once make the overview unreliable, and how to
    /// keep only firewalld. Brama does not touch ufw.
    fn explain_ufw(&self) {
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Two Firewalls Are On")),
            Some(&gettext(
                "This computer has two firewalls on: firewalld, which Brama shows, and ufw. A connection must pass both, so something Brama shows as open may still be closed.\n\nBrama does not change ufw. To keep only the firewall Brama works with, turn ufw off with this command and the administrator password:",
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
            Some(&gettext("Block Everything?")),
            // One literal: xgettext must see exactly the string used at run time.
            Some(&gettext(
                "All connections are cut at once, in both directions: websites, calls, downloads, VPN, remote sessions, containers and virtual machines. Nothing gets in or out until you unblock it.\n\nA restart of the computer ends the block too.",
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
                move |_, _| page.set_panic(true)
            ),
        );
        dialog.present(Some(self));
    }

    /// Asked from the indicator: the same question as the button's, or
    /// whether to end the block.
    pub fn ask_panic(&self, block: bool) {
        if block {
            self.confirm_panic();
            return;
        }
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Unblock Everything?")),
            Some(&gettext(
                "The network works again, with the same rules as before the block.",
            )),
        );
        dialog.add_responses(&[
            ("cancel", &gettext("Cancel")),
            ("unblock", &gettext("Unblock")),
        ]);
        dialog.set_response_appearance("unblock", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("unblock"));
        dialog.set_close_response("cancel");
        dialog.connect_response(
            Some("unblock"),
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_, _| page.set_panic(false)
            ),
        );
        dialog.present(Some(self));
    }

    fn set_panic(&self, on: bool) {
        // Asked right after the start, the page has no backends yet.
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = page)]
            self,
            async move {
                let result = match Backends::shared().await {
                    Ok(backends) if on => backends.firewall.enable_panic().await,
                    Ok(backends) => backends.firewall.disable_panic().await,
                    Err(err) => Err(err),
                };
                let message = if on {
                    gettext("Could not block the network: {error}")
                } else {
                    gettext("Could not unblock the network: {error}")
                };
                if let Err(err) = result {
                    crate::actions::tell_failure(&page, &message, &err);
                }
            }
        ));
    }
}

/// «Virtual Networks (6)»: those other programs set up for themselves, with
/// what is known about each inside.
pub fn virtual_networks(rows: Vec<(String, String)>, open: bool) -> adw::ExpanderRow {
    let row = adw::ExpanderRow::builder()
        .title(gettext("Virtual networks ({count})").replace("{count}", &rows.len().to_string()))
        .subtitle(gettext(
            "Made by programs such as Docker or LXD for containers and virtual machines",
        ))
        .use_markup(false)
        .expanded(open)
        .build();
    for (title, subtitle) in rows {
        row.add_row(
            &adw::ActionRow::builder()
                .title(title)
                .subtitle(subtitle)
                .use_markup(false)
                .build(),
        );
    }
    row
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
            Some(bridge) => gettext("Part of {bridge}").replace("{bridge}", bridge),
            None => labels::external_kind(&connection.kind),
        };
        let zone = match &filtered {
            Some((zone, _)) if zone == TRUSTED_ZONE => labels::trusted_zone_note(),
            Some((zone, _)) => labels::zone(zone),
            None => gettext("No type"),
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
            let zone = labels::zone(&zone);
            match origin {
                ZoneOrigin::Unbound => with_origin(zone, &origin),
                _ => zone,
            }
        }
        None => gettext("No type"),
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
