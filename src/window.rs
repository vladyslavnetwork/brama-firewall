// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use brama_core::NetConnection;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::backends::Backends;
use crate::journal_page::BramaJournalPage;
use crate::labels;
use crate::listeners_page::BramaListenersPage;
use crate::overview_page::BramaOverviewPage;
use crate::zones_page::BramaZonesPage;

mod imp {
    use super::*;

    #[derive(Debug, Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/vladyslavnetwork/BramaFirewall/ui/window.ui")]
    pub struct BramaWindow {
        #[template_child]
        pub toast_overlay: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub overview_page: TemplateChild<BramaOverviewPage>,
        #[template_child]
        pub zones_page: TemplateChild<BramaZonesPage>,
        #[template_child]
        pub listeners_page: TemplateChild<BramaListenersPage>,
        #[template_child]
        pub journal_page: TemplateChild<BramaJournalPage>,
        #[template_child]
        pub split_view: TemplateChild<adw::NavigationSplitView>,
        #[template_child]
        pub sidebar_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub content_page: TemplateChild<adw::NavigationPage>,
        #[template_child]
        pub content_view: TemplateChild<adw::NavigationView>,
        /// The open «What is this network?» dialog and its connection.
        pub question: RefCell<Option<(String, adw::AlertDialog)>>,
        /// Set while the sidebar follows the page, not the user.
        pub following: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BramaWindow {
        const NAME: &'static str = "BramaWindow";
        type Type = super::BramaWindow;
        type ParentType = adw::ApplicationWindow;

        fn class_init(klass: &mut Self::Class) {
            BramaOverviewPage::ensure_type();
            BramaZonesPage::ensure_type();
            BramaListenersPage::ensure_type();
            BramaJournalPage::ensure_type();
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for BramaWindow {
        fn constructed(&self) {
            self.parent_constructed();

            // Choosing a section starts anew: «Back» leads nowhere from it,
            // as in GNOME Settings. Also when it is chosen already.
            self.sidebar_list.connect_row_selected(glib::clone!(
                #[weak(rename_to = imp)]
                self,
                move |_, row| {
                    if let Some(row) = row
                        && !imp.following.get()
                    {
                        imp.start_from(&row.widget_name());
                    }
                }
            ));
            self.sidebar_list.connect_row_activated(glib::clone!(
                #[weak(rename_to = imp)]
                self,
                move |_, row| imp.start_from(&row.widget_name())
            ));
            self.content_view.connect_visible_page_notify(glib::clone!(
                #[weak(rename_to = imp)]
                self,
                move |_| imp.follow_page()
            ));
            self.follow_page();
            // A narrow window opens on the sidebar.
            self.split_view.set_show_content(false);

            let obj = self.obj();
            // Lets pages open another page, with a way back.
            let show_page = gio::SimpleAction::new("show-page", Some(glib::VariantTy::STRING));
            show_page.connect_activate(glib::clone!(
                #[weak(rename_to = imp)]
                self,
                move |_, parameter| {
                    if let Some(name) = parameter.and_then(|p| p.str()) {
                        imp.open_page(name);
                    }
                }
            ));
            obj.add_action(&show_page);
            glib::spawn_future_local(glib::clone!(
                #[weak]
                obj,
                async move {
                    match Backends::shared().await {
                        Ok(backends) => {
                            obj.imp().overview_page.set_backends(backends.clone());
                            obj.imp().zones_page.set_backends(backends.clone());
                            obj.imp().listeners_page.set_backends(backends.clone());
                            obj.imp().journal_page.set_backends(backends.clone());
                            obj.imp().follow_journal(&backends);
                        }
                        Err(err) => obj.tell_failure(
                            &gettext("Could not reach the system services: {error}"),
                            &err,
                        ),
                    }
                }
            ));
        }
    }

    impl BramaWindow {
        /// The journal is followed only while the window is shown.
        pub(super) fn follow_journal(&self, backends: &Rc<Backends>) {
            let obj = self.obj();
            if obj.is_mapped() {
                backends.journal.start();
            }
            let journal = backends.journal.clone();
            obj.connect_map(move |_| journal.start());
            let journal = backends.journal.clone();
            obj.connect_unmap(move |_| journal.stop());
        }

        /// Shows a section with nothing to go back to.
        pub(super) fn start_from(&self, name: &str) {
            if self.content_view.find_page(name).is_none() {
                return;
            }
            self.content_view.replace_with_tags(&[name]);
            self.split_view.set_show_content(true);
        }

        /// Opens a section over the current page; «Back» returns to it. A
        /// section that is already on the way here is returned to.
        pub(super) fn open_page(&self, name: &str) {
            let view = &self.content_view;
            if view.visible_page_tag().as_deref() != Some(name) && !view.pop_to_tag(name) {
                view.push_by_tag(name);
            }
            self.split_view.set_show_content(true);
        }

        /// The sidebar marks the section on the screen; a page of details
        /// belongs to the section it was opened from.
        fn follow_page(&self) {
            let Some(page) = self.content_view.visible_page() else {
                return;
            };
            self.content_page.set_title(&page.title());
            let Some(tag) = page.tag() else {
                return;
            };
            let mut index = 0;
            while let Some(row) = self.sidebar_list.row_at_index(index) {
                if row.widget_name() == tag {
                    self.following.set(true);
                    self.sidebar_list.select_row(Some(&row));
                    self.following.set(false);
                    return;
                }
                index += 1;
            }
        }
    }

    impl WidgetImpl for BramaWindow {}
    impl WindowImpl for BramaWindow {}
    impl ApplicationWindowImpl for BramaWindow {}
    impl AdwApplicationWindowImpl for BramaWindow {}
}

glib::wrapper! {
    pub struct BramaWindow(ObjectSubclass<imp::BramaWindow>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl BramaWindow {
    pub fn new(app: &adw::Application) -> Self {
        glib::Object::builder().property("application", app).build()
    }

    pub fn add_toast(&self, toast: adw::Toast) {
        self.imp().toast_overlay.add_toast(toast);
    }

    /// Tells what did not work; the original text is behind «Details».
    pub fn tell_failure(&self, message: &str, error: &brama_dbus::Error) {
        self.add_toast(crate::failure::Failure::new(message, error).toast(self));
    }

    /// Shows a section by its sidebar name, as if chosen there.
    pub fn show_section(&self, name: &str) {
        self.imp().start_from(name);
    }

    /// Opens a section over the current page, with a way back.
    pub fn push_section(&self, name: &str) {
        self.imp().open_page(name);
    }

    /// Opens a page of details over the current one.
    pub fn push_page(&self, page: &adw::NavigationPage) {
        self.imp().content_view.push(page);
        self.imp().split_view.set_show_content(true);
    }

    /// Goes back from `page`, if it is on the screen.
    pub fn leave_page(&self, page: &adw::NavigationPage) {
        let view = &self.imp().content_view;
        if view.visible_page().as_ref() == Some(page) {
            view.pop();
        }
    }

    /// Opens «Networks & Protection» with this zone, with a way back.
    pub fn open_zone(&self, zone: &str) {
        self.imp().zones_page.show_zone(zone);
        self.imp().open_page("zones");
    }

    /// «Block Everything» or its end, asked from the top bar: the same
    /// questions as on the overview, shown there.
    pub fn ask_panic(&self, block: bool) {
        self.show_section("overview");
        self.imp().overview_page.ask_panic(block);
    }

    /// «What is this network?» for a network that just connected.
    pub fn ask_network(&self, connection: &NetConnection, backends: Rc<Backends>) {
        let imp = self.imp();
        if let Some((uuid, dialog)) = imp.question.take() {
            if uuid == connection.uuid {
                imp.question.replace(Some((uuid, dialog)));
                return;
            }
            dialog.close();
        }
        let uuid = connection.uuid.clone();
        let dialog = crate::network_question::present(
            self,
            connection,
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                #[strong]
                uuid,
                move |choice| {
                    let backends = backends.clone();
                    let uuid = uuid.clone();
                    glib::spawn_future_local(async move {
                        if let Err(err) = backends.set_network_zone(&uuid, choice.zone()).await {
                            window.tell_failure(
                                &gettext("Could not change the type of the network: {error}"),
                                &err,
                            );
                        }
                    });
                }
            ),
        );
        dialog.connect_closed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |closed| {
                let imp = window.imp();
                let current = imp.question.take();
                // Keep a newer dialog.
                if let Some((uuid, dialog)) = current
                    && dialog != *closed
                {
                    imp.question.replace(Some((uuid, dialog)));
                }
            }
        ));
        imp.question.replace(Some((uuid, dialog)));
    }

    /// The zone of `uuid` was chosen elsewhere, or it disconnected.
    pub fn answered(&self, uuid: &str) {
        let open = self.imp().question.borrow().clone();
        if let Some((open, dialog)) = open
            && open == uuid
        {
            dialog.close();
        }
    }

    /// Why a zone changed outside NetworkManager and how to return it.
    /// Brama does not change zones of interfaces past NetworkManager
    /// (docs/architecture.md).
    pub fn explain_zone(&self, network: &str, interface: &str, zone: &str, expected: &str) {
        let zone = if zone.is_empty() {
            gettext("No type")
        } else {
            labels::zone(zone)
        };
        let expected = if expected.is_empty() {
            gettext("Not chosen")
        } else {
            labels::zone(expected)
        };
        let body = gettext(
            "Another program changed the type of “{network}” to “{zone}” directly in the firewall ({interface}).\n\nTo return “{expected}”, disconnect from the network and connect again. An administrator can also do it with this command:",
        )
        .replace("{interface}", interface)
        .replace("{network}", network)
        .replace("{zone}", &zone)
        .replace("{expected}", &expected);
        let dialog = adw::AlertDialog::new(
            Some(&gettext("Another Program Changed the Network Type")),
            Some(&body),
        );
        let command = gtk::Label::builder()
            .label("sudo firewall-cmd --reload")
            .selectable(true)
            .css_classes(["monospace"])
            .build();
        dialog.set_extra_child(Some(&command));
        dialog.add_response("close", &gettext("Close"));
        dialog.present(Some(self));
    }
}
