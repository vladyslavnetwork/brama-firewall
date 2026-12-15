// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gettextrs::gettext;
use gtk::{gio, glib};

use crate::backends::Backends;
use crate::journal_page::BramaJournalPage;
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
        pub stack: TemplateChild<gtk::Stack>,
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

            self.sidebar_list.connect_row_selected(glib::clone!(
                #[weak(rename_to = imp)]
                self,
                move |_, row| {
                    if let Some(row) = row {
                        imp.show_page(&row.widget_name());
                    }
                }
            ));
            // Pick the first section (Overview) without switching to the
            // content view, so a narrow window opens on the sidebar.
            if let Some(first) = self.sidebar_list.row_at_index(0) {
                self.sidebar_list.select_row(Some(&first));
            }
            self.split_view.set_show_content(false);

            let obj = self.obj();
            // Lets pages open another page, like the overview's counters.
            let show_page = gio::SimpleAction::new("show-page", Some(glib::VariantTy::STRING));
            show_page.connect_activate(glib::clone!(
                #[weak(rename_to = imp)]
                self,
                move |_, parameter| {
                    if let Some(name) = parameter.and_then(|p| p.str()) {
                        imp.select_page(name);
                    }
                }
            ));
            obj.add_action(&show_page);
            glib::spawn_future_local(glib::clone!(
                #[weak]
                obj,
                async move {
                    match Backends::connect().await {
                        Ok(backends) => {
                            let backends = Rc::new(backends);
                            obj.imp().overview_page.set_backends(backends.clone());
                            obj.imp().zones_page.set_backends(backends.clone());
                            obj.imp().listeners_page.set_backends(backends.clone());
                            obj.imp().journal_page.set_backends(backends.clone());
                            obj.imp().follow_journal(&backends);
                        }
                        Err(err) => obj.add_toast(adw::Toast::new(
                            &gettext("Could not connect to the system bus: {error}")
                                .replace("{error}", &err.to_string()),
                        )),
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

        /// Selects the sidebar row of a page, which shows it.
        fn select_page(&self, name: &str) {
            let mut index = 0;
            while let Some(row) = self.sidebar_list.row_at_index(index) {
                if row.widget_name() == name {
                    self.sidebar_list.select_row(Some(&row));
                    return;
                }
                index += 1;
            }
        }

        /// Shows the page of the stack named like the sidebar row.
        fn show_page(&self, name: &str) {
            let Some(child) = self.stack.child_by_name(name) else {
                return;
            };
            self.stack.set_visible_child(&child);
            if let Some(title) = self.stack.page(&child).title() {
                self.content_page.set_title(&title);
            }
            self.split_view.set_show_content(true);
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
}
