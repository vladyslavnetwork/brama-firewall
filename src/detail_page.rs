// SPDX-License-Identifier: GPL-3.0-or-later
//! A page of details opened over another one, kept up to date while it is
//! open. Goes away when the user goes back.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

use crate::backends::Backends;
use crate::window::BramaWindow;

const RELOAD_DELAY: Duration = Duration::from_millis(150);

type Refresh = Rc<dyn Fn(&BramaDetailPage)>;

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct BramaDetailPage {
        pub content: adw::PreferencesPage,
        pub groups: RefCell<Vec<adw::PreferencesGroup>>,
        /// What the groups were built from.
        pub shown: RefCell<Option<String>>,
        pub refresh: RefCell<Option<Refresh>>,
        pub scheduled: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for BramaDetailPage {
        const NAME: &'static str = "BramaDetailPage";
        type Type = super::BramaDetailPage;
        type ParentType = adw::NavigationPage;
    }

    impl ObjectImpl for BramaDetailPage {
        fn constructed(&self) {
            self.parent_constructed();
            let toolbar = adw::ToolbarView::new();
            toolbar.add_top_bar(&adw::HeaderBar::new());
            toolbar.set_content(Some(&self.content));
            self.obj().set_child(Some(&toolbar));
        }
    }

    impl WidgetImpl for BramaDetailPage {}
    impl NavigationPageImpl for BramaDetailPage {}
}

glib::wrapper! {
    pub struct BramaDetailPage(ObjectSubclass<imp::BramaDetailPage>)
        @extends adw::NavigationPage, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl BramaDetailPage {
    /// Opens the page in the window of `from`. `refresh` reads the state and
    /// ends with [`Self::show`]; it is called now, after every change of the
    /// firewall and every few seconds, as sockets have no signals.
    pub fn open(
        from: &impl IsA<gtk::Widget>,
        backends: &Rc<Backends>,
        title: &str,
        refresh: impl Fn(&Self) + 'static,
    ) {
        let Some(window) = from.root().and_downcast::<BramaWindow>() else {
            return;
        };
        let page: Self = glib::Object::builder().property("title", title).build();
        page.imp().refresh.replace(Some(Rc::new(refresh)));
        page.refresh();
        crate::watch::follow_changes(backends, &page, Self::schedule_refresh);
        glib::timeout_add_local(
            crate::listeners_page::SOCKET_POLL,
            glib::clone!(
                #[weak]
                page,
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || {
                    if page.is_mapped() {
                        page.refresh();
                    }
                    glib::ControlFlow::Continue
                }
            ),
        );
        window.push_page(page.upcast_ref());
    }

    pub fn refresh(&self) {
        let refresh = self.imp().refresh.borrow().clone();
        if let Some(refresh) = refresh {
            refresh(self);
        }
    }

    pub fn schedule_refresh(&self) {
        let imp = self.imp();
        if imp.scheduled.replace(true) {
            return;
        }
        glib::timeout_add_local_once(
            RELOAD_DELAY,
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move || {
                    page.imp().scheduled.set(false);
                    page.refresh();
                }
            ),
        );
    }

    /// Shows the groups `build` makes, unless they would be the same: `key`
    /// stands for everything they are built from, so the keyboard focus and
    /// the scroll position stay.
    pub fn show(&self, key: String, build: impl FnOnce() -> Vec<adw::PreferencesGroup>) {
        let imp = self.imp();
        if imp.shown.borrow().as_ref() == Some(&key) {
            return;
        }
        for group in imp.groups.take() {
            imp.content.remove(&group);
        }
        let groups = build();
        for group in &groups {
            imp.content.add(group);
        }
        imp.groups.replace(groups);
        imp.shown.replace(Some(key));
    }

    /// Goes back, when what the page is about is gone.
    pub fn leave(&self) {
        if let Some(window) = self.root().and_downcast::<BramaWindow>() {
            window.leave_page(self.upcast_ref());
        }
    }
}

/// A row that says one thing: what, and its value.
pub fn property_row(title: &str, value: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(title)
        .subtitle(value)
        .subtitle_selectable(true)
        .use_markup(false)
        .build();
    row.add_css_class("property");
    row
}

/// A row that does something when pressed.
pub fn button_row(title: &str, on_activated: impl Fn(&adw::ButtonRow) + 'static) -> adw::ButtonRow {
    let row = adw::ButtonRow::builder().title(title).build();
    row.connect_activated(on_activated);
    row
}
