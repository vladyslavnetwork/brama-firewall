// SPDX-License-Identifier: GPL-3.0-or-later
//! «How It Works»: three steps for someone who has never heard of
//! firewalls. Shown once by itself, then from the main menu.

use adw::prelude::*;
use gettextrs::gettext;

use crate::config;

/// Shows the steps over `parent`.
pub fn present(parent: &impl IsA<gtk::Widget>) {
    let carousel = adw::Carousel::builder()
        .vexpand(true)
        .hexpand(true)
        .allow_long_swipes(false)
        .build();
    for (icon, title, text) in [
        (
            config::APP_ID,
            gettext("Brama Guards the Entrance"),
            gettext(
                "Every device on a network can try to connect to this computer. Brama shows which programs can be reached from outside, closes what you do not need and tells who tried to get in.",
            ),
        ),
        (
            "network-wired-symbolic",
            gettext("Every Network Has a Type"),
            gettext(
                "Home: your own network, where devices may find each other.\nWork: a network you know, a little stricter.\nPublic: cafés, stations, hotels; as little as possible is open.\n\nChoose the type once, and Brama remembers it for this network.",
            ),
        ),
        (
            "changes-allow-symbolic",
            gettext("What “Unlock” Means"),
            gettext(
                "The rules belong to the whole computer, so the system shows and changes them only after you enter your password. Brama itself never sees the password. After a few minutes it locks again.",
            ),
        ),
    ] {
        let page = adw::StatusPage::builder()
            .icon_name(icon)
            .title(title)
            .description(text)
            .hexpand(true)
            .css_classes(["compact"])
            .build();
        carousel.append(&page);
    }

    let dots = adw::CarouselIndicatorDots::new();
    dots.set_carousel(Some(&carousel));
    let next = gtk::Button::builder()
        .halign(gtk::Align::Center)
        .css_classes(["pill", "suggested-action"])
        .build();
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_bottom(24)
        .build();
    content.append(&carousel);
    content.append(&dots);
    content.append(&next);
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    toolbar.set_content(Some(&content));
    let dialog = adw::Dialog::builder()
        .title(gettext("How It Works"))
        .content_width(460)
        .content_height(520)
        .child(&toolbar)
        .default_widget(&next)
        .build();

    let is_last =
        |carousel: &adw::Carousel| carousel.position() + 1.5 > f64::from(carousel.n_pages());
    let label = move |carousel: &adw::Carousel| {
        if is_last(carousel) {
            gettext("Start")
        } else {
            gettext("Next")
        }
    };
    next.set_label(&label(&carousel));
    let button = next.downgrade();
    carousel.connect_position_notify(move |carousel| {
        if let Some(button) = button.upgrade() {
            button.set_label(&label(carousel));
        }
    });
    let shown = dialog.downgrade();
    let pages = carousel.downgrade();
    next.connect_clicked(move |_| {
        let (Some(dialog), Some(carousel)) = (shown.upgrade(), pages.upgrade()) else {
            return;
        };
        if is_last(&carousel) {
            dialog.close();
            return;
        }
        // The page after the one the carousel rests on or moves to.
        let mut index = 0;
        while f64::from(index) <= carousel.position() + 0.01 && index + 1 < carousel.n_pages() {
            index += 1;
        }
        carousel.scroll_to(&carousel.nth_page(index), true);
    });
    dialog.present(Some(parent));
}
