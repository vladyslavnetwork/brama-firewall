// SPDX-License-Identifier: GPL-3.0-or-later
//! The indicator in the top bar: a StatusNotifierItem with a menu
//! (`com.canonical.dbusmenu`) on the session bus. Ubuntu shows these through
//! its AppIndicator extension, KDE by itself; plain GNOME has nothing that
//! shows them, which [`panel_changes`] tells (docs/recon.md §14.1).
//!
//! The protocol has no way to take an item back, so an item lives on a bus
//! connection of its own and is gone when [`Tray`] is dropped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use futures_channel::mpsc;
use futures_util::StreamExt;
use futures_util::stream;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedObjectPath, OwnedVariant, Variant};

use crate::{Error, EventStream, Result};

const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";

/// What the item shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrayState {
    /// The application's name.
    pub title: String,
    pub icon: String,
    /// The state in words, for screen readers and as the tooltip's text.
    pub description: String,
    /// The panel may stress an item that needs attention.
    pub attention: bool,
    pub menu: Vec<TrayItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayItem {
    Separator,
    /// Text that does nothing.
    Label(String),
    Action {
        id: String,
        label: String,
    },
    /// One of several choices.
    Choice {
        id: String,
        label: String,
        chosen: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayEvent {
    /// The icon itself was clicked, where the panel tells it from opening
    /// the menu.
    Activated,
    /// The menu item with this `id` was chosen.
    Chosen(String),
}

/// Follows whether something shows StatusNotifierItems: the state now, then
/// every change.
pub async fn panel_changes() -> Result<EventStream<bool>> {
    let bus = zbus::Connection::session().await?;
    let rules = [
        zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender("org.freedesktop.DBus")
            .interface("org.freedesktop.DBus")
            .member("NameOwnerChanged")
            .arg(0, WATCHER)
            .build()?,
        zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(WATCHER)
            .path(WATCHER_PATH)
            .build()?,
    ];
    let mut signals = Vec::with_capacity(rules.len());
    for rule in rules {
        signals.push(zbus::MessageStream::for_match_rule(rule, &bus, None).await?);
    }
    let first = panel_shown(&bus).await;
    let changes = stream::select_all(signals)
        .then(move |message| {
            let bus = bus.clone();
            async move {
                let restarted = message.is_ok_and(|m| {
                    m.header()
                        .member()
                        .is_some_and(|m| m.as_str() == "NameOwnerChanged")
                });
                let shown = panel_shown(&bus).await;
                // A panel that started anew knows nothing of the items
                // shown before: gone first, then back.
                let states = if restarted {
                    vec![false, shown]
                } else {
                    vec![shown]
                };
                stream::iter(states)
            }
        })
        .flatten();
    // Items of other applications come and go with the same signals.
    let changes = stream::once(async move { first })
        .chain(changes)
        .scan(None, |last, shown| {
            let new = (*last != Some(shown)).then_some(shown);
            *last = Some(shown);
            futures_util::future::ready(Some(new))
        })
        .filter_map(futures_util::future::ready);
    Ok(changes.boxed())
}

async fn panel_shown(bus: &zbus::Connection) -> bool {
    let read = async {
        let watcher = zbus::proxy::Builder::<zbus::Proxy<'_>>::new(bus)
            .destination(WATCHER)
            .path(WATCHER_PATH)
            .interface(WATCHER)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        watcher
            .get_property::<bool>("IsStatusNotifierHostRegistered")
            .await
    };
    // Nobody owns the name: no panel.
    read.await.unwrap_or(false)
}

/// The item, shown until dropped.
#[derive(Debug)]
pub struct Tray {
    bus: zbus::Connection,
    shared: Shared,
}

#[derive(Debug, Default)]
struct Shown {
    state: TrayState,
    /// Changes with the menu, so the panel knows to read it again.
    revision: u32,
}

#[derive(Debug, Clone, Default)]
struct Shared(Arc<Mutex<Shown>>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Shown> {
        // The state is replaced as a whole, never left half-written.
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Tray {
    /// Puts an item on the panel; the stream tells what the user did.
    pub async fn show(id: &str, state: TrayState) -> Result<(Self, EventStream<TrayEvent>)> {
        let (sender, events) = mpsc::unbounded();
        let shared = Shared(Arc::new(Mutex::new(Shown { state, revision: 1 })));
        let bus = zbus::connection::Builder::session()
            .serve_at(
                ITEM_PATH,
                Item {
                    id: id.to_owned(),
                    shared: shared.clone(),
                    events: sender.clone(),
                },
            )
            .serve_at(
                MENU_PATH,
                Menu {
                    shared: shared.clone(),
                    events: sender,
                },
            )
            .build()
            .await?;
        let name = bus
            .unique_name()
            .ok_or_else(|| Error::InvalidData {
                service: WATCHER,
                detail: "the session bus gave no unique name".to_owned(),
            })?
            .to_string();
        bus.call_method(
            Some(WATCHER),
            WATCHER_PATH,
            Some(WATCHER),
            "RegisterStatusNotifierItem",
            &(name,),
        )
        .await?;
        Ok((Self { bus, shared }, events.boxed()))
    }

    pub async fn update(&self, state: TrayState) -> Result<()> {
        let (old, revision) = {
            let mut shown = self.shared.lock();
            if shown.state == state {
                return Ok(());
            }
            if shown.state.menu != state.menu {
                shown.revision = shown.revision.wrapping_add(1);
            }
            let old = std::mem::replace(&mut shown.state, state.clone());
            (old, shown.revision)
        };
        let item = SignalEmitter::new(&self.bus, ITEM_PATH)?;
        if old.icon != state.icon {
            // The panel keeps both icons, and asks again for one only when
            // told about that one.
            Item::new_icon(&item).await?;
            Item::new_attention_icon(&item).await?;
        }
        if old.attention != state.attention {
            Item::new_status(&item, status(&state)).await?;
        }
        if old.title != state.title {
            Item::new_title(&item).await?;
        }
        if old.description != state.description {
            Item::new_tool_tip(&item).await?;
        }
        if old.menu != state.menu {
            let menu = SignalEmitter::new(&self.bus, MENU_PATH)?;
            Menu::layout_updated(&menu, revision, 0).await?;
        }
        Ok(())
    }
}

fn status(state: &TrayState) -> &'static str {
    if state.attention {
        "NeedsAttention"
    } else {
        "Active"
    }
}

struct Item {
    id: String,
    shared: Shared,
    events: mpsc::UnboundedSender<TrayEvent>,
}

/// Icon pixels: none are sent, the icon is named.
type Pixmaps = Vec<(i32, i32, Vec<u8>)>;

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    // A receiver that is gone means the application is closing.
    fn activate(&self, _x: i32, _y: i32) {
        let _ = self.events.unbounded_send(TrayEvent::Activated);
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {}

    fn context_menu(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: String) {}

    #[zbus(property)]
    fn category(&self) -> String {
        "SystemServices".to_owned()
    }

    #[zbus(property)]
    fn id(&self) -> String {
        self.id.clone()
    }

    #[zbus(property)]
    fn title(&self) -> String {
        self.shared.lock().state.title.clone()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        status(&self.shared.lock().state).to_owned()
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        self.shared.lock().state.icon.clone()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Pixmaps {
        Vec::new()
    }

    #[zbus(property)]
    fn icon_accessible_desc(&self) -> String {
        self.shared.lock().state.description.clone()
    }

    #[zbus(property)]
    fn overlay_icon_name(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> String {
        self.shared.lock().state.icon.clone()
    }

    #[zbus(property)]
    fn attention_accessible_desc(&self) -> String {
        self.shared.lock().state.description.clone()
    }

    #[zbus(property)]
    fn tool_tip(&self) -> (String, Pixmaps, String, String) {
        let shown = self.shared.lock();
        (
            String::new(),
            Vec::new(),
            shown.state.title.clone(),
            shown.state.description.clone(),
        )
    }

    /// The menu is all there is to the item, so a click opens it.
    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn menu(&self) -> OwnedObjectPath {
        zbus::ObjectPath::from_static_str_unchecked(MENU_PATH).into()
    }

    #[zbus(signal)]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_attention_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_title(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

struct Menu {
    shared: Shared,
    events: mpsc::UnboundedSender<TrayEvent>,
}

type Properties = HashMap<String, OwnedVariant>;
/// id, properties, children.
type Layout = (i32, Properties, Vec<OwnedVariant>);

/// The ID of the item at `index`; 0 is the menu itself.
fn item_id(index: usize) -> i32 {
    i32::try_from(index).map_or(i32::MAX, |i| i.saturating_add(1))
}

/// The item with this ID, if there is one.
fn item_at(menu: &[TrayItem], id: i32) -> Option<&TrayItem> {
    menu.get(usize::try_from(id.checked_sub(1)?).ok()?)
}

fn properties(item: &TrayItem) -> Vec<(&'static str, Variant<'static>)> {
    // «_» marks an access key.
    let label = |text: &str| ("label", Variant::from(text.replace('_', "__")));
    match item {
        TrayItem::Separator => vec![("type", Variant::from("separator"))],
        TrayItem::Label(text) => vec![label(text), ("enabled", Variant::from(false))],
        TrayItem::Action { label: text, .. } => vec![label(text)],
        TrayItem::Choice {
            label: text,
            chosen,
            ..
        } => vec![
            label(text),
            ("toggle-type", Variant::from("radio")),
            ("toggle-state", Variant::from(i32::from(*chosen))),
        ],
    }
}

fn owned(properties: Vec<(&'static str, Variant<'static>)>) -> zbus::fdo::Result<Properties> {
    properties
        .into_iter()
        .map(|(key, value)| {
            OwnedVariant::try_from(value)
                .map(|value| (key.to_owned(), value))
                .map_err(|err| zbus::fdo::Error::Failed(err.to_string()))
        })
        .collect()
}

impl Menu {
    fn clicked(&self, id: i32, event: &str) {
        if event != "clicked" {
            return;
        }
        let chosen = match item_at(&self.shared.lock().state.menu, id) {
            Some(TrayItem::Action { id, .. } | TrayItem::Choice { id, .. }) => id.clone(),
            _ => return,
        };
        let _ = self.events.unbounded_send(TrayEvent::Chosen(chosen));
    }
}

#[zbus::interface(name = "com.canonical.dbusmenu")]
impl Menu {
    fn get_layout(
        &self,
        parent: i32,
        depth: i32,
        _names: Vec<String>,
    ) -> zbus::fdo::Result<(u32, Layout)> {
        let shown = self.shared.lock();
        if parent != 0 {
            let item = item_at(&shown.state.menu, parent)
                .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no item {parent}")))?;
            let layout = (parent, owned(properties(item))?, Vec::new());
            return Ok((shown.revision, layout));
        }
        let mut children = Vec::new();
        if depth != 0 {
            for (index, item) in shown.state.menu.iter().enumerate() {
                let layout: Layout = (item_id(index), owned(properties(item))?, Vec::new());
                let layout = OwnedVariant::try_from(Variant::from(layout))
                    .map_err(|err| zbus::fdo::Error::Failed(err.to_string()))?;
                children.push(layout);
            }
        }
        let root = owned(vec![("children-display", Variant::from("submenu"))])?;
        Ok((shown.revision, (0, root, children)))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        _names: Vec<String>,
    ) -> zbus::fdo::Result<Vec<(i32, Properties)>> {
        let shown = self.shared.lock();
        shown
            .state
            .menu
            .iter()
            .enumerate()
            .map(|(index, item)| (item_id(index), item))
            // No IDs means all of them.
            .filter(|(id, _)| ids.is_empty() || ids.contains(id))
            .map(|(id, item)| Ok((id, owned(properties(item))?)))
            .collect()
    }

    fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedVariant> {
        let shown = self.shared.lock();
        item_at(&shown.state.menu, id)
            .and_then(|item| owned(properties(item)).ok()?.remove(&name))
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no property {name} of {id}")))
    }

    fn event(&self, id: i32, event: String, _data: OwnedVariant, _timestamp: u32) {
        self.clicked(id, &event);
    }

    fn event_group(&self, events: Vec<(i32, String, OwnedVariant, u32)>) -> Vec<i32> {
        for (id, event, _, _) in &events {
            self.clicked(*id, event);
        }
        Vec::new()
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> String {
        "ltr".to_owned()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "normal".to_owned()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn menu() -> (Menu, mpsc::UnboundedReceiver<TrayEvent>) {
        let (events, receiver) = mpsc::unbounded();
        let state = TrayState {
            menu: vec![
                TrayItem::Label("Hello_World".into()),
                TrayItem::Choice {
                    id: "home".into(),
                    label: "Home".into(),
                    chosen: true,
                },
                TrayItem::Separator,
                TrayItem::Action {
                    id: "open".into(),
                    label: "Open".into(),
                },
            ],
            ..TrayState::default()
        };
        let shared = Shared(Arc::new(Mutex::new(Shown { state, revision: 7 })));
        (Menu { shared, events }, receiver)
    }

    #[test]
    fn layout() {
        let (menu, _receiver) = menu();
        let (revision, (id, _, children)) = menu.get_layout(0, -1, Vec::new()).expect("a layout");
        assert_eq!((revision, id, children.len()), (7, 0, 4));
        let (_, (id, properties, children)) = menu.get_layout(2, -1, Vec::new()).expect("an item");
        assert_eq!((id, children.len()), (2, 0));
        let state = i32::try_from(&*properties["toggle-state"]).expect("a number");
        assert_eq!(state, 1);
        assert!(menu.get_layout(5, -1, Vec::new()).is_err());
        assert!(menu.get_layout(-1, -1, Vec::new()).is_err());
        assert_eq!(
            menu.get_layout(0, 0, Vec::new()).expect("root").1.2.len(),
            0
        );
    }

    #[test]
    fn properties_of_items() {
        let (menu, _receiver) = menu();
        assert_eq!(
            menu.get_group_properties(vec![1, 9], Vec::new())
                .expect("properties")
                .len(),
            1
        );
        assert_eq!(
            menu.get_group_properties(Vec::new(), Vec::new())
                .expect("properties")
                .len(),
            4
        );
        // An underscore of a network's name is not an access key.
        let label = menu.get_property(1, "label".into()).expect("a label");
        assert_eq!(<&str>::try_from(&*label).expect("a string"), "Hello__World");
        assert!(menu.get_property(1, "nothing".into()).is_err());
    }

    #[test]
    fn only_clicks_on_live_items_are_told() {
        let (menu, mut receiver) = menu();
        menu.clicked(4, "hovered");
        menu.clicked(1, "clicked");
        menu.clicked(3, "clicked");
        menu.clicked(0, "clicked");
        menu.clicked(99, "clicked");
        menu.clicked(i32::MIN, "clicked");
        menu.clicked(4, "clicked");
        assert_eq!(
            receiver.try_recv().ok(),
            Some(TrayEvent::Chosen("open".into()))
        );
        assert!(receiver.try_recv().is_err());
    }
}
