// SPDX-License-Identifier: GPL-3.0-or-later
//! After an upgrade of the package the process in the background still runs
//! the old program, and opening Brama shows its old window: the launcher
//! activates the running process. So the process notices that its binary was
//! replaced and starts again (docs/recon.md §15).
//!
//! It never does so under the user's hands: while a window is shown it waits
//! until the window is closed.

use std::cell::{Cell, RefCell};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::{gio, glib};

use crate::agent;
use crate::config;

/// dpkg puts the files of a package in place one by one; the state is looked
/// at once they settle, and again at this interval until the upgrade is over.
const SETTLE: Duration = Duration::from_secs(5);

const RUNNING_BINARY: &str = "/proc/self/exe";

/// The file itself, whatever its name is now. The number of the running
/// binary is not reused while the process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    device: u64,
    inode: u64,
}

fn file_id(path: &Path) -> Option<FileId> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileId {
        device: meta.dev(),
        inode: meta.ino(),
    })
}

/// When the file was put in place. Not its modification time: packages keep
/// the one from the build.
fn placed(path: &Path) -> Option<(i64, i64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.ctime(), meta.ctime_nsec()))
}

/// Whether `installed` is there and is not the binary `running`.
fn replaced(running: &Path, installed: &Path) -> bool {
    match (file_id(running), file_id(installed)) {
        (Some(running), Some(installed)) => running != installed,
        _ => false,
    }
}

/// Whether the settings schemas were compiled after the schema was put in
/// place. dpkg does it in a trigger, later than the files; a new program with
/// the old compiled schemas would lack its new settings, and GSettings ends
/// the process then.
fn schemas_compiled(directory: &Path) -> bool {
    let schema = placed(&directory.join(format!("{}.gschema.xml", config::APP_ID)));
    let compiled = placed(&directory.join("gschemas.compiled"));
    match (schema, compiled) {
        (Some(schema), Some(compiled)) => compiled >= schema,
        _ => false,
    }
}

pub struct UpgradeWatch {
    app: glib::WeakRef<adw::Application>,
    restart: Box<dyn Fn(&adw::Application)>,
    timer: RefCell<Option<glib::SourceId>>,
    /// Asked for already; the main loop is about to end.
    done: Cell<bool>,
    monitor: RefCell<Option<gio::FileMonitor>>,
}

impl UpgradeWatch {
    /// Calls `restart` once the installed program is a new one and no window
    /// is shown. `None` for a program run from elsewhere (a build directory).
    pub fn start(
        app: &adw::Application,
        restart: impl Fn(&adw::Application) + 'static,
    ) -> Option<Rc<Self>> {
        let installed = Path::new(config::BIN_PATH);
        if std::env::current_exe().ok().as_deref() != Some(installed) {
            return None;
        }
        let watch = Rc::new(Self {
            app: app.downgrade(),
            restart: Box::new(restart),
            timer: RefCell::default(),
            done: Cell::new(false),
            monitor: RefCell::default(),
        });
        match gio::File::for_path(installed)
            .monitor_file(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        {
            Ok(monitor) => {
                let weak = Rc::downgrade(&watch);
                monitor.connect_changed(move |_, _, _, _| {
                    if let Some(watch) = weak.upgrade() {
                        watch.schedule();
                    }
                });
                watch.monitor.replace(Some(monitor));
            }
            Err(err) => {
                eprintln!("brama-firewall: {}: {err}", config::BIN_PATH);
                return None;
            }
        }
        // An upgrade seen while a window was shown.
        let weak = Rc::downgrade(&watch);
        app.connect_window_removed(move |_, _| {
            if let Some(watch) = weak.upgrade() {
                watch.schedule();
            }
        });
        Some(watch)
    }

    fn schedule(self: &Rc<Self>) {
        if self.done.get() {
            return;
        }
        if let Some(timer) = self.timer.take() {
            timer.remove();
        }
        let weak = Rc::downgrade(self);
        let timer = glib::timeout_add_local_once(SETTLE, move || {
            if let Some(watch) = weak.upgrade() {
                // Fired: the source is gone, so it must not be removed.
                watch.timer.replace(None);
                watch.check();
            }
        });
        self.timer.replace(Some(timer));
    }

    fn check(self: &Rc<Self>) {
        let Some(app) = self.app.upgrade() else {
            return;
        };
        if !replaced(Path::new(RUNNING_BINARY), Path::new(config::BIN_PATH)) {
            return;
        }
        // Looked at again when the window is closed.
        if agent::windows(&app).iter().any(|w| w.is_visible()) {
            return;
        }
        if !schemas_compiled(Path::new(config::SCHEMA_DIR)) {
            self.schedule();
            return;
        }
        self.done.set(true);
        eprintln!("brama-firewall: a new version is installed, starting it");
        (self.restart)(&app);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// An empty directory of the test, removed at the end.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("brama-upgrade-{}-{name}", std::process::id()));
            fs::create_dir_all(&path).expect("a directory for the test");
            Self(path)
        }

        fn write(&self, name: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, name).expect("a file of the test");
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// File times advance with the kernel's tick.
    fn tick() {
        std::thread::sleep(Duration::from_millis(30));
    }

    #[test]
    fn a_new_file_under_the_same_name_is_an_upgrade() {
        let dir = Dir::new("replaced");
        let installed = dir.write("program");
        let running = dir.0.join("running");
        fs::hard_link(&installed, &running).expect("a second name");
        assert!(!replaced(&running, &installed));

        // As dpkg does it: the new file is renamed over the old one.
        let new = dir.write("program.dpkg-new");
        fs::rename(new, &installed).expect("rename");
        assert!(replaced(&running, &installed));
    }

    #[test]
    fn a_removed_program_is_not_an_upgrade() {
        let dir = Dir::new("removed");
        let running = dir.write("running");
        assert!(!replaced(&running, &dir.0.join("program")));
    }

    #[test]
    fn waits_for_the_schemas_to_be_compiled() {
        let dir = Dir::new("schemas");
        let schema = format!("{}.gschema.xml", config::APP_ID);
        assert!(!schemas_compiled(&dir.0));
        dir.write(&schema);
        tick();
        dir.write("gschemas.compiled");
        assert!(schemas_compiled(&dir.0));

        tick();
        let new = dir.write("new");
        fs::rename(new, dir.0.join(&schema)).expect("rename");
        assert!(!schemas_compiled(&dir.0));

        tick();
        dir.write("gschemas.compiled");
        assert!(schemas_compiled(&dir.0));
    }
}
