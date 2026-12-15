// SPDX-License-Identifier: GPL-3.0-or-later
//! Walking a cgroup tree: ids are directory inodes, paths are relative.

use std::fs;
use std::os::unix::fs::MetadataExt;

use brama_sys::CgroupPaths;

#[test]
fn walk_finds_the_root_and_children() {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cgroup-walk");
    let _ = fs::remove_dir_all(&root);
    let child = root.join("system.slice").join("ssh.socket");
    fs::create_dir_all(&child).expect("create test tree");

    let mut paths = CgroupPaths::with_root(&root);
    let child_id = fs::metadata(&child).expect("stat").ino();
    paths.resolve([child_id]);
    assert_eq!(paths.path(child_id), Some("system.slice/ssh.socket"));
    assert_eq!(
        paths.path(fs::metadata(&root).expect("stat").ino()),
        Some("")
    );
    assert_eq!(paths.path(1), None);

    // A directory created later is found by walking again on a miss.
    let later = root.join("system.slice").join("cups.service");
    fs::create_dir_all(&later).expect("create");
    let later_id = fs::metadata(&later).expect("stat").ino();
    assert_eq!(paths.path(later_id), None);
    paths.resolve([child_id, later_id]);
    assert_eq!(paths.path(later_id), Some("system.slice/cups.service"));

    fs::remove_dir_all(&root).expect("remove test tree");
}
