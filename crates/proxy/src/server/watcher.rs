use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use notify::event::ModifyKind;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::reloader::Reloader;
use crate::ProxyError;

/// Wait after the first change so a burst of writes causes one reload.
const DEBOUNCE: Duration = Duration::from_millis(500);

/// Reloads when anything changes in the directories holding `files`.
///
/// Directories rather than files are watched, so atomic renames by editors and the symlink
/// swaps used by Kubernetes config maps are seen too.
pub(crate) fn spawn_watcher(
    files: &[PathBuf],
    reloader: Reloader,
    tracker: &TaskTracker,
    shutdown: CancellationToken,
) -> Result<(), ProxyError> {
    let (tx, mut rx) = mpsc::channel::<()>(1);
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<Event>| {
        if event.is_ok_and(|event| is_change(event.kind)) {
            // A full channel already means "reload pending".
            let _ = tx.try_send(());
        }
    })?;
    let dirs: BTreeSet<&Path> = files.iter().filter_map(|file| file.parent()).collect();
    for dir in dirs {
        watcher.watch(dir, RecursiveMode::NonRecursive)?;
    }
    tracker.spawn(async move {
        // Dropping the watcher stops it, so it lives as long as this task.
        let _watcher = watcher;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                received = rx.recv() => if received.is_none() { return },
            }
            tokio::time::sleep(DEBOUNCE).await;
            while rx.try_recv().is_ok() {}
            if let Err(error) = reloader.reload().await {
                tracing::error!(error = %error, "reload failed; keeping the running configuration");
            }
        }
    });
    Ok(())
}

/// Reads and metadata-only changes (e.g. access times) do not change content.
fn is_change(kind: EventKind) -> bool {
    match kind {
        EventKind::Create(_) | EventKind::Remove(_) | EventKind::Any => true,
        EventKind::Modify(modify) => !matches!(modify, ModifyKind::Metadata(_)),
        EventKind::Access(_) | EventKind::Other => false,
    }
}
