//! Progress of a long command, for the busy overlay: numbered steps out of a planned total,
//! and notes about the step that runs (a retry, a port that was opened).

use std::sync::atomic::{AtomicU32, Ordering};

use serde::Serialize;
use tauri::{AppHandle, Emitter};

/// Event with the [`ProgressEvent`]s of a running command.
pub const PROGRESS_EVENT: &str = "progress";

/// One report of a running command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressEvent {
    /// What the step does, or a note about it.
    pub message: String,
    /// The step running now, from 1.
    pub step: u32,
    /// How many steps there are, as far as is known (never below `step`).
    pub total: u32,
    /// `message` is a note about step `step`, not the step itself.
    pub note: bool,
}

type Sink = Box<dyn Fn(ProgressEvent) + Send + Sync>;

/// Reports the steps of one command. Starts before step 1; the total grows if a command runs
/// more steps than it planned (a retry, an undo after a failure).
pub struct Progress {
    sink: Sink,
    step: AtomicU32,
    total: AtomicU32,
}

impl Progress {
    pub fn new(sink: impl Fn(ProgressEvent) + Send + Sync + 'static, total: u32) -> Self {
        Self {
            sink: Box::new(sink),
            step: AtomicU32::new(0),
            total: AtomicU32::new(total),
        }
    }

    /// Reports to the window as [`PROGRESS_EVENT`]s.
    pub fn to_window(app: AppHandle, total: u32) -> Self {
        Self::new(
            move |e| {
                // korsai-ignore[silent-error]: live progress for the window, which may be closed meanwhile; the command's result carries the outcome (success or the error)
                let _ = app.emit(PROGRESS_EVENT, e);
            },
            total,
        )
    }

    /// Plan `n` more steps (an optional part the command turned out to run).
    pub fn plan(&self, n: u32) {
        self.total.fetch_add(n, Ordering::Relaxed);
    }

    /// Start the next step.
    pub fn step(&self, message: impl Into<String>) {
        let step = self.step.fetch_add(1, Ordering::Relaxed) + 1;
        self.emit(message.into(), step, false);
    }

    /// Say something about the step that runs.
    pub fn note(&self, message: impl Into<String>) {
        let step = self.step.load(Ordering::Relaxed);
        self.emit(message.into(), step, true);
    }

    /// The step that runs now, to go back to with [`Progress::rewind`].
    pub fn mark(&self) -> u32 {
        self.step.load(Ordering::Relaxed)
    }

    /// Run the steps after `mark` again (a retry): the next step is `mark + 1` once more.
    pub fn rewind(&self, mark: u32) {
        self.step.store(mark, Ordering::Relaxed);
    }

    fn emit(&self, message: String, step: u32, note: bool) {
        let total = self.total.fetch_max(step, Ordering::Relaxed).max(step);
        crate::logs::info(&if note {
            format!("  {message}")
        } else {
            format!("[{step}/{total}] {message}")
        });
        (self.sink)(ProgressEvent {
            message,
            step,
            total,
            note,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn recorder(total: u32) -> (Progress, Arc<Mutex<Vec<ProgressEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let p = Progress::new(move |e| sink.lock().unwrap().push(e), total);
        (p, events)
    }

    fn summary(events: &Mutex<Vec<ProgressEvent>>) -> Vec<(u32, u32, bool)> {
        events
            .lock()
            .unwrap()
            .iter()
            .map(|e| (e.step, e.total, e.note))
            .collect()
    }

    #[test]
    fn numbers_steps_and_notes() {
        let (p, events) = recorder(2);
        p.step("one");
        p.note("about one");
        p.step("two");
        assert_eq!(
            summary(&events),
            [(1, 2, false), (1, 2, true), (2, 2, false)]
        );
    }

    #[test]
    fn total_grows_with_extra_steps_and_plans() {
        let (p, events) = recorder(1);
        p.step("one");
        p.step("two");
        p.plan(2);
        p.step("three");
        assert_eq!(
            summary(&events),
            [(1, 1, false), (2, 2, false), (3, 4, false)]
        );
    }

    #[test]
    fn rewind_repeats_steps() {
        let (p, events) = recorder(3);
        p.step("prepare");
        let mark = p.mark();
        p.step("connect");
        p.rewind(mark);
        p.note("retrying");
        p.step("connect");
        assert_eq!(
            summary(&events),
            [(1, 3, false), (2, 3, false), (1, 3, true), (2, 3, false)]
        );
    }
}
