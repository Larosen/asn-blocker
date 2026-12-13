//! Change notifications for the live updates in the UI. Every change the UI shows bumps a revision counter (a `watch`
//! channel); the events themselves go out on a `broadcast` channel for subscribers that want them one by one (the run
//! log stream).

use std::sync::{Arc, Mutex, PoisonError};

use asnb_store::runs::{Phase, RunKind};
use tokio::sync::{broadcast, watch};

/// The run in progress.
#[derive(Debug, Clone, PartialEq)]
pub struct RunState {
    pub id: i64,
    pub kind: RunKind,
    pub phase: Phase,
    /// 0..=1 while pushing.
    pub progress: Option<f64>,
}

/// A background load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Load {
    Routing,
    AsnNames,
    Attackers,
    Vpn,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    RunLog { run_id: i64, line: String },
    RunPhase(RunState),
    RunFinished { run_id: i64 },
    ConfigChanged { rev: i64 },
    LoadFinished { what: Load, ok: bool },
}

const BACKLOG: usize = 256;

#[derive(Clone)]
pub struct Events {
    inner: Arc<Inner>,
}

struct Inner {
    rev: watch::Sender<u64>,
    run: Mutex<Option<RunState>>,
    events: broadcast::Sender<Event>,
}

impl Default for Events {
    fn default() -> Self {
        Events::new()
    }
}

impl Events {
    pub fn new() -> Events {
        Events {
            inner: Arc::new(Inner {
                rev: watch::channel(0).0,
                run: Mutex::new(None),
                events: broadcast::channel(BACKLOG).0,
            }),
        }
    }

    /// The revision counter; it moves on every change the UI shows.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.rev.subscribe()
    }

    /// Something the UI shows has changed.
    pub fn changed(&self) {
        self.inner.rev.send_modify(|v| *v += 1);
    }

    /// Sets (`Some`) or clears (`None`) the run in progress. Setting emits `RunPhase`, clearing a run emits
    /// `RunFinished`.
    pub fn run_state(&self, state: Option<RunState>) {
        let previous = {
            let mut run = self.inner.run.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *run, state.clone())
        };
        match (state, previous) {
            (Some(s), _) => self.send(Event::RunPhase(s)),
            (None, Some(p)) => self.send(Event::RunFinished { run_id: p.id }),
            (None, None) => {}
        }
        self.changed();
    }

    pub fn current_run(&self) -> Option<RunState> {
        self.inner.run.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn broadcast(&self) -> broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }

    /// Publishes `event` (without anyone listening it is dropped) and bumps the revision, except for
    /// `LoadFinished`: background loads do not move the UI's state (D-9.2).
    pub fn emit(&self, event: Event) {
        let bump = !matches!(event, Event::LoadFinished { .. });
        self.send(event);
        if bump {
            self.changed();
        }
    }

    fn send(&self, event: Event) {
        let _ = self.inner.events.send(event);
    }
}
