//! Cross-platform `ratatui` TUI module.
//!
//! Separates pure state ([`app`]), keyboard mapping ([`events`]), and pure
//! rendering ([`ui`]) from the terminal lifecycle and bounded async channel loop.

pub mod app;
pub mod events;
pub mod ui;

use std::time::{Duration, Instant};

use chrono::Utc;
use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::crossterm::event;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};

pub use app::App;
pub use app::{
    AccountView, Action, BANNER_DURATION, Banner, BannerSeverity, BgCommand, BgEvent, InputMode,
    OrcaPaneCandidate, PROVIDER_TABS, TuiOptions, cycle_provider,
};
pub use ui::{draw, render_buffer_snapshot};

use crate::core::AppError;

/// Capacity of the bounded channels connecting the UI loop and background worker.
pub const BG_CHANNEL_CAPACITY: usize = 64;

/// Interval between terminal input checks and banner-expiry ticks.
const TICK_INTERVAL: Duration = Duration::from_millis(50);

/// Creates the bounded `(cmd_tx, cmd_rx)` and `(event_tx, event_rx)` channel pairs.
pub fn bg_channels() -> (
    mpsc::Sender<BgCommand>,
    mpsc::Receiver<BgCommand>,
    mpsc::Sender<BgEvent>,
    mpsc::Receiver<BgEvent>,
) {
    let (cmd_tx, cmd_rx) = mpsc::channel(BG_CHANNEL_CAPACITY);
    let (event_tx, event_rx) = mpsc::channel(BG_CHANNEL_CAPACITY);
    (cmd_tx, cmd_rx, event_tx, event_rx)
}

/// Runs the interactive TUI until the user quits or a fatal terminal error occurs.
///
/// Always calls [`ratatui::restore`] before returning, even on error, so the
/// caller's terminal is never left in raw mode.
///
/// On startup, displays whatever cached quota state is already loaded in `app`
/// and queues only [`BgCommand::RefreshActive`] when an active account exists
/// (never auto-swapping OS credentials for inactive accounts).
pub async fn run_tui(
    app: App,
    cmd_tx: mpsc::Sender<BgCommand>,
    event_rx: mpsc::Receiver<BgEvent>,
) -> Result<(), AppError> {
    let mut terminal = ratatui::init();
    let result = run_loop_with_backend(&mut terminal, app, cmd_tx, event_rx, true).await;
    ratatui::restore();
    result
}

/// Runs the TUI event loop against any `ratatui` backend, exiting cleanly when
/// `event_rx` disconnects so a crashed background worker never causes a busy-spin.
pub async fn run_loop_with_backend<B>(
    terminal: &mut Terminal<B>,
    mut app: App,
    cmd_tx: mpsc::Sender<BgCommand>,
    mut event_rx: mpsc::Receiver<BgEvent>,
    poll_terminal: bool,
) -> Result<(), AppError>
where
    B: Backend,
    B::Error: std::fmt::Display,
{
    // Session-safe startup: only refresh the currently active account.
    if app.accounts.iter().any(|acc| acc.is_active) {
        let _ = cmd_tx.try_send(BgCommand::RefreshActive);
    }

    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !app.should_quit {
        if !drain_bg_events(&mut app, &mut event_rx) {
            break;
        }

        terminal
            .draw(|frame| ui::draw(&mut app, frame))
            .map_err(|err| AppError::Transient(format!("terminal draw failed: {err}")))?;

        tokio::select! {
            maybe_event = event_rx.recv() => {
                match maybe_event {
                    Some(bg_event) => app.apply_event(bg_event),
                    None => break,
                }
            }
            _ = ticker.tick() => {
                app.now = Utc::now();
                app.tick(Instant::now());
                if poll_terminal {
                    drain_terminal_events(&mut app, &cmd_tx)?;
                }
            }
        }
    }

    Ok(())
}

/// Drains any buffered background events; returns `false` if the channel disconnected.
fn drain_bg_events(app: &mut App, event_rx: &mut mpsc::Receiver<BgEvent>) -> bool {
    loop {
        match event_rx.try_recv() {
            Ok(bg_event) => app.apply_event(bg_event),
            Err(TryRecvError::Empty) => return true,
            Err(TryRecvError::Disconnected) => return false,
        }
    }
}

/// Dispatches a semantic user action to `app` and forwards any emitted
/// [`BgCommand`] via non-blocking `try_send`.
///
/// Rolls back optimistic state mutations when the bounded command channel is
/// full so `pending_provider_switches` / `is_refreshing` can never wedge.
/// Returns `false` if the background channel has disconnected.
pub fn dispatch_action(app: &mut App, action: Action, cmd_tx: &mpsc::Sender<BgCommand>) -> bool {
    let needs_snapshot = matches!(
        action,
        Action::NextProvider
            | Action::PrevProvider
            | Action::RefreshActive
            | Action::RefreshAll
            | Action::ConfirmYes
    );
    let snapshot = needs_snapshot.then(|| app.clone());
    let Some(cmd) = app.handle_action(action) else {
        return true;
    };

    match cmd_tx.try_send(cmd) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            if let Some(prev) = snapshot {
                *app = prev;
            }
            if action == Action::ConfirmYes {
                app.mode = InputMode::Normal;
            }
            app.set_banner(
                BannerSeverity::Warning,
                "Background worker is busy; please wait a moment and try again.",
            );
            true
        }
        Err(TrySendError::Closed(_)) => {
            if let Some(prev) = snapshot {
                *app = prev;
            }
            app.set_banner(
                BannerSeverity::Error,
                "Background worker disconnected; exiting TUI.",
            );
            false
        }
    }
}

fn drain_terminal_events(app: &mut App, cmd_tx: &mpsc::Sender<BgCommand>) -> Result<(), AppError> {
    while event::poll(Duration::ZERO)? {
        let raw_event = event::read()?;
        let Some(action) = events::map_event(&raw_event, &app.mode) else {
            continue;
        };
        if !dispatch_action(app, action, cmd_tx) {
            app.should_quit = true;
            break;
        }
        if app.should_quit {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::core::ScoringConfig;

    #[tokio::test]
    async fn run_loop_exits_cleanly_when_bg_channel_disconnects() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
        let app = App::new(
            vec![],
            TuiOptions::default(),
            ScoringConfig::default(),
            Utc::now(),
        );
        let (cmd_tx, _cmd_rx, event_tx, event_rx) = bg_channels();

        // Simulate background worker crash/exit by dropping sender immediately.
        drop(event_tx);

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            run_loop_with_backend(&mut terminal, app, cmd_tx, event_rx, false),
        )
        .await
        .expect("run_loop must exit promptly on disconnect instead of busy-spinning");
        assert!(result.is_ok());
    }
}
