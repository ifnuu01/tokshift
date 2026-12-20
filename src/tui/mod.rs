//! Cross-platform `ratatui` TUI module.
//!
//! Separates pure state ([`app`]), keyboard mapping ([`events`]), and pure
//! rendering ([`ui`]) from the terminal lifecycle and bounded async channel loop.

pub mod app;
pub mod events;
pub mod ui;

use std::time::{Duration, Instant};

use chrono::Utc;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event;
use tokio::sync::mpsc;

pub use app::App;
pub use app::{
    AccountView, Action, BANNER_DURATION, Banner, BannerSeverity, BgCommand, BgEvent, InputMode,
    TuiOptions,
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
    let result = run_loop(&mut terminal, app, cmd_tx, event_rx).await;
    ratatui::restore();
    result
}

async fn run_loop(
    terminal: &mut DefaultTerminal,
    mut app: App,
    cmd_tx: mpsc::Sender<BgCommand>,
    mut event_rx: mpsc::Receiver<BgEvent>,
) -> Result<(), AppError> {
    // Session-safe startup: only refresh the currently active account.
    if app.accounts.iter().any(|acc| acc.is_active) {
        let _ = cmd_tx.try_send(BgCommand::RefreshActive);
    }

    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while !app.should_quit {
        terminal.draw(|frame| ui::draw(&mut app, frame))?;

        tokio::select! {
            maybe_event = event_rx.recv() => {
                if let Some(bg_event) = maybe_event {
                    app.apply_event(bg_event);
                }
            }
            _ = ticker.tick() => {
                app.now = Utc::now();
                app.tick(Instant::now());
                drain_terminal_events(&mut app, &cmd_tx)?;
            }
        }
    }

    Ok(())
}

fn drain_terminal_events(app: &mut App, cmd_tx: &mpsc::Sender<BgCommand>) -> Result<(), AppError> {
    while event::poll(Duration::ZERO)? {
        let raw_event = event::read()?;
        let Some(action) = events::map_event(&raw_event, &app.mode) else {
            continue;
        };
        if let Some(cmd) = app.handle_action(action) {
            let _ = cmd_tx.try_send(cmd);
        }
        if app.should_quit {
            break;
        }
    }
    Ok(())
}
