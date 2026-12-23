//! Keyboard event translation using `ratatui::crossterm`.
//!
//! Strictly filters for [`KeyEventKind::Press`] so Windows key-release and
//! repeat events never double-trigger actions.

use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use super::app::{Action, InputMode};

/// Maps a raw terminal [`Event`] into a semantic [`Action`] for the current [`InputMode`].
///
/// Returns `None` for non-key events, non-`Press` key events (such as Windows
/// `KeyEventKind::Release`), or unbound keys.
pub fn map_event(event: &Event, mode: &InputMode) -> Option<Action> {
    let Event::Key(key) = event else {
        return None;
    };
    map_key_event(*key, mode)
}

/// Maps a [`KeyEvent`] into a semantic [`Action`], strictly ignoring anything
/// other than [`KeyEventKind::Press`].
pub fn map_key_event(key: KeyEvent, mode: &InputMode) -> Option<Action> {
    if key.kind != KeyEventKind::Press {
        return None;
    }

    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C'))
    {
        return Some(Action::Quit);
    }

    if matches!(key.code, KeyCode::Char(_))
        && key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
    {
        return None;
    }

    match mode {
        InputMode::Normal => map_normal_key(key.code),
        InputMode::Filter { .. } => map_filter_key(key.code),
        InputMode::SelectOrcaPane { .. } => map_select_orca_pane_key(key.code),
        InputMode::ConfirmDelete { .. }
        | InputMode::ConfirmGlobalRefresh { .. }
        | InputMode::ConfirmAdd { .. } => map_confirm_key(key.code),
        InputMode::Help => map_help_key(key.code),
    }
}

fn map_normal_key(code: KeyCode) -> Option<Action> {
    match code {
        KeyCode::Up | KeyCode::Char('k') => Some(Action::Up),
        KeyCode::Down | KeyCode::Char('j') => Some(Action::Down),
        KeyCode::Enter => Some(Action::Select),
        KeyCode::Char('b') => Some(Action::SwitchBest),
        KeyCode::Char('r') => Some(Action::RefreshActive),
        KeyCode::Char('R') => Some(Action::RefreshAll),
        KeyCode::Char('s') => Some(Action::SyncIde),
        KeyCode::Char('l') => Some(Action::RequestOrcaReload),
        KeyCode::Char('a') => Some(Action::RequestAdd),
        KeyCode::Char('d') => Some(Action::RequestDelete),
        KeyCode::Char('/') => Some(Action::OpenFilter),
        KeyCode::Tab => Some(Action::NextProvider),
        KeyCode::BackTab => Some(Action::PrevProvider),
        KeyCode::Char('?') => Some(Action::ToggleHelp),
        KeyCode::Char('q') | KeyCode::Esc => Some(Action::Quit),
        _ => None,
    }
}

fn map_filter_key(code: KeyCode) -> Option<Action> {
    match code {
        KeyCode::Esc => Some(Action::Quit),
        KeyCode::Enter => Some(Action::FilterSubmit),
        KeyCode::Backspace => Some(Action::FilterBackspace),
        KeyCode::Up => Some(Action::Up),
        KeyCode::Down => Some(Action::Down),
        KeyCode::Char(ch) => Some(Action::FilterChar(ch)),
        _ => None,
    }
}

fn map_select_orca_pane_key(code: KeyCode) -> Option<Action> {
    match code {
        KeyCode::Up | KeyCode::Char('k') => Some(Action::Up),
        KeyCode::Down | KeyCode::Char('j') => Some(Action::Down),
        KeyCode::Char(' ') => Some(Action::ToggleMark),
        KeyCode::Char('a') => Some(Action::ToggleAllMarks),
        KeyCode::Enter => Some(Action::Select),
        KeyCode::Esc | KeyCode::Char('q') => Some(Action::ConfirmNo),
        _ => None,
    }
}

fn map_confirm_key(code: KeyCode) -> Option<Action> {
    match code {
        KeyCode::Char('y' | 'Y') => Some(Action::ConfirmYes),
        KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(Action::ConfirmNo),
        _ => None,
    }
}

fn map_help_key(code: KeyCode) -> Option<Action> {
    match code {
        KeyCode::Char('?' | 'q') | KeyCode::Esc | KeyCode::Enter => Some(Action::ToggleHelp),
        _ => None,
    }
}
