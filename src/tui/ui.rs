//! Pure ratatui rendering (zero I/O, zero business logic mutations).
//!
//! Uses a calm Tokyo Night / Zinc palette with clean glyphs and honors
//! `no_color` and `ascii` options across every surface.

use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};

use super::app::{AccountView, App, BannerSeverity, InputMode, PROVIDER_TABS};
use crate::core::quota::format_countdown;
use crate::core::{AccountSource, QuotaBucket, TokenHealth};

const WIDE_BREAKPOINT: u16 = 90;
const MAX_BANNER_ROWS: u16 = 3;
// Reserve header (1), footer (1), and at least 4 rows for the main body.
const MIN_MAIN_ROWS: u16 = 6;

fn wrapped_line_count(text: &str, max_width: usize) -> usize {
    if max_width == 0 {
        return 1;
    }

    let mut total_rows: usize = 0;
    for logical in text.split('\n') {
        let mut rows: usize = 1;
        let mut col: usize = 0;
        let mut rest = logical;

        while !rest.is_empty() {
            let ws_end = rest
                .find(|ch: char| !ch.is_whitespace())
                .unwrap_or(rest.len());
            let (ws, after_ws) = rest.split_at(ws_end);
            let word_end = after_ws.find(char::is_whitespace).unwrap_or(after_ws.len());
            let (word, tail) = after_ws.split_at(word_end);

            let ws_w = Span::raw(ws).width();
            let word_w = Span::raw(word).width();
            let combined = ws_w + word_w;

            if col > 0 && col + combined <= max_width {
                col += combined;
            } else {
                if col > 0 {
                    rows += 1;
                }
                if combined <= max_width {
                    col = combined;
                } else {
                    let extra = combined.saturating_sub(1) / max_width;
                    rows += extra;
                    col = combined - extra * max_width;
                }
            }

            rest = tail;
        }

        total_rows += rows;
    }

    total_rows.max(1)
}

/// Computes the height of the status bar row(s) for the current mode and banner,
/// capping wrapped banners to `1..=3` rows so tiny terminals retain body room.
pub fn status_bar_height(app: &App, width: u16, total_height: u16) -> u16 {
    match &app.mode {
        InputMode::Filter { .. } | InputMode::ConfirmDelete { .. } => 1,
        InputMode::Normal
        | InputMode::ConfirmGlobalRefresh { .. }
        | InputMode::ConfirmOrcaReload { .. }
        | InputMode::ConfirmAdd { .. }
        | InputMode::Help => {
            let Some(banner) = &app.banner else {
                return 0;
            };
            let max_rows = total_height
                .saturating_sub(MIN_MAIN_ROWS)
                .clamp(1, MAX_BANNER_ROWS);
            if width == 0 {
                return 1;
            }
            let needed = wrapped_line_count(&format!(" {}", banner.message), usize::from(width));
            u16::try_from(needed)
                .unwrap_or(MAX_BANNER_ROWS)
                .clamp(1, max_rows)
        }
    }
}

/// Theme palette supporting both Tokyo Night / Zinc color and `NO_COLOR`.
#[derive(Debug, Clone, Copy)]
struct Palette {
    border: Color,
    border_active: Color,
    text: Color,
    muted: Color,
    accent: Color,
    good: Color,
    warn: Color,
    bad: Color,
    selection_bg: Color,
    no_color: bool,
}

impl Palette {
    fn from_options(no_color: bool) -> Self {
        if no_color {
            Self {
                border: Color::Reset,
                border_active: Color::Reset,
                text: Color::Reset,
                muted: Color::Reset,
                accent: Color::Reset,
                good: Color::Reset,
                warn: Color::Reset,
                bad: Color::Reset,
                selection_bg: Color::Reset,
                no_color: true,
            }
        } else {
            Self {
                border: Color::Rgb(63, 68, 90),
                border_active: Color::Rgb(122, 162, 247),
                text: Color::Rgb(205, 214, 244),
                muted: Color::Rgb(120, 128, 155),
                accent: Color::Rgb(122, 162, 247),
                good: Color::Rgb(158, 206, 106),
                warn: Color::Rgb(224, 175, 104),
                bad: Color::Rgb(247, 118, 142),
                selection_bg: Color::Rgb(41, 46, 66),
                no_color: false,
            }
        }
    }

    fn text_style(self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(self.text)
        }
    }

    fn muted_style(self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(self.muted)
        }
    }

    fn accent_style(self) -> Style {
        let style = Style::default().add_modifier(Modifier::BOLD);
        if self.no_color {
            style
        } else {
            style.fg(self.accent)
        }
    }

    fn tab_active_style(self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(self.selection_bg)
                .fg(self.accent)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn selection_style(self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
                .bg(self.selection_bg)
                .fg(self.text)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn level_style(self, color: Color) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(color)
        }
    }

    fn health_color(self, health: &TokenHealth) -> Color {
        match health {
            TokenHealth::Healthy { .. } => self.good,
            TokenHealth::ExpiringSoon { .. }
            | TokenHealth::ExpiredRefreshable
            | TokenHealth::TransientError { .. } => self.warn,
            TokenHealth::NeedsReauth { .. } => self.bad,
            TokenHealth::Unknown => self.muted,
        }
    }

    fn pct_color(self, pct: f64) -> Color {
        if pct >= 50.0 {
            self.good
        } else if pct >= 20.0 {
            self.warn
        } else {
            self.bad
        }
    }
}

/// Minimal glyph set switching cleanly between Unicode and pure ASCII.
#[derive(Debug, Clone, Copy)]
struct Glyphs {
    active: &'static str,
    inactive: &'static str,
    cursor: &'static str,
    bar_fill: char,
    bar_empty: char,
}

impl Glyphs {
    fn from_ascii(ascii: bool) -> Self {
        if ascii {
            Self {
                active: "*",
                inactive: "o",
                cursor: "> ",
                bar_fill: '#',
                bar_empty: '-',
            }
        } else {
            Self {
                active: "●",
                inactive: "○",
                cursor: "▸ ",
                bar_fill: '█',
                bar_empty: '─',
            }
        }
    }
}

/// Renders the entire TUI frame for `app`.
pub fn draw(app: &mut App, frame: &mut Frame) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let palette = Palette::from_options(app.options.no_color);
    let glyphs = Glyphs::from_ascii(app.options.ascii);

    let bar_height = status_bar_height(app, area.width, area.height);
    let [header_area, body_area, status_area, footer_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(bar_height),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_header(app, frame, header_area, palette);

    if body_area.width >= WIDE_BREAKPOINT {
        let [list_area, detail_area] =
            Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)])
                .areas(body_area);
        draw_account_list(app, frame, list_area, palette, glyphs);
        draw_inspector(app, frame, detail_area, palette, glyphs);
    } else {
        let [list_area, detail_area] =
            Layout::vertical([Constraint::Percentage(45), Constraint::Percentage(55)])
                .areas(body_area);
        draw_account_list(app, frame, list_area, palette, glyphs);
        draw_inspector(app, frame, detail_area, palette, glyphs);
    }

    if bar_height > 0 {
        draw_status_bar(app, frame, status_area, palette);
    }
    draw_footer(app, frame, footer_area, palette);

    match &app.mode {
        InputMode::Help => draw_help_modal(frame, area, palette),
        InputMode::ConfirmGlobalRefresh { running_pids } => {
            draw_global_refresh_modal(frame, area, running_pids, palette);
        }
        InputMode::ConfirmOrcaReload {
            handle,
            title,
            workspace_path,
            agent_identity,
            resume_command,
        } => {
            let data = OrcaReloadModalData {
                handle,
                title,
                workspace_path: workspace_path.as_deref(),
                agent_identity: agent_identity.as_deref(),
                resume_command,
            };
            draw_orca_reload_modal(frame, area, &data, palette);
        }
        InputMode::ConfirmAdd { provider } => {
            draw_add_account_modal(frame, area, *provider, palette);
        }
        InputMode::Normal | InputMode::Filter { .. } | InputMode::ConfirmDelete { .. } => {}
    }
}

/// Renders a single styled frame into an off-screen [`Buffer`] using [`TestBackend`].
///
/// Useful for snapshot tests and non-interactive preview rendering.
pub fn render_buffer_snapshot(app: &mut App, width: u16, height: u16) -> Buffer {
    let backend = TestBackend::new(width, height);
    let Ok(mut terminal) = Terminal::new(backend);
    let _ = terminal.draw(|frame| draw(app, frame));
    terminal.backend().buffer().clone()
}

fn draw_header(app: &App, frame: &mut Frame, area: Rect, palette: Palette) {
    let provider_label = app.options.active_provider.as_str();
    let count = app.accounts.len();
    let active_tag = app
        .accounts
        .iter()
        .find(|acc| acc.is_active)
        .map_or("none", AccountView::label);

    let mut spans = vec![Span::styled(" tokshift", palette.accent_style())];
    for tab in PROVIDER_TABS {
        let style = if tab == app.options.active_provider {
            palette.tab_active_style()
        } else {
            palette.muted_style()
        };
        spans.push(Span::raw(" "));
        spans.push(Span::styled(format!("[{}]", tab.as_str()), style));
    }

    let running_badge = (!app.running_pids.is_empty())
        .then(|| format!("  {provider_label} running ({})", app.running_pids.len()));

    let prefix_width: usize = spans.iter().map(Span::width).sum();
    let count_segment = format!("  {count} account(s)");
    let active_prefix = "  active: ";
    let badge_width = running_badge
        .as_deref()
        .map_or(0, |text| Span::raw(text).width());
    let fixed_width = prefix_width
        + Span::raw(count_segment.as_str()).width()
        + Span::raw(active_prefix).width()
        + badge_width;
    let available_active = usize::from(area.width).saturating_sub(fixed_width);

    if available_active > 0 {
        let display_active = truncate_to_width(active_tag, available_active);
        spans.push(Span::styled(
            format!("{count_segment}{active_prefix}{display_active}"),
            palette.muted_style(),
        ));
    } else {
        spans.push(Span::styled(count_segment, palette.muted_style()));
    }

    if let Some(badge) = running_badge {
        spans.push(Span::styled(badge, palette.level_style(palette.warn)));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_account_list(
    app: &mut App,
    frame: &mut Frame,
    area: Rect,
    palette: Palette,
    glyphs: Glyphs,
) {
    let title = match &app.mode {
        InputMode::Filter { query } if !query.is_empty() => format!(" Accounts (/{query}) "),
        InputMode::Normal
        | InputMode::Filter { .. }
        | InputMode::ConfirmDelete { .. }
        | InputMode::ConfirmGlobalRefresh { .. }
        | InputMode::ConfirmOrcaReload { .. }
        | InputMode::ConfirmAdd { .. }
        | InputMode::Help => " Accounts ".to_owned(),
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(palette.border_active))
        .title(title);

    if app.accounts.is_empty() {
        let empty_text = if app.options.active_provider == crate::core::ProviderKind::Agy {
            "No accounts in vault yet.\nPress [a] to add an account.\nPress [s] to sync from IDE\nor run 'tokshift add'."
                .to_owned()
        } else {
            format!(
                "No {} accounts in vault yet.\nPress [a] to add an account\nor run 'tokshift --provider {} add'.",
                app.options.active_provider, app.options.active_provider
            )
        };
        let empty = Paragraph::new(empty_text)
            .style(palette.muted_style())
            .wrap(Wrap { trim: true })
            .block(block);
        frame.render_widget(empty, area);
        return;
    }

    let indices = app.filtered_indices();
    if indices.is_empty() {
        let empty = Paragraph::new("No accounts match the current filter.\nPress Esc to clear.")
            .style(palette.muted_style())
            .wrap(Wrap { trim: true })
            .block(block);
        frame.render_widget(empty, area);
        return;
    }

    let inner_width = usize::from(area.width.saturating_sub(4));
    let items: Vec<ListItem<'_>> = indices
        .iter()
        .filter_map(|&idx| app.accounts.get(idx))
        .map(|acc| build_account_item(acc, palette, glyphs, inner_width))
        .collect();

    let list = List::new(items)
        .block(block)
        .highlight_symbol(glyphs.cursor)
        .highlight_style(palette.selection_style());

    frame.render_stateful_widget(list, area, &mut app.list_state);
}

fn build_account_item(
    acc: &AccountView,
    palette: Palette,
    glyphs: Glyphs,
    inner_width: usize,
) -> ListItem<'static> {
    let marker = if acc.is_active {
        glyphs.active
    } else {
        glyphs.inactive
    };
    let marker_color = if acc.is_active {
        palette.good
    } else {
        palette.muted
    };

    let score_text = acc.score.map_or_else(
        || " -- ".to_owned(),
        |s| format!("{:>3.0}%", s.composite_pct),
    );
    let badge = format_health_badge(&acc.token_health);
    let badge_color = palette.health_color(&acc.token_health);

    let stale_len = if acc.is_stale { 6 } else { 0 };
    let refreshing_len = if acc.is_refreshing { 4 } else { 0 };
    // Reserve space for cursor (2) + marker (2) + " [badge] " + score + optional tags.
    let fixed_len =
        2 + 2 + badge.chars().count() + 4 + score_text.chars().count() + stale_len + refreshing_len;
    let max_label = inner_width.saturating_sub(fixed_len).max(10);
    let label = truncate(acc.label(), max_label);

    let mut spans = vec![
        Span::styled(format!("{marker} "), palette.level_style(marker_color)),
        Span::styled(label, palette.text_style()),
        Span::raw(" "),
        Span::styled(format!("[{badge}]"), palette.level_style(badge_color)),
        Span::raw(" "),
        Span::styled(score_text, palette.muted_style()),
    ];

    if acc.is_stale {
        spans.push(Span::styled(" STALE", palette.level_style(palette.warn)));
    }
    if acc.is_refreshing {
        spans.push(Span::styled(" ...", palette.accent_style()));
    }

    ListItem::new(Line::from(spans))
}

fn draw_inspector(app: &App, frame: &mut Frame, area: Rect, palette: Palette, glyphs: Glyphs) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(palette.border))
        .title(" Quota Inspector ");

    let Some(acc) = app.selected_account() else {
        let placeholder = if app.accounts.is_empty() {
            "Select an account after adding or syncing one."
        } else {
            "No account selected."
        };
        frame.render_widget(
            Paragraph::new(placeholder)
                .style(palette.muted_style())
                .wrap(Wrap { trim: true })
                .block(block),
            area,
        );
        return;
    };

    let mut lines: Vec<Line<'static>> = Vec::new();
    let health_badge = format_health_badge(&acc.token_health);
    let health_color = palette.health_color(&acc.token_health);
    let source = format_source(&acc.source);

    lines.push(Line::from(vec![
        Span::styled(acc.label().to_owned(), palette.accent_style()),
        Span::styled(
            if acc.is_active { "  (active)" } else { "" },
            palette.level_style(palette.good),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(format!("source: {source}  "), palette.muted_style()),
        Span::styled(health_badge, palette.level_style(health_color)),
        Span::styled(
            if acc.is_stale { "  STALE" } else { "" },
            palette.level_style(palette.warn),
        ),
    ]));

    if let Some(score) = acc.score {
        lines.push(Line::from(Span::styled(
            format!(
                "score: {:.1}%  lowest: {:.1}%",
                score.composite_pct, score.lowest_pct
            ),
            palette.text_style(),
        )));
    }
    lines.push(Line::from(""));

    match &acc.quota {
        None => {
            lines.push(Line::from(Span::styled(
                "No quota data yet - press [r] to refresh",
                palette.muted_style(),
            )));
        }
        Some(report) if report.groups.is_empty() => {
            lines.push(Line::from(Span::styled(
                "No quota data yet - press [r] to refresh",
                palette.muted_style(),
            )));
        }
        Some(report) => {
            let bar_width = bucket_bar_width(
                area.width,
                report.groups.iter().flat_map(|g| g.buckets.iter()),
                app.now,
            );
            for group in &report.groups {
                let heading = if group.name.trim().is_empty() {
                    group.id.clone()
                } else {
                    group.name.clone()
                };
                lines.push(Line::from(Span::styled(heading, palette.accent_style())));

                for bucket in &group.buckets {
                    lines.push(render_bucket_line(
                        bucket, app.now, bar_width, palette, glyphs,
                    ));
                }
                lines.push(Line::from(""));
            }
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block),
        area,
    );
}

/// Fixed columns around the bar: label (`  {:<18} `), percentage (` 100.0% `), countdown parens.
const BUCKET_LABEL_COLS: usize = 21;
const BUCKET_PCT_COLS: usize = 8;
const BUCKET_COUNTDOWN_PARENS: usize = 2;
const BUCKET_BAR_MIN: usize = 4;
const BUCKET_BAR_MAX: usize = 22;

/// Computes the bar width so label, percentage and the longest countdown fit
/// inside the bordered panel; never panics on tiny widths.
fn bucket_bar_width<'a>(
    panel_width: u16,
    buckets: impl Iterator<Item = &'a QuotaBucket>,
    now: chrono::DateTime<chrono::Utc>,
) -> usize {
    let longest_countdown = buckets
        .map(|b| format_countdown(b.reset_at, now).chars().count())
        .max()
        .unwrap_or(0);
    let inner = usize::from(panel_width.saturating_sub(2));
    let overhead =
        BUCKET_LABEL_COLS + BUCKET_PCT_COLS + longest_countdown + BUCKET_COUNTDOWN_PARENS;
    inner
        .saturating_sub(overhead)
        .clamp(BUCKET_BAR_MIN, BUCKET_BAR_MAX)
}

fn render_bucket_line(
    bucket: &QuotaBucket,
    now: chrono::DateTime<chrono::Utc>,
    bar_width: usize,
    palette: Palette,
    glyphs: Glyphs,
) -> Line<'static> {
    let pct = bucket.remaining_pct.clamp(0.0, 100.0);
    let bar_u16 = u16::try_from(bar_width).unwrap_or(10);
    let bar_slots = usize::from(bar_u16);
    let filled_count = (0..bar_slots)
        .filter(|&i| {
            let idx = u16::try_from(i).unwrap_or(0);
            let threshold = (f64::from(idx) + 0.5) * 100.0 / f64::from(bar_u16);
            pct >= threshold
        })
        .count();
    let empty_count = bar_slots.saturating_sub(filled_count);

    let bar: String = std::iter::repeat_n(glyphs.bar_fill, filled_count)
        .chain(std::iter::repeat_n(glyphs.bar_empty, empty_count))
        .collect();
    let countdown = format_countdown(bucket.reset_at, now);
    let color = palette.pct_color(pct);

    let clean_label = bucket
        .label
        .trim()
        .strip_suffix(" Remaining")
        .unwrap_or_else(|| bucket.label.trim());
    let truncated_label = truncate(clean_label, 18);
    let pad = 18_usize.saturating_sub(Span::raw(truncated_label.as_str()).width());
    let padded_label = format!("  {truncated_label}{} ", " ".repeat(pad));

    Line::from(vec![
        Span::styled(padded_label, palette.text_style()),
        Span::styled(bar, palette.level_style(color)),
        Span::styled(format!(" {pct:>5.1}% "), palette.level_style(color)),
        Span::styled(format!("({countdown})"), palette.muted_style()),
    ])
}

fn draw_status_bar(app: &App, frame: &mut Frame, area: Rect, palette: Palette) {
    let line = match &app.mode {
        InputMode::Filter { query } => Line::from(vec![
            Span::styled(" / ", palette.accent_style()),
            Span::styled(query.clone(), palette.text_style()),
            Span::styled("   (Enter keep, Esc clear)", palette.muted_style()),
        ]),
        InputMode::ConfirmDelete { account_id } => Line::from(vec![
            Span::styled(
                format!(" Delete {account_id}? [y/N] "),
                palette.level_style(palette.bad),
            ),
            Span::styled("(y confirm, n/Esc cancel)", palette.muted_style()),
        ]),
        InputMode::Normal
        | InputMode::ConfirmGlobalRefresh { .. }
        | InputMode::ConfirmOrcaReload { .. }
        | InputMode::ConfirmAdd { .. }
        | InputMode::Help => {
            if let Some(banner) = &app.banner {
                let color = match banner.severity {
                    BannerSeverity::Info => palette.accent,
                    BannerSeverity::Success => palette.good,
                    BannerSeverity::Warning => palette.warn,
                    BannerSeverity::Error => palette.bad,
                };
                Line::from(Span::styled(
                    format!(" {}", banner.message),
                    palette.level_style(color),
                ))
            } else {
                Line::from("")
            }
        }
    };

    frame.render_widget(Paragraph::new(line).wrap(Wrap { trim: false }), area);
}

fn draw_footer(app: &App, frame: &mut Frame, area: Rect, palette: Palette) {
    let hints = match &app.mode {
        InputMode::Filter { .. } => " Type to filter  Up/Down move  Enter/Esc done ",
        InputMode::ConfirmDelete { .. }
        | InputMode::ConfirmGlobalRefresh { .. }
        | InputMode::ConfirmOrcaReload { .. }
        | InputMode::ConfirmAdd { .. } => " y confirm  n/Esc cancel ",
        InputMode::Help => " ?/Esc/q close help ",
        InputMode::Normal => {
            if area.width < 120 {
                " j/k Enter b:best Tab:prov r/R:ref s:sync l:orca a:add d:del /:find ?:help q:quit "
            } else {
                " j/k move  Tab provider  Enter switch  b best  r refresh  R all  s sync  l orca  a add  d del  / filter  ? help  q quit "
            }
        }
    };
    frame.render_widget(Paragraph::new(hints).style(palette.muted_style()), area);
}

fn draw_help_modal(frame: &mut Frame, area: Rect, palette: Palette) {
    let popup = centered_rect(area, 62, 16);
    frame.render_widget(Clear, popup);

    let lines = vec![
        Line::from(Span::styled("Keyboard Shortcuts", palette.accent_style())),
        Line::from(""),
        Line::from("  j / k or Up / Down   Move selection"),
        Line::from("  Tab / Shift+Tab      Next / previous provider"),
        Line::from("  Enter                Switch to selected account"),
        Line::from("  b                    Switch to highest-scoring account"),
        Line::from("  r                    Refresh active account quota"),
        Line::from("  R                    Refresh all accounts (opt-in swap)"),
        Line::from("  s                    Sync accounts from IDE"),
        Line::from("  l                    Reload live Orca pane [y/N]"),
        Line::from("  a                    Add account [y/N]"),
        Line::from("  d                    Delete selected account [y/N]"),
        Line::from("  /                    Filter accounts"),
        Line::from("  ? / Esc / q          Close help / quit"),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(palette.border_active))
        .title(" Help ");

    frame.render_widget(
        Paragraph::new(lines)
            .style(palette.text_style())
            .block(block),
        popup,
    );
}

fn draw_global_refresh_modal(
    frame: &mut Frame,
    area: Rect,
    running_pids: &[u32],
    palette: Palette,
) {
    let popup = centered_rect(area, 58, 9);
    frame.render_widget(Clear, popup);

    let pid_list: String = running_pids
        .iter()
        .take(5)
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    let lines = vec![
        Line::from(Span::styled(
            "Active agy process(es) detected",
            palette.level_style(palette.warn),
        )),
        Line::from(""),
        Line::from(format!("  PIDs: {pid_list}")),
        Line::from("  Refreshing all accounts temporarily swaps OS"),
        Line::from("  credentials and may interrupt running sessions."),
        Line::from(""),
        Line::from("  Proceed anyway? [y/N]"),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(palette.warn))
        .title(" Confirm Global Refresh ");

    frame.render_widget(
        Paragraph::new(lines)
            .style(palette.text_style())
            .wrap(Wrap { trim: false })
            .block(block),
        popup,
    );
}

struct OrcaReloadModalData<'a> {
    handle: &'a str,
    title: &'a str,
    workspace_path: Option<&'a str>,
    agent_identity: Option<&'a str>,
    resume_command: &'a str,
}

fn draw_orca_reload_modal(
    frame: &mut Frame,
    area: Rect,
    data: &OrcaReloadModalData<'_>,
    palette: Palette,
) {
    let popup = centered_rect(area, 72, 12);
    frame.render_widget(Clear, popup);

    let inner_width = usize::from(popup.width.saturating_sub(2));
    // Each row prefix ("  Scope:   ", "  Folder:  ", ...) occupies 11 columns.
    let value_width = inner_width.saturating_sub(11);

    let agent = data
        .agent_identity
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let folder = data
        .workspace_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(unknown)");

    let scope_val = truncate(&format!("1 pane ONLY (agent: {agent})"), value_width);
    let folder_val = truncate_left_to_width(folder, value_width);
    let pane_val = format_pane_summary(data.handle, data.title, value_width);
    let action_val = truncate(
        &format!("exit -> wait for shell -> run '{}'", data.resume_command),
        value_width,
    );
    let safe_val = truncate("Other terminals & agents will NOT be touched.", value_width);

    let lines = vec![
        Line::from(Span::styled(
            "Reload live Orca terminal pane",
            palette.accent_style(),
        )),
        Line::from(""),
        Line::from(format!("  Scope:   {scope_val}")),
        Line::from(format!("  Folder:  {folder_val}")),
        Line::from(format!("  Pane:    {pane_val}")),
        Line::from(format!("  Action:  {action_val}")),
        Line::from(vec![
            Span::raw("  Safe:    "),
            Span::styled(safe_val, palette.level_style(palette.good)),
        ]),
        Line::from(""),
        Line::from("  Proceed? [y/N]"),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(palette.border_active))
        .title(" Confirm Orca Reload ");

    frame.render_widget(
        Paragraph::new(lines)
            .style(palette.text_style())
            .block(block),
        popup,
    );
}

fn short_pane_title(title: &str) -> &str {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return "(untitled)";
    }
    let bytes = trimmed.as_bytes();
    let is_windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let looks_like_exe_path = trimmed.contains('\\')
        || trimmed.starts_with('/')
        || is_windows_drive
        || (trimmed.contains('/') && trimmed.to_ascii_lowercase().ends_with(".exe"));
    if !looks_like_exe_path {
        return trimmed;
    }
    trimmed
        .rsplit(['\\', '/'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(trimmed)
}

fn format_pane_summary(handle: &str, title: &str, max_cols: usize) -> String {
    let short_title = short_pane_title(title);
    let full = format!("{handle} ({short_title})");
    if Span::raw(full.as_str()).width() <= max_cols {
        return full;
    }
    // Reserve 3 columns for " (" and ")".
    let avail = max_cols.saturating_sub(3);
    let title_w = Span::raw(short_title).width();
    let title_budget = (max_cols / 3).max(12).min(title_w).min(avail);
    let handle_budget = avail.saturating_sub(title_budget);
    let short_handle = truncate_to_width(handle, handle_budget);
    let clipped_title = truncate_to_width(short_title, title_budget);
    truncate_to_width(&format!("{short_handle} ({clipped_title})"), max_cols)
}

fn truncate_left_to_width(text: &str, max_cols: usize) -> String {
    if Span::raw(text).width() <= max_cols {
        return text.to_owned();
    }
    if max_cols <= 3 {
        return truncate_to_width(text, max_cols);
    }
    let budget = max_cols - 3;
    let mut kept = Vec::new();
    let mut used = 0;
    for ch in text.chars().rev() {
        let w = char_display_width(ch);
        if used + w > budget {
            break;
        }
        kept.push(ch);
        used += w;
    }
    kept.reverse();
    let mut out = String::from("...");
    out.extend(kept);
    out
}

fn draw_add_account_modal(
    frame: &mut Frame,
    area: Rect,
    provider: crate::core::ProviderKind,
    palette: Palette,
) {
    let popup = centered_rect(area, 64, 10);
    frame.render_widget(Clear, popup);

    let (heading, body_line_1, body_line_2) = if provider == crate::core::ProviderKind::Agy {
        (
            "Add Antigravity (agy) account",
            "  Backs up your current account, then runs native `agy login`",
            "  to sign in and save the new account into the vault.",
        )
    } else {
        (
            "Add account from active CLI session",
            "  Imports the currently logged-in native CLI session",
            "  into the tokshift encrypted vault.",
        )
    };

    let lines = vec![
        Line::from(Span::styled(heading, palette.accent_style())),
        Line::from(""),
        Line::from(body_line_1),
        Line::from(body_line_2),
        Line::from(format!("  Provider: {provider}")),
        Line::from(""),
        Line::from("  Proceed? [y/N]"),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(palette.border_active))
        .title(" Confirm Add Account ");

    frame.render_widget(
        Paragraph::new(lines)
            .style(palette.text_style())
            .wrap(Wrap { trim: false })
            .block(block),
        popup,
    );
}

fn centered_rect(area: Rect, max_width: u16, max_height: u16) -> Rect {
    let width = max_width.min(area.width);
    let height = max_height.min(area.height);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect::new(x, y, width, height)
}

fn format_health_badge(health: &TokenHealth) -> String {
    match health {
        TokenHealth::Healthy { remaining_secs } => {
            let mins = (*remaining_secs / 60).max(0);
            format!("TOKEN {mins}m")
        }
        TokenHealth::ExpiringSoon { remaining_secs } => {
            let mins = (*remaining_secs / 60).max(0);
            format!("EXPIRING {mins}m")
        }
        TokenHealth::ExpiredRefreshable => "EXPIRED".to_owned(),
        TokenHealth::NeedsReauth { .. } => "NEEDS RE-AUTH".to_owned(),
        TokenHealth::TransientError { .. } => "TRANSIENT ERR".to_owned(),
        TokenHealth::Unknown => "UNKNOWN".to_owned(),
    }
}

fn format_source(source: &AccountSource) -> &'static str {
    match source {
        AccountSource::Cli => "cli",
        AccountSource::Ide => "ide",
        AccountSource::Oauth => "oauth",
        AccountSource::Manual => "manual",
    }
}

fn char_display_width(ch: char) -> usize {
    let mut buf = [0_u8; 4];
    Span::raw(&*ch.encode_utf8(&mut buf)).width()
}

fn truncate_to_width(text: &str, max_cols: usize) -> String {
    if Span::raw(text).width() <= max_cols {
        return text.to_owned();
    }
    if max_cols == 0 {
        return String::new();
    }
    if max_cols == 1 {
        return text
            .chars()
            .next()
            .filter(|&ch| char_display_width(ch) <= 1)
            .map_or_else(|| "~".to_owned(), |ch| ch.to_string());
    }

    let budget = max_cols - 1;
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let w = char_display_width(ch);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('~');
    out
}

/// Truncates `text` to at most `max_cols` terminal display columns (CJK/emoji safe).
pub fn truncate(text: &str, max_cols: usize) -> String {
    truncate_to_width(text, max_cols)
}
