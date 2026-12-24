//! Redraws the README screenshots from the real TUI, filled with made-up accounts.
//!
//! Run `cargo run --example screenshots`. It never reads a vault, keyring or network.

use std::fmt::Write as _;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use ratatui::buffer::{Buffer, Cell};
use ratatui::style::{Color, Modifier};
use tokshift::core::scoring::score_report;
use tokshift::core::{
    AccountId, AccountSource, AppError, ProviderKind, QuotaBucket, QuotaGroup, QuotaReport,
    QuotaWindow, ScoringConfig, TokenHealth,
};
use tokshift::tui::app::{AccountView, BgEvent, OrcaPaneCandidate, TuiOptions};
use tokshift::tui::{App, render_buffer_snapshot};

const COLUMNS: u16 = 110;
const ROWS: u16 = 17;
const CELL_WIDTH: u16 = 9;
const CELL_HEIGHT: u16 = 20;
const PADDING: u16 = 16;
const TITLE_BAR: u16 = 34;
const BACKGROUND: &str = "#1a1b26";
const FOREGROUND: &str = "#cdd6f4";

fn main() -> Result<(), AppError> {
    let now = Utc::now();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/screenshots");
    std::fs::create_dir_all(&dir)?;

    let mut accounts = app(ProviderKind::Agy, agy_accounts(now)?, now);
    save(&dir.join("accounts.svg"), &mut accounts)?;

    let mut claude = app(ProviderKind::Claude, claude_accounts(now)?, now);
    save(&dir.join("claude.svg"), &mut claude)?;

    let mut reload = app(ProviderKind::Agy, agy_accounts(now)?, now);
    reload.apply_event(BgEvent::OrcaReloadCandidates(vec![
        pane("term_a1", "Fix login redirect", "web-shop", "fix/login"),
        pane(
            "term_b2",
            "Add invoice export",
            "billing-api",
            "feat/export",
        ),
        pane("term_c3", "Write release notes", "docs-site", "main"),
    ]));
    save(&dir.join("reload.svg"), &mut reload)?;
    Ok(())
}

fn app(provider: ProviderKind, accounts: Vec<AccountView>, now: DateTime<Utc>) -> App {
    let options = TuiOptions {
        active_provider: provider,
        ..TuiOptions::default()
    };
    App::new(accounts, options, ScoringConfig::default(), now)
}

fn agy_accounts(now: DateTime<Utc>) -> Result<Vec<AccountView>, AppError> {
    let quota = |five_hour, weekly, other| {
        vec![
            group("Gemini", five_hour, weekly, now),
            group("Claude and GPT", other, weekly, now),
        ]
    };
    Ok(vec![
        account(
            ProviderKind::Agy,
            "alex@example.com",
            quota(0.82, 0.64, 0.31),
            now,
        )?,
        account(
            ProviderKind::Agy,
            "sam@example.com",
            quota(0.35, 0.48, 0.22),
            now,
        )?,
        account(
            ProviderKind::Agy,
            "work@example.org",
            quota(0.96, 0.91, 1.0),
            now,
        )?,
        account(
            ProviderKind::Agy,
            "team@example.net",
            quota(0.0, 0.17, 0.08),
            now,
        )?,
    ])
}

fn claude_accounts(now: DateTime<Utc>) -> Result<Vec<AccountView>, AppError> {
    let quota = |five_hour, weekly| vec![group("Claude Code", five_hour, weekly, now)];
    Ok(vec![
        account(
            ProviderKind::Claude,
            "alex@example.com",
            quota(0.58, 0.73),
            now,
        )?,
        account(
            ProviderKind::Claude,
            "work@example.org",
            quota(0.94, 0.88),
            now,
        )?,
    ])
}

/// A signed-in sample account; the first one of each provider is the active one.
fn account(
    provider: ProviderKind,
    email: &str,
    groups: Vec<QuotaGroup>,
    now: DateTime<Utc>,
) -> Result<AccountView, AppError> {
    let id = AccountId::parse(email)?;
    let report = QuotaReport {
        provider,
        account_id: id.clone(),
        groups,
        fetched_at: now,
    };
    Ok(AccountView {
        id,
        display_name: None,
        source: AccountSource::Cli,
        is_active: email.starts_with("alex"),
        token_health: TokenHealth::Healthy {
            remaining_secs: 52 * 60,
        },
        score: Some(score_report(&report, &ScoringConfig::default())),
        quota: Some(report),
        is_stale: false,
        is_refreshing: false,
    })
}

fn group(name: &str, five_hour: f64, weekly: f64, now: DateTime<Utc>) -> QuotaGroup {
    let bucket = |label: &str, window, remaining, resets_in| {
        let id = format!("{name}-{label}");
        QuotaBucket::new(&id, label, window, remaining, Some(now + resets_in), None)
    };
    QuotaGroup {
        id: name.to_lowercase(),
        name: name.to_owned(),
        description: None,
        buckets: vec![
            bucket(
                "5h",
                QuotaWindow::FiveHour,
                five_hour,
                Duration::minutes(135),
            ),
            bucket("Weekly", QuotaWindow::Weekly, weekly, Duration::hours(76)),
        ],
    }
}

fn pane(handle: &str, title: &str, folder: &str, branch: &str) -> OrcaPaneCandidate {
    OrcaPaneCandidate {
        handle: handle.to_owned(),
        title: title.to_owned(),
        workspace_path: Some(format!("/home/dev/projects/{folder}")),
        branch: Some(format!("refs/heads/{branch}")),
        agent_identity: Some("antigravity".to_owned()),
    }
}

fn save(path: &Path, app: &mut App) -> Result<(), AppError> {
    let buffer = render_buffer_snapshot(app, COLUMNS, ROWS);
    std::fs::write(path, to_svg(&buffer))?;
    println!("wrote {}", path.display());
    Ok(())
}

/// Draws every cell at its own position, so the grid holds whatever font the viewer has.
fn to_svg(buffer: &Buffer) -> String {
    let width = COLUMNS * CELL_WIDTH + 2 * PADDING;
    let height = ROWS * CELL_HEIGHT + TITLE_BAR + PADDING;
    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" \
         width=\"{width}\" height=\"{height}\" font-size=\"15\" \
         font-family=\"ui-monospace,'Cascadia Mono',Consolas,Menlo,'DejaVu Sans Mono',monospace\">\n\
         <rect width=\"{width}\" height=\"{height}\" rx=\"10\" fill=\"{BACKGROUND}\"/>\n\
         <circle cx=\"20\" cy=\"17\" r=\"6\" fill=\"#f7768e\"/>\
         <circle cx=\"40\" cy=\"17\" r=\"6\" fill=\"#e0af68\"/>\
         <circle cx=\"60\" cy=\"17\" r=\"6\" fill=\"#9ece6a\"/>\n"
    );
    for row in 0..buffer.area.height {
        for column in 0..buffer.area.width {
            let x = PADDING + column * CELL_WIDTH;
            let y = TITLE_BAR + row * CELL_HEIGHT;
            push_cell(&mut svg, &buffer[(column, row)], x, y);
        }
    }
    svg.push_str("</svg>\n");
    svg
}

fn push_cell(svg: &mut String, cell: &Cell, x: u16, y: u16) {
    if let Some(fill) = hex(cell.bg) {
        rect(svg, (x, y), (CELL_WIDTH, CELL_HEIGHT), &fill);
    }
    let color = hex(cell.fg).unwrap_or_else(|| FOREGROUND.to_owned());
    let (middle_x, middle_y) = (x + CELL_WIDTH / 2, y + CELL_HEIGHT / 2);
    match cell.symbol() {
        " " => {}
        // Drawn as shapes: fonts leave gaps between these.
        "█" => rect(svg, (x, y + 4), (CELL_WIDTH, CELL_HEIGHT - 8), &color),
        "─" => rect(svg, (x, middle_y), (CELL_WIDTH, 1), &color),
        "│" => rect(svg, (middle_x, y), (1, CELL_HEIGHT), &color),
        corner @ ("┌" | "┐" | "└" | "┘") => {
            let line_x = if matches!(corner, "┌" | "└") {
                middle_x
            } else {
                x
            };
            let line_y = if matches!(corner, "┌" | "┐") {
                middle_y
            } else {
                y
            };
            rect(svg, (line_x, middle_y), (CELL_WIDTH / 2 + 1, 1), &color);
            rect(svg, (middle_x, line_y), (1, CELL_HEIGHT / 2 + 1), &color);
        }
        symbol => {
            let weight = if cell.modifier.contains(Modifier::BOLD) {
                " font-weight=\"bold\""
            } else {
                ""
            };
            let text = symbol
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let baseline = y + 15;
            // Writing to a `String` cannot fail.
            let _ = writeln!(
                svg,
                "<text x=\"{x}\" y=\"{baseline}\" fill=\"{color}\"{weight}>{text}</text>"
            );
        }
    }
}

fn rect(svg: &mut String, (x, y): (u16, u16), (width, height): (u16, u16), fill: &str) {
    // Blocks must touch when the image is scaled down; thin lines would vanish that way.
    let edges = if width > 1 && height > 1 {
        " shape-rendering=\"crispEdges\""
    } else {
        ""
    };
    // Writing to a `String` cannot fail.
    let _ = writeln!(
        svg,
        "<rect x=\"{x}\" y=\"{y}\" width=\"{width}\" height=\"{height}\" fill=\"{fill}\"{edges}/>"
    );
}

fn hex(color: Color) -> Option<String> {
    match color {
        Color::Rgb(r, g, b) => Some(format!("#{r:02x}{g:02x}{b:02x}")),
        _ => None,
    }
}
