//! Multi-agent TUI dashboard using ratatui.
//!
//! `agentum dashboard` shows a real-time view of all active agents:
//! agent name, task, status, cost, files changed.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode},
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
    ExecutableCommand,
};
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Cell, Paragraph, Row, Table},
};

/// An agent's current status for TUI display.
#[derive(Debug, Clone)]
pub struct AgentStatus {
    pub name: String,
    pub task: String,
    pub status: AgentState,
    pub cost_usd: f64,
    pub files_changed: u32,
    pub elapsed_secs: u64,
}

// reason: `Stuck` is the future "agent appears hung" state surfaced by the
// upcoming inactivity heuristic; the variant is part of the published TUI
// type for forward-compat.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum AgentState {
    Working,
    Stuck,
    Done,
    Failed,
}

impl std::fmt::Display for AgentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentState::Working => write!(f, "Working"),
            AgentState::Stuck => write!(f, "Stuck"),
            AgentState::Done => write!(f, "Done"),
            AgentState::Failed => write!(f, "Failed"),
        }
    }
}

/// Shared state between the TUI render loop and agent status updates.
pub type SharedAgentList = Arc<Mutex<Vec<AgentStatus>>>;

/// Run the TUI dashboard. Blocks until the user presses 'q' or Ctrl+C.
pub fn run_dashboard(agents: SharedAgentList) -> Result<()> {
    enable_raw_mode()?;
    io::stdout().execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;

    loop {
        terminal.draw(|frame| render(frame, &agents))?;

        // Poll for events with 250ms timeout (4 FPS refresh)
        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('c') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                        break
                    }
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    io::stdout().execute(LeaveAlternateScreen)?;
    Ok(())
}

fn render(frame: &mut Frame, agents: &SharedAgentList) {
    let area = frame.area();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Min(5),    // Agent table
            Constraint::Length(3), // Footer
        ])
        .split(area);

    // Header
    let header = Paragraph::new("Agentum Dashboard — Active Agents")
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .block(Block::default().borders(Borders::BOTTOM));
    frame.render_widget(header, chunks[0]);

    // Agent table
    let agents_list = agents.lock().unwrap();
    let header_cells = ["Name", "Task", "Status", "Cost", "Files", "Elapsed"]
        .iter()
        .map(|h| {
            Cell::from(*h).style(
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
        });
    let header_row = Row::new(header_cells).height(1);

    let rows: Vec<Row> = agents_list
        .iter()
        .map(|agent| {
            let status_style = match agent.status {
                AgentState::Working => Style::default().fg(Color::Green),
                AgentState::Stuck => Style::default().fg(Color::Yellow),
                AgentState::Done => Style::default().fg(Color::Cyan),
                AgentState::Failed => Style::default().fg(Color::Red),
            };

            let elapsed = format_elapsed(agent.elapsed_secs);

            Row::new(vec![
                Cell::from(agent.name.clone()),
                Cell::from(truncate(&agent.task, 40)),
                Cell::from(agent.status.to_string()).style(status_style),
                Cell::from(format!("${:.2}", agent.cost_usd)),
                Cell::from(format!("{}", agent.files_changed)),
                Cell::from(elapsed),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Min(30),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(10),
        ],
    )
    .header(header_row)
    .block(Block::default().borders(Borders::ALL).title(" Agents "));

    frame.render_widget(table, chunks[1]);

    // Footer
    let total_cost: f64 = agents_list.iter().map(|a| a.cost_usd).sum();
    let active = agents_list
        .iter()
        .filter(|a| a.status == AgentState::Working)
        .count();
    let done = agents_list
        .iter()
        .filter(|a| a.status == AgentState::Done)
        .count();
    let failed = agents_list
        .iter()
        .filter(|a| a.status == AgentState::Failed)
        .count();

    let footer = Paragraph::new(format!(
        " Active: {} | Done: {} | Failed: {} | Total Cost: ${:.2} | Press 'q' to exit",
        active, done, failed, total_cost
    ))
    .style(Style::default().fg(Color::DarkGray))
    .block(Block::default().borders(Borders::TOP));
    frame.render_widget(footer, chunks[2]);
}

fn format_elapsed(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max.saturating_sub(3)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_elapsed_seconds() {
        assert_eq!(format_elapsed(45), "45s");
    }

    #[test]
    fn format_elapsed_minutes() {
        assert_eq!(format_elapsed(125), "2m 5s");
    }

    #[test]
    fn format_elapsed_hours() {
        assert_eq!(format_elapsed(3725), "1h 2m");
    }

    #[test]
    fn truncate_short_string() {
        assert_eq!(truncate("hello", 10), "hello");
    }

    #[test]
    fn truncate_long_string() {
        assert_eq!(truncate("a very long string", 10), "a very ...");
    }

    #[test]
    fn agent_state_display() {
        assert_eq!(AgentState::Working.to_string(), "Working");
        assert_eq!(AgentState::Failed.to_string(), "Failed");
    }
}
