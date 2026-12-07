use super::{TextPrompt, UiPrompt, UiPromptAction, UiPromptMultiSelect, UiPromptSelect};
use crate::screen;
use anyhow::{Context, Result, ensure};
use crossterm::{
    cursor::{Hide, MoveUp, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    queue,
    style::Stylize,
    terminal::{self, Clear, ClearType},
};
use ratatui::{Terminal, backend::TestBackend};
use std::{
    fmt::{self, Display},
    fs::File,
    io::{self, BufRead, BufReader, BufWriter, IsTerminal, Write},
};

fn tty() -> Result<File> {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("prompt requires a controlling terminal")
}

// Unlike the Crossterm inline backend this never asks stdout for the cursor
// position. stdout may be a pipe carrying secrets, JSON, or shell code.
struct Inline {
    tty: BufWriter<File>,
    rows: u16,
}

impl Inline {
    fn erase(&mut self) -> io::Result<()> {
        for i in 0..self.rows {
            write!(self.tty, "\r")?;
            queue!(self.tty, Clear(ClearType::CurrentLine))?;
            if i + 1 < self.rows {
                queue!(self.tty, MoveUp(1))?;
            }
        }
        self.rows = 0;
        Ok(())
    }
}

impl Drop for Inline {
    fn drop(&mut self) {
        let _ = self.erase();
        let _ = queue!(self.tty, Show);
        let _ = self.tty.flush();
        let _ = terminal::disable_raw_mode();
    }
}

fn run<P: UiPrompt>(mut prompt: P, height: u16) -> Result<P::Value> {
    let file = tty()?;
    terminal::enable_raw_mode()?;
    let mut inline = Inline {
        tty: BufWriter::new(file),
        rows: 0,
    };
    // Own the first line as well, even after another writer's partial line.
    write!(inline.tty, "\r\n")?;
    queue!(inline.tty, Hide)?;
    let styled = screen::styled();
    loop {
        let (width, rows) = terminal::size().unwrap_or((80, 24));
        let width = if width == 0 { 80 } else { width };
        let rows = if rows == 0 { 24 } else { rows };
        ensure!(width >= 4 && rows >= 5, "terminal too small for prompt");
        let mut canvas = Terminal::new(TestBackend::new(width, (rows - 1).min(height)))?;
        canvas.draw(|frame| prompt.render(frame, frame.area()))?;
        inline.erase()?;
        for line in screen::lines(canvas.backend().buffer(), styled) {
            if inline.rows > 0 {
                write!(inline.tty, "\r\n")?;
            }
            inline.rows += 1;
            write!(inline.tty, "{line}")?;
        }
        inline.tty.flush()?;
        match event::read()? {
            Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                if key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char('c' | 'd' | 'z'))
                {
                    anyhow::bail!("prompt cancelled");
                }
                match prompt.handle_key(key) {
                    UiPromptAction::Submit(value) => return Ok(value),
                    UiPromptAction::Back => anyhow::bail!("prompt cancelled"),
                    UiPromptAction::Pending => {}
                }
            }
            _ => {}
        }
    }
}

pub fn input(title: &str) -> Result<String> {
    run(TextPrompt::new(screen::label(title)), 4)
}

#[derive(Clone, Copy, PartialEq)]
struct OptionLabel<'a>(usize, &'a str);
impl Display for OptionLabel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.1)
    }
}

fn options(labels: &[String]) -> Vec<OptionLabel<'_>> {
    labels
        .iter()
        .enumerate()
        .map(|(i, label)| OptionLabel(i, label))
        .collect()
}

pub fn choose(items: &[String], title: &str) -> Result<usize> {
    ensure!(!items.is_empty(), "no {title} available");
    let labels: Vec<_> = items.iter().map(|s| screen::label(s)).collect();
    Ok(run(
        UiPromptSelect::new(screen::label(title), options(&labels), 0),
        labels.len().min(8) as u16 + 3,
    )?
    .0)
}

pub fn choose_many(items: &[String], title: &str) -> Result<Vec<usize>> {
    ensure!(!items.is_empty(), "no {title} available");
    let labels: Vec<_> = items.iter().map(|s| screen::label(s)).collect();
    let values = run(
        UiPromptMultiSelect::new(screen::label(title), options(&labels), &[], false),
        labels.len().min(8) as u16 + 3,
    )?;
    Ok(values.into_iter().map(|v| v.0).collect())
}

// These prompts are one normal, cooked-mode line. The terminal can wrap long
// destructive-action descriptions naturally, without clipping the question.
fn ask(
    question: &str,
    hint: &str,
    mut reader: impl BufRead,
    mut writer: impl Write,
    styled: bool,
) -> Result<String> {
    if styled {
        write!(
            writer,
            "{} {} {} ",
            "?".green().bold(),
            screen::label(question),
            hint.dim()
        )?;
    } else {
        write!(writer, "{} {hint} ", screen::label(question))?;
    }
    writer.flush()?;
    let mut answer = String::new();
    ensure!(
        reader.read_line(&mut answer)? > 0,
        "confirmation interrupted"
    );
    Ok(answer.trim().to_ascii_lowercase())
}

pub fn confirm(question: &str) -> Result<bool> {
    let tty = tty()?;
    let answer = ask(
        question,
        "[y/N]",
        BufReader::new(tty.try_clone()?),
        tty,
        screen::styled(),
    )?;
    Ok(matches!(answer.as_str(), "y" | "yes"))
}

pub fn confirm_stdio(question: &str) -> Result<bool> {
    ensure!(
        io::stdin().is_terminal(),
        "confirmation requires a terminal; pass -y or --yes"
    );
    let answer = ask(
        question,
        "[y/N]",
        io::stdin().lock(),
        io::stderr().lock(),
        io::stderr().is_terminal() && screen::styled(),
    )?;
    Ok(matches!(answer.as_str(), "y" | "yes"))
}

pub fn acknowledge(question: &str) -> Result<()> {
    let tty = tty()?;
    ensure!(
        ask(
            question,
            "[Enter to continue, q to cancel]",
            BufReader::new(tty.try_clone()?),
            tty,
            screen::styled()
        )?
        .is_empty(),
        "enrollment cancelled"
    );
    Ok(())
}
