use crate::screen;
use ratatui::{
    buffer::Buffer,
    prelude::*,
    widgets::{Cell, Row, Table},
};
use std::io::{self, IsTerminal, Write};
use unicode_width::UnicodeWidthStr;

/// A listing has one source of rows for both terminal and legacy TSV output.
pub struct Listing<const N: usize> {
    headers: [&'static str; N],
    rows: Vec<[String; N]>,
    group_first: bool,
    muted: Option<(usize, &'static str)>,
}

impl<const N: usize> Listing<N> {
    pub fn new(headers: [&'static str; N]) -> Self {
        assert!(N > 0, "a table needs at least one column");
        Self {
            headers,
            rows: Vec::new(),
            group_first: false,
            muted: None,
        }
    }

    pub fn push(&mut self, row: [impl Into<String>; N]) {
        self.rows.push(row.map(Into::into));
    }

    pub fn grouped(mut self) -> Self {
        self.group_first = true;
        self
    }

    pub fn mute(mut self, column: usize, value: &'static str) -> Self {
        self.muted = Some((column, value));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn print(&self, pipe_header: bool) -> io::Result<()> {
        let mut out = io::stdout().lock();
        if out.is_terminal() {
            if !self.is_empty() || pipe_header {
                let width = ratatui::crossterm::terminal::size()
                    .ok()
                    .map(|(w, _)| w)
                    .filter(|&w| w != 0)
                    .unwrap_or(80);
                self.render(&mut out, width, screen::styled())?;
            }
        } else {
            if pipe_header {
                writeln!(out, "{}", self.headers.join("\t"))?;
            }
            for row in &self.rows {
                writeln!(out, "{}", row.join("\t"))?;
            }
        }
        out.flush()
    }

    fn render(&self, out: &mut impl Write, width: u16, styled: bool) -> io::Result<()> {
        let rows: Vec<_> = self
            .rows
            .iter()
            .map(|r| r.each_ref().map(|s| screen::label(s)))
            .collect();
        let spacing = 2;
        let section_headings = self.group_first && N > 1 && width < 96;
        let start = usize::from(section_headings);
        let columns = N - start;
        // If even short words wouldn't fit in columns, stack the labelled
        // fields of each record rather than truncating values.
        if usize::from(width) < columns * 6 + (columns - 1) * spacing {
            for (i, row) in rows.iter().enumerate() {
                if i > 0 {
                    writeln!(out)?;
                }
                for (header, value) in self.headers.iter().zip(row) {
                    for line in textwrap::wrap(&format!("{header}: {value}"), usize::from(width)) {
                        writeln!(out, "{line}")?;
                    }
                }
            }
            return Ok(());
        }
        let available = usize::from(width) - (columns - 1) * spacing;
        let mut widths = self.headers.map(|s| s.width().min(available));
        for row in &rows {
            for (w, s) in widths.iter_mut().zip(row) {
                *w = (*w).max(s.width().min(available));
            }
        }
        // Keep identifiers compact; give spare columns to descriptions/paths.
        while widths[start..].iter().sum::<usize>() > available {
            *widths[start..].iter_mut().max().unwrap() -= 1;
        }
        let constraints = widths.map(|w| Constraint::Length(w as u16));
        let render_row = |out: &mut dyn Write, fields: [&str; N], header: bool| -> io::Result<()> {
            let mut height = 1;
            let cells: Vec<_> = fields
                .into_iter()
                .enumerate()
                .skip(start)
                .map(|(i, s)| {
                    let lines: Vec<_> = textwrap::wrap(s, widths[i])
                        .into_iter()
                        .map(|s| Line::from(s.into_owned()))
                        .collect();
                    height = height.max(lines.len());
                    let cell = Cell::from(Text::from(lines));
                    if header {
                        cell.cyan().bold()
                    } else if self.muted == Some((i, s)) {
                        cell.dim()
                    } else {
                        cell
                    }
                })
                .collect();
            let height = u16::try_from(height).map_err(io::Error::other)?;
            let row = Row::new(cells).height(height);
            let table = Table::new([row], constraints[start..].iter().copied())
                .column_spacing(spacing as u16);
            let area = Rect::new(0, 0, width, height);
            let mut buf = Buffer::empty(area);
            Widget::render(table, area, &mut buf);
            for line in screen::lines(&buf, styled) {
                writeln!(out, "{line}")?;
            }
            Ok(())
        };
        render_row(out, self.headers, true)?;
        for (i, row) in rows.iter().enumerate() {
            if i == 0 || (self.group_first && rows[i - 1][0] != row[0]) {
                writeln!(out)?;
                if section_headings {
                    if styled {
                        writeln!(out, "{}", crossterm::style::Stylize::bold(row[0].as_str()))?;
                    } else {
                        writeln!(out, "{}", row[0])?;
                    }
                }
            }
            render_row(out, row.each_ref().map(String::as_str), false)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_without_losing_requirements_or_breaking_wide_glyph_alignment() {
        let mut table = Listing::new(["Provider", "Algorithm", "Requirement"]).grouped();
        table.push(["鍵", "p256", "Touch ID available"]);
        table.push(["piv", "rsa4096", "5.7+; subject to FIPS profile"]);
        for width in [20, 40, 120] {
            let mut out = Vec::new();
            table.render(&mut out, width, false).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.lines().all(|line| line.width() <= usize::from(width)));
            assert!(!text.contains(['\t', '\x1b']));
            for value in ["鍵", "p256", "rsa4096", "5.7+;", "FIPS", "profile"] {
                assert!(text.contains(value), "{text}");
            }
            if width == 120 {
                let first = text.lines().find(|l| l.contains("p256")).unwrap();
                let second = text.lines().find(|l| l.contains("rsa4096")).unwrap();
                assert_eq!(
                    first.split("p256").next().unwrap().width(),
                    second.split("rsa4096").next().unwrap().width()
                );
                assert!(text.contains("Touch ID available\n\npiv"));
            }
        }
    }
}
