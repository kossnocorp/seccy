use ratatui::{
    backend::IntoCrossterm,
    buffer::{Buffer, Cell},
    crossterm::style::ContentStyle,
    style::{Color, Modifier},
};
use std::fmt::Write;
use unicode_width::UnicodeWidthStr;

pub(crate) fn styled() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && std::env::var_os("TERM").is_none_or(|v| v != "dumb")
}

// Paths, aliases, etc. can contain terminal control characters.
pub(crate) fn label(s: &str) -> String {
    let mut result = String::new();
    for c in s.chars() {
        if c.is_control() {
            result.extend(c.escape_default());
        } else {
            result.push(c);
        }
    }
    result
}

/// Serialize only text and style, never cursor-positioning commands. Ratatui
/// leaves a placeholder cell after wide glyphs; the terminal supplies that space.
pub(crate) fn lines(buffer: &Buffer, styled: bool) -> impl Iterator<Item = String> + '_ {
    buffer
        .content
        .chunks(buffer.area.width.max(1) as usize)
        .map(move |row| {
            let mut out = String::new();
            let end = row
                .iter()
                .rposition(|c| c.symbol() != " " || c.modifier.contains(Modifier::REVERSED))
                .map_or(0, |x| x + 1);
            let mut x = 0;
            while x < end {
                let first: &Cell = &row[x];
                let mut run = String::new();
                while x < end && (!styled || row[x].style() == first.style()) {
                    let symbol = row[x].symbol();
                    run.push_str(symbol);
                    x += symbol.width().max(1);
                }
                if styled
                    && (first.fg != Color::Reset
                        || first.bg != Color::Reset
                        || !first.modifier.is_empty())
                {
                    let style: ContentStyle = first.style().into_crossterm();
                    write!(out, "{}", style.apply(run)).unwrap();
                } else {
                    out.push_str(&run);
                }
            }
            out
        })
}
