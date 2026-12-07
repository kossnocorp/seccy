//! CLI policy for prompts; terminal handling lives in seccy_tui.
use anyhow::{Context, Result, ensure};

pub fn confirm(question: &str, output: &crate::Output) -> Result<()> {
    ensure!(
        !output.structured(),
        "PIV setup requires interactive confirmation; run without structured output"
    );
    ensure!(seccy_tui::confirm(question)?, "PIV setup cancelled");
    Ok(())
}

pub fn choose(items: &[String], label: &str, output: &crate::Output) -> Result<usize> {
    ensure!(
        !output.structured(),
        "specify {label} explicitly with structured output"
    );
    seccy_tui::choose(items, &format!("Select {label}"))
        .with_context(|| format!("could not select {label}; specify {label} explicitly"))
}

pub fn choose_many(items: &[String], label: &str, output: &crate::Output) -> Result<Vec<usize>> {
    if items.len() == 1 {
        return Ok(vec![0]);
    }
    ensure!(
        !output.structured(),
        "specify {label} explicitly with structured output"
    );
    seccy_tui::choose_many(items, &format!("Select {label}"))
        .with_context(|| format!("could not select {label}; specify {label} explicitly"))
}
