/// Renders an error and its causes, skipping causes whose text the previous message
/// already contains (typed errors embed their source in their own message).
pub(crate) fn render(error: &anyhow::Error) -> String {
    let mut out = format!("error: {error}");
    let mut previous = error.to_string();
    for cause in error.chain().skip(1) {
        let text = cause.to_string();
        if !previous.contains(&text) {
            out.push_str("\n  caused by: ");
            out.push_str(&text);
        }
        previous = text;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_repeated_causes() {
        let error = anyhow::anyhow!("disk full")
            .context("cannot write: disk full")
            .context("save failed");
        assert_eq!(
            render(&error),
            "error: save failed\n  caused by: cannot write: disk full"
        );
    }
}
