#[derive(Default)]
pub(crate) struct FenceState {
    active: Option<(char, usize)>,
}

impl FenceState {
    pub(crate) fn advance(&mut self, raw_line: &str) -> bool {
        let stripped = strip_up_to_three_spaces(raw_line);
        if let Some((open_char, open_len)) = self.active {
            if let Some((run_char, run_len, rest)) = parse_fence_run(stripped)
                && run_char == open_char
                && run_len >= open_len
                && rest.trim().is_empty()
            {
                self.active = None;
            }
            return true;
        }
        if let Some((fence_char, fence_len, rest)) = parse_fence_run(stripped)
            && (fence_char != '`' || !rest.contains('`'))
        {
            self.active = Some((fence_char, fence_len));
            return true;
        }
        false
    }

    pub(crate) fn is_open(&self) -> bool {
        self.active.is_some()
    }
}

#[derive(Default)]
pub(crate) struct HtmlCommentState {
    in_comment: bool,
}

impl HtmlCommentState {
    pub(crate) fn strip_line(&mut self, line: &str) -> String {
        let mut out = String::new();
        let mut rest = line;
        while !rest.is_empty() {
            rest = self.step_strip(rest, &mut out);
        }
        out
    }

    fn step_strip<'a>(&mut self, rest: &'a str, out: &mut String) -> &'a str {
        if self.in_comment {
            let Some(end_idx) = rest.find("-->") else {
                return "";
            };
            self.in_comment = false;
            return rest.get(end_idx.saturating_add(3)..).unwrap_or("");
        }
        if let Some((prefix, span_text, tail)) = split_next_code_span(rest) {
            if let Some(start_idx) = prefix.find("<!--") {
                out.push_str(rest.get(..start_idx).unwrap_or(""));
                self.in_comment = true;
                return rest.get(start_idx.saturating_add(4)..).unwrap_or("");
            }
            out.push_str(prefix);
            out.push_str(span_text);
            return tail;
        }
        let Some(start_idx) = rest.find("<!--") else {
            out.push_str(rest);
            return "";
        };
        out.push_str(rest.get(..start_idx).unwrap_or(""));
        self.in_comment = true;
        rest.get(start_idx.saturating_add(4)..).unwrap_or("")
    }

    pub(crate) fn is_open(&self) -> bool {
        self.in_comment
    }
}

fn split_next_code_span(line: &str) -> Option<(&str, &str, &str)> {
    let open_pos = line.find('`')?;
    let after_open = line.get(open_pos..)?;
    let tick_len = after_open.bytes().take_while(|byte| *byte == b'`').count();
    let mut cursor = open_pos.saturating_add(tick_len);
    while let Some(rel) = line.get(cursor..).and_then(|slice| slice.find('`')) {
        let abs = cursor.saturating_add(rel);
        let run = line
            .get(abs..)
            .map_or(0, |slice| slice.bytes().take_while(|byte| *byte == b'`').count());
        let next_pos = abs.saturating_add(run);
        if run == tick_len {
            let prefix = line.get(..open_pos)?;
            let span = line.get(open_pos..next_pos)?;
            let tail = line.get(next_pos..)?;
            return Some((prefix, span, tail));
        }
        cursor = next_pos;
    }
    None
}

pub(crate) fn strip_up_to_three_spaces(line: &str) -> &str {
    let mut rest = line;
    for _ in 0..3 {
        if let Some(after) = rest.strip_prefix(' ') {
            rest = after;
        } else {
            break;
        }
    }
    rest
}

fn parse_fence_run(line: &str) -> Option<(char, usize, &str)> {
    let first = line.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = line.chars().take_while(|ch| *ch == first).count();
    if count < 3 {
        return None;
    }
    Some((first, count, line.get(count..).unwrap_or("")))
}
