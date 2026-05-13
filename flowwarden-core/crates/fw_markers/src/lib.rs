//! Marker grammar parser and injector for flowwarden.
//!
//! The marker format is `<fw:span id="…" labels="label1,label2">…</fw:span>`.
//! These tags are injected into LLM inputs and parsed back from outputs to
//! propagate label provenance through the sidechannel.
//!
//! # Contract (from 100_STEPS.md §38, §71, §78)
//! - `parse_markers_lossy` never panics on arbitrary bytes.
//! - Every returned [`Span`] satisfies `start ≤ end ≤ lossy_decoded_len`.
//! - Nested spans are returned as a flat list (outer before inner).
//! - `strip_markers_lossy` is idempotent and never grows the input.
//! - `<fw:span` must be followed by whitespace or `>` to be recognised
//!   (prevents `<fw:spanish>` from being treated as a marker open-tag).
//! - The `labels="…"` attribute is only recognised when `labels` is a
//!   complete attribute name, preceded by whitespace or `>`.

use fw_labels::Label;

/// A single parsed `<fw:span …>…</fw:span>` region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// Byte offset of the opening `<` in the lossy-decoded string.
    pub start: usize,
    /// Byte offset just past the closing `>` in the lossy-decoded string.
    pub end: usize,
    /// Labels extracted from the `labels="…"` attribute.
    pub labels: Vec<Label>,
}

/// Result of a lossy parse pass over arbitrary bytes.
#[derive(Debug, Default)]
pub struct ParseResult {
    pub spans: Vec<Span>,
}

/// Parse `<fw:span …>…</fw:span>` markers from arbitrary bytes, lossily
/// decoding invalid UTF-8.  Never panics.
///
/// Nested spans are returned as a flat list with outer spans appearing
/// before their children. Both outer and inner span boundaries are
/// absolute byte offsets in the lossy-decoded string.
pub fn parse_markers_lossy(data: &[u8]) -> ParseResult {
    let text = String::from_utf8_lossy(data).into_owned();
    let len = text.len();
    let spans = collect_spans(&text, 0, len);
    ParseResult { spans }
}

/// Strip all `<fw:span …>…</fw:span>` markers from arbitrary bytes, lossily
/// decoding invalid UTF-8.  Idempotent; never grows the result.
pub fn strip_markers_lossy(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data).into_owned();
    strip_text(&text)
}

// ---------------------------------------------------------------------------
// Recursive helpers
// ---------------------------------------------------------------------------

const OPEN_PREFIX: &str = "<fw:span";
const CLOSE_TAG: &str = "</fw:span>";

/// Collect all spans (outer and nested) from `text[from..to]`.
/// Returns spans in document order: an outer span precedes its children.
fn collect_spans(text: &str, from: usize, to: usize) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut pos = from;

    while pos < to {
        let Some(rel_open) = find_fw_span_open(&text[pos..to]) else { break };
        let abs_open = pos + rel_open;
        let after_prefix = abs_open + OPEN_PREFIX.len();

        // Find the `>` closing the opening tag.
        let Some(rel_gt) = find_substr(&text[after_prefix..to], ">") else { break };
        let abs_tag_end = after_prefix + rel_gt + 1;
        let tag_text = &text[abs_open..abs_tag_end];

        // Find the close tag that matches this open tag (respects nesting).
        let Some(abs_close_start) = find_matching_close(text, abs_tag_end) else {
            pos = abs_tag_end;
            continue;
        };
        let abs_close_end = abs_close_start + CLOSE_TAG.len();
        if abs_close_end > to {
            // Closing tag is outside the allowed region; skip this span.
            pos = abs_tag_end;
            continue;
        }

        let labels = extract_labels(tag_text);
        spans.push(Span {
            start: abs_open,
            end: abs_close_end,
            labels,
        });

        // Recurse into children.
        let inner = collect_spans(text, abs_tag_end, abs_close_start);
        spans.extend(inner);

        pos = abs_close_end;
    }

    spans
}

/// Strip markers from `text` recursively, returning the bare content.
fn strip_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;

    while pos < text.len() {
        let Some(rel_open) = find_fw_span_open(&text[pos..]) else {
            out.push_str(&text[pos..]);
            break;
        };
        let abs_open = pos + rel_open;
        out.push_str(&text[pos..abs_open]);

        let after_prefix = abs_open + OPEN_PREFIX.len();
        let Some(rel_gt) = find_substr(&text[after_prefix..], ">") else {
            // Malformed: no `>` closing the open tag; emit remainder as-is.
            out.push_str(&text[abs_open..]);
            break;
        };
        let abs_tag_end = after_prefix + rel_gt + 1;

        let Some(abs_close_start) = find_matching_close(text, abs_tag_end) else {
            // No matching close tag; emit remainder as-is.
            out.push_str(&text[abs_open..]);
            break;
        };
        let abs_close_end = abs_close_start + CLOSE_TAG.len();

        // Recursively strip the span body.
        out.push_str(&strip_text(&text[abs_tag_end..abs_close_start]));
        pos = abs_close_end;
    }

    out
}

/// Find the `</fw:span>` that matches the open tag whose body begins at
/// `after_open_tag_end`.  Tracks nesting depth so nested spans do not
/// prematurely close an outer span.  Returns the absolute byte offset of
/// the matching `</fw:span>`, or `None` if no match is found.
fn find_matching_close(text: &str, after_open_tag_end: usize) -> Option<usize> {
    let mut depth = 1i32;
    let mut pos = after_open_tag_end;

    while pos < text.len() && depth > 0 {
        let rest = &text[pos..];
        let next_open = find_fw_span_open(rest);
        let next_close = find_substr(rest, CLOSE_TAG);

        match (next_open, next_close) {
            (_, None) => return None,
            (Some(o), Some(c)) if o < c => {
                // A nested open tag appears before the next close tag; skip
                // past this inner open tag's `>` and increment depth.
                let inner_after_prefix = pos + o + OPEN_PREFIX.len();
                match find_substr(&text[inner_after_prefix..], ">") {
                    Some(rel_gt) => {
                        depth += 1;
                        pos = inner_after_prefix + rel_gt + 1;
                    }
                    None => return None, // malformed inner tag
                }
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos + c);
                }
                pos = pos + c + CLOSE_TAG.len();
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Low-level text utilities
// ---------------------------------------------------------------------------

/// Find the byte offset of `needle` in `haystack` (simple linear scan).
fn find_substr(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let nb = needle.as_bytes();
    let hb = haystack.as_bytes();
    hb.windows(nb.len()).position(|w| w == nb)
}

/// Find the first `<fw:span` in `text` that is followed by whitespace, `>`,
/// or end-of-input (i.e. a valid marker open-tag boundary).  This prevents
/// `<fw:spanish>` or `<fw:spanid=...>` from being treated as marker opens.
fn find_fw_span_open(text: &str) -> Option<usize> {
    let pfx = OPEN_PREFIX.as_bytes();
    let bytes = text.as_bytes();
    let plen = pfx.len();

    if bytes.len() < plen {
        return None;
    }

    'outer: for i in 0..=(bytes.len() - plen) {
        for (j, &pb) in pfx.iter().enumerate() {
            if bytes[i + j] != pb {
                continue 'outer;
            }
        }
        // Matched prefix; verify the boundary character.
        let next = i + plen;
        if next >= bytes.len() {
            return Some(i); // truncated at end of input — accept
        }
        let b = bytes[next];
        if b == b'>' || b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
            return Some(i);
        }
        // Boundary check failed (e.g. `<fw:spanish`); keep scanning.
    }

    None
}

/// Extract label names from a `labels="label1,label2,…"` attribute inside
/// an opening tag.  Only recognises `labels` as a *complete* attribute name:
/// the character preceding the `labels=` token must be whitespace or `>` (or
/// it must appear at the start of the tag text).  This prevents `notlabels=`
/// or `data-labels=` from being misread as labels.
fn extract_labels(tag_text: &str) -> Vec<Label> {
    let attr = "labels=\"";
    let tag_bytes = tag_text.as_bytes();

    let mut search_from = 0usize;
    while let Some(rel) = find_substr(&tag_text[search_from..], attr) {
        let abs = search_from + rel;
        let valid_boundary = abs == 0 || {
            let prev = tag_bytes[abs - 1];
            prev == b' ' || prev == b'\t' || prev == b'\n' || prev == b'\r' || prev == b'>'
        };
        if valid_boundary {
            let after = &tag_text[abs + attr.len()..];
            if let Some(end) = after.find('"') {
                let value = &after[..end];
                return value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| Label::new(s.to_string()))
                    .collect();
            }
        }
        search_from = abs + 1;
    }

    Vec::new()
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn label(s: &str) -> Label {
        Label::new(s.to_string())
    }

    // --- parse_markers_lossy ------------------------------------------------

    #[test]
    fn test_parse_empty_input() {
        let r = parse_markers_lossy(b"");
        assert!(r.spans.is_empty());
    }

    #[test]
    fn test_parse_plain_text_no_spans() {
        let r = parse_markers_lossy(b"hello world, no markers here");
        assert!(r.spans.is_empty());
    }

    #[test]
    fn test_parse_single_span_labels_only() {
        // Rust skeleton is intentionally lenient: does not require `id`.
        let input = b"<fw:span labels=\"pii\">alice@example.com</fw:span>";
        let r = parse_markers_lossy(input);
        assert_eq!(r.spans.len(), 1);
        assert_eq!(r.spans[0].start, 0);
        assert_eq!(r.spans[0].end, input.len());
        assert_eq!(r.spans[0].labels, vec![label("pii")]);
    }

    #[test]
    fn test_parse_span_with_id_and_labels() {
        let input = b"<fw:span id=\"1\" labels=\"pii,secret\">data</fw:span>";
        let r = parse_markers_lossy(input);
        assert_eq!(r.spans.len(), 1);
        assert_eq!(r.spans[0].labels, vec![label("pii"), label("secret")]);
    }

    #[test]
    fn test_parse_multi_label() {
        let input = b"<fw:span labels=\"a,b,c\">x</fw:span>";
        let r = parse_markers_lossy(input);
        assert_eq!(r.spans[0].labels, vec![label("a"), label("b"), label("c")]);
    }

    #[test]
    fn test_parse_two_sibling_spans() {
        let input = b"<fw:span labels=\"A\">x</fw:span> mid <fw:span labels=\"B\">y</fw:span>";
        let r = parse_markers_lossy(input);
        assert_eq!(r.spans.len(), 2);
        assert_eq!(r.spans[0].labels, vec![label("A")]);
        assert_eq!(r.spans[1].labels, vec![label("B")]);
        // First span comes before second
        assert!(r.spans[0].end <= r.spans[1].start);
    }

    #[test]
    fn test_parse_nested_spans_both_returned() {
        // Outer span contains inner span; both must appear in the result.
        let input = b"<fw:span labels=\"A\"><fw:span labels=\"B\">inner</fw:span>outer</fw:span>";
        let r = parse_markers_lossy(input);
        assert_eq!(r.spans.len(), 2, "expected outer + inner span");
        // Outer span encompasses the whole input.
        assert_eq!(r.spans[0].start, 0);
        assert_eq!(r.spans[0].end, input.len());
        assert_eq!(r.spans[0].labels, vec![label("A")]);
        // Inner span is a strict sub-range of the outer.
        assert!(r.spans[1].start > r.spans[0].start);
        assert!(r.spans[1].end < r.spans[0].end);
        assert_eq!(r.spans[1].labels, vec![label("B")]);
    }

    #[test]
    fn test_parse_truncated_no_panic() {
        // No closing tag — must return no spans and not panic.
        let input = b"<fw:span labels=\"X\"> truncated input";
        let r = parse_markers_lossy(input);
        assert!(r.spans.is_empty());
    }

    #[test]
    fn test_parse_no_fw_spanish_false_positive() {
        // `<fw:spanish>` must NOT be treated as a marker open-tag.
        let input = b"<fw:spanish labels=\"pii\">hello</fw:spanish>";
        let r = parse_markers_lossy(input);
        assert!(r.spans.is_empty(), "fw:spanish must not match fw:span");
    }

    #[test]
    fn test_parse_notlabels_not_extracted() {
        // `notlabels="pii"` must not cause "pii" to be extracted.
        let input = b"<fw:span notlabels=\"pii\">x</fw:span>";
        let r = parse_markers_lossy(input);
        assert_eq!(r.spans.len(), 1);
        assert!(
            r.spans[0].labels.is_empty(),
            "notlabels attribute must not be treated as labels"
        );
    }

    #[test]
    fn test_parse_span_bounds_invariant() {
        // For every returned span: start <= end <= lossy_decoded_len.
        let input = b"pre <fw:span labels=\"x\">body</fw:span> post";
        let upper = String::from_utf8_lossy(input).len();
        let r = parse_markers_lossy(input);
        for s in &r.spans {
            assert!(s.start <= s.end, "start > end: {s:?}");
            assert!(s.end <= upper, "end past lossy length: {s:?}");
        }
    }

    #[test]
    fn test_parse_invalid_utf8_no_panic() {
        // Arbitrary bytes including invalid UTF-8 must not panic.
        let input: &[u8] = &[
            b'<', b'f', b'w', b':', b's', b'p', b'a', b'n', b' ',
            b'l', b'a', b'b', b'e', b'l', b's', b'=', b'"', 0xFF, 0xFE,
            b'"', b'>', b'x', b'<', b'/', b'f', b'w', b':', b's', b'p',
            b'a', b'n', b'>',
        ];
        let _ = parse_markers_lossy(input); // must not panic
    }

    // --- strip_markers_lossy ------------------------------------------------

    #[test]
    fn test_strip_empty_input() {
        assert_eq!(strip_markers_lossy(b""), "");
    }

    #[test]
    fn test_strip_plain_text_is_identity() {
        let input = b"hello world, no markers";
        assert_eq!(strip_markers_lossy(input), "hello world, no markers");
    }

    #[test]
    fn test_strip_single_span() {
        let input = b"pre <fw:span labels=\"pii\">alice</fw:span> post";
        assert_eq!(strip_markers_lossy(input), "pre alice post");
    }

    #[test]
    fn test_strip_two_sibling_spans() {
        let input = b"<fw:span labels=\"A\">x</fw:span>mid<fw:span labels=\"B\">y</fw:span>";
        assert_eq!(strip_markers_lossy(input), "xmidy");
    }

    #[test]
    fn test_strip_nested_spans() {
        // After stripping, only the bare text content remains.
        let input =
            b"<fw:span labels=\"A\">x <fw:span labels=\"B\">y</fw:span> z</fw:span>";
        assert_eq!(strip_markers_lossy(input), "x y z");
    }

    #[test]
    fn test_strip_is_idempotent() {
        let cases: &[&[u8]] = &[
            b"hello",
            b"<fw:span labels=\"pii\">alice</fw:span>",
            b"<fw:span labels=\"A\"><fw:span labels=\"B\">nested</fw:span></fw:span>",
            b"pre <fw:span labels=\"X\">mid</fw:span> post",
            b"<fw:span labels=\"X\"> truncated",
        ];
        for &input in cases {
            let once = strip_markers_lossy(input);
            let twice = strip_markers_lossy(once.as_bytes());
            assert_eq!(once, twice, "strip_markers_lossy not idempotent on {input:?}");
        }
    }

    #[test]
    fn test_strip_never_grows() {
        let cases: &[&[u8]] = &[
            b"hello",
            b"<fw:span labels=\"pii\">alice</fw:span>",
            b"<fw:span labels=\"A\"><fw:span labels=\"B\">nested</fw:span></fw:span>",
        ];
        for &input in cases {
            let upper = String::from_utf8_lossy(input).len();
            let result = strip_markers_lossy(input);
            assert!(
                result.len() <= upper,
                "strip grew input: {} > {upper}",
                result.len()
            );
        }
    }

    #[test]
    fn test_strip_unclosed_span_emits_remainder() {
        // Unclosed `<fw:span` should not lose text; emit from open-tag onward.
        let input = b"before <fw:span labels=\"x\">no close";
        let result = strip_markers_lossy(input);
        // At minimum, the text before the span must be preserved.
        assert!(result.contains("before "));
    }

    #[test]
    fn test_strip_fw_spanish_untouched() {
        let input = b"<fw:spanish labels=\"pii\">hello</fw:spanish>";
        // Not a fw:span marker; must be passed through unchanged.
        assert_eq!(strip_markers_lossy(input), "<fw:spanish labels=\"pii\">hello</fw:spanish>");
    }
}
