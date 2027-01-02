// Part of layer 7: packages with a license that the user doesn't want
// Reads license expressions in the SPDX form, such as `MIT OR (GPL-3.0-only AND BSD-3-Clause)`.
use glob::{MatchOptions, Pattern, PatternError};

/// Licenses that a package must not have
#[derive(Clone)]
pub struct Denied(Vec<Pattern>);

impl Denied {
    pub fn new(patterns: &[String]) -> Result<Self, PatternError> {
        let patterns: Result<_, _> = patterns.iter().map(|p| Pattern::new(p)).collect();
        Ok(Self(patterns?))
    }

    /// The denied license that applies, if any. With a choice (`OR`), only if
    /// every choice is denied.
    pub fn find<'a>(&self, expression: &'a str) -> Option<&'a str> {
        let mut reader = Reader {
            denied: self,
            text: expression,
            words: words(expression),
        };
        match reader.choices(0) {
            Some(found) if reader.words.is_empty() => found,
            // Not in this form, but it can still be the name of a license
            _ => self.find_name(expression.trim()),
        }
    }

    fn find_name<'a>(&self, name: &'a str) -> Option<&'a str> {
        let options = MatchOptions {
            case_sensitive: false,
            ..Default::default()
        };
        // An exception lets other code use the package under its own license
        let has_exception = |text: &str| text.to_uppercase().contains(" WITH ");
        self.0
            .iter()
            .any(|pattern| {
                pattern.matches_with(name, options)
                    && (!has_exception(name) || has_exception(pattern.as_str()))
            })
            .then_some(name)
    }
}

/// Words and brackets, with the place where each starts, last one first
fn words(text: &str) -> Vec<(usize, &str)> {
    let mut words = Vec::new();
    let mut start = 0;
    let is_bracket = |c: char| c == '(' || c == ')';
    for part in text.split_inclusive(|c: char| c.is_whitespace() || is_bracket(c)) {
        let word = part.trim_end_matches(|c: char| c.is_whitespace() || is_bracket(c));
        if !word.is_empty() {
            words.push((start, word));
        }
        start += part.len();
        if part.ends_with(is_bracket) {
            words.push((start - 1, &text[start - 1..start]));
        }
    }
    words.reverse();
    words
}

/// Reads an expression. Each function returns `None` if it isn't one, and else
/// the denied license that applies.
struct Reader<'a, 'd> {
    denied: &'d Denied,
    text: &'a str,
    words: Vec<(usize, &'a str)>,
}

impl<'a> Reader<'a, '_> {
    fn skip(&mut self, word: &str) -> bool {
        let is_next = self
            .words
            .last()
            .is_some_and(|(_, next)| next.eq_ignore_ascii_case(word));
        if is_next {
            self.words.pop();
        }
        is_next
    }

    fn choices(&mut self, depth: usize) -> Option<Option<&'a str>> {
        let mut found = self.parts(depth)?;
        while self.skip("OR") {
            let other = self.parts(depth)?;
            found = found.and_then(|first| other.map(|_| first));
        }
        Some(found)
    }

    fn parts(&mut self, depth: usize) -> Option<Option<&'a str>> {
        let mut found = self.part(depth)?;
        while self.skip("AND") {
            let other = self.part(depth)?;
            found = found.or(other);
        }
        Some(found)
    }

    fn part(&mut self, depth: usize) -> Option<Option<&'a str>> {
        const DEEPEST: usize = 50;
        if self.skip("(") {
            if depth == DEEPEST {
                return None;
            }
            let found = self.choices(depth + 1)?;
            return self.skip(")").then_some(found);
        }
        let (start, word) = self.words.pop()?;
        if [")", "AND", "OR", "WITH"]
            .iter()
            .any(|w| word.eq_ignore_ascii_case(w))
        {
            return None;
        }
        let mut end = start + word.len();
        if self.skip("WITH") {
            let (start, exception) = self.words.pop()?;
            end = start + exception.len();
        }
        Some(self.denied.find_name(&self.text[start..end]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LicenseConfig;

    #[test]
    fn denied_licenses_are_found() {
        let denied = Denied::new(&LicenseConfig::default().denied).unwrap();
        for (expression, expected) in [
            ("MIT", None),
            ("LGPL-3.0-only", None),
            ("AGPL-3.0-only", Some("AGPL-3.0-only")),
            ("gpl-2.0+", Some("gpl-2.0+")),
            ("GPLv3", Some("GPLv3")),
            (
                "GNU General Public License v3 (GPLv3)",
                Some("GNU General Public License v3 (GPLv3)"),
            ),
            ("GNU Lesser General Public License v3", None),
            ("SSPL-1.0", Some("SSPL-1.0")),
            ("CC-BY-NC-4.0", Some("CC-BY-NC-4.0")),
            ("MIT OR GPL-3.0", None),
            ("(MIT or GPL-3.0)", None),
            ("MIT AND GPL-3.0", Some("GPL-3.0")),
            ("AGPL-3.0 OR GPL-3.0", Some("AGPL-3.0")),
            ("MIT OR Apache-2.0 AND GPL-3.0", None),
            ("(MIT OR Apache-2.0) AND GPL-3.0", Some("GPL-3.0")),
            ("GPL-3.0 AND (MIT OR ISC)", Some("GPL-3.0")),
            // An exception that lets other code use it
            ("GPL-2.0-only WITH Classpath-exception-2.0", None),
            // Not an expression, so it is compared as a whole
            ("GPL-3.0 (see LICENSE", Some("GPL-3.0 (see LICENSE")),
            ("", None),
        ] {
            assert_eq!(denied.find(expression), expected, "{expression}");
        }
    }

    #[test]
    fn a_pattern_can_deny_an_exception() {
        let denied = Denied::new(&["GPL-* WITH *".to_string()]).unwrap();
        let expression = "GPL-2.0-only WITH Classpath-exception-2.0";
        assert_eq!(denied.find(expression), Some(expression));
        assert_eq!(denied.find("GPL-2.0-only"), None);
    }

    #[test]
    fn deep_brackets_are_no_problem() {
        let denied = Denied::new(&["GPL-*".to_string()]).unwrap();
        let expression = "(".repeat(100_000) + "GPL-3.0";
        assert_eq!(denied.find(&expression), None);
    }
}
