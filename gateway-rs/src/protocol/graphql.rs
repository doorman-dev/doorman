//! GRAPHQL execution port.
//!
//! Operation selection and fragment-aware depth for request validation. The
//! lexical rules (quotes, escapes, `#` comments) deliberately match the
//! brace counter in `routes::rest::graphql_depth`, so a single-operation
//! document without named fragments yields exactly the same depth as before.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Token<'a> {
    Name(&'a str),
    Open,
    Close,
    OpenParen,
    CloseParen,
    Spread,
    Other,
}

#[derive(Debug)]
struct Definition<'a> {
    is_fragment: bool,
    name: Option<&'a str>,
    tokens: Vec<Token<'a>>,
}

/// Result of analysing a GraphQL request document for the operation that will
/// actually run.
#[derive(Debug, Eq, PartialEq)]
pub enum OperationAnalysis<'a> {
    /// The selected operation's name (if named) and its brace depth with
    /// named fragment spreads expanded.
    Selected { name: Option<&'a str>, depth: u64 },
    /// The selected operation reaches a fragment cycle, which is invalid.
    FragmentCycle,
}

/// Selects the operation named by `operation_name` (or the first operation
/// when absent or unknown) and measures its depth with fragments resolved.
/// Returns `None` when the document is outside what this light parser
/// understands; callers then keep their textual fallback.
pub fn analyse_operation<'a>(
    query: &'a str,
    operation_name: Option<&str>,
) -> Option<OperationAnalysis<'a>> {
    let tokens = tokenize(query)?;
    let definitions = split_definitions(&tokens)?;
    let operations: Vec<&Definition<'a>> = definitions.iter().filter(|d| !d.is_fragment).collect();
    let selected = operation_name
        .and_then(|wanted| operations.iter().find(|op| op.name == Some(wanted)))
        .or_else(|| operations.first())?;
    let fragments: HashMap<&str, &Definition<'a>> = definitions
        .iter()
        .filter(|definition| definition.is_fragment)
        .filter_map(|definition| definition.name.map(|name| (name, definition)))
        .collect();
    let mut resolver = Resolver {
        fragments: &fragments,
        memo: HashMap::new(),
        visiting: HashSet::new(),
    };
    Some(match resolver.depth(&selected.tokens) {
        Some(depth) => OperationAnalysis::Selected {
            name: selected.name,
            depth,
        },
        None => OperationAnalysis::FragmentCycle,
    })
}

fn tokenize(query: &str) -> Option<Vec<Token<'_>>> {
    let bytes = query.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'#' => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
                continue;
            }
            b'"' | b'\'' => {
                index += 1;
                let mut escaped = false;
                loop {
                    let current = *bytes.get(index)?;
                    index += 1;
                    if escaped {
                        escaped = false;
                    } else if current == b'\\' {
                        escaped = true;
                    } else if current == byte {
                        break;
                    }
                }
                tokens.push(Token::Other);
                continue;
            }
            b'{' => tokens.push(Token::Open),
            b'}' => tokens.push(Token::Close),
            b'(' => tokens.push(Token::OpenParen),
            b')' => tokens.push(Token::CloseParen),
            b'.' if bytes[index..].starts_with(b"...") => {
                tokens.push(Token::Spread);
                index += 3;
                continue;
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let start = index;
                while index < bytes.len()
                    && (bytes[index] == b'_' || bytes[index].is_ascii_alphanumeric())
                {
                    index += 1;
                }
                tokens.push(Token::Name(&query[start..index]));
                continue;
            }
            byte if byte.is_ascii_whitespace() || byte == b',' => {}
            _ => tokens.push(Token::Other),
        }
        index += 1;
    }
    Some(tokens)
}

/// Splits the document into top-level operation and fragment definitions.
/// Each definition keeps every token from its keyword (or anonymous `{`)
/// through the close of its selection set, including braces in variable
/// defaults, matching how the textual counter sees them.
fn split_definitions<'a>(tokens: &[Token<'a>]) -> Option<Vec<Definition<'a>>> {
    let mut definitions = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let start = index;
        let (is_fragment, name) = match tokens[index] {
            Token::Open => (false, None),
            Token::Name("query" | "mutation" | "subscription") => match tokens.get(index + 1) {
                Some(Token::Name(name)) => (false, Some(*name)),
                _ => (false, None),
            },
            Token::Name("fragment") => match tokens.get(index + 1) {
                Some(Token::Name(name)) => (true, Some(*name)),
                _ => return None,
            },
            _ => return None,
        };
        let mut depth = 0_u64;
        let mut parens = 0_u64;
        let mut selection_started = false;
        loop {
            match tokens.get(index)? {
                Token::Open => {
                    if parens == 0 && depth == 0 {
                        selection_started = true;
                    }
                    depth += 1;
                }
                Token::Close => depth = depth.checked_sub(1)?,
                Token::OpenParen => parens += 1,
                Token::CloseParen => parens = parens.checked_sub(1)?,
                _ => {}
            }
            index += 1;
            if selection_started && depth == 0 && parens == 0 {
                break;
            }
        }
        definitions.push(Definition {
            is_fragment,
            name,
            tokens: tokens[start..index].to_vec(),
        });
    }
    Some(definitions)
}

struct Resolver<'r, 'a> {
    fragments: &'r HashMap<&'a str, &'r Definition<'a>>,
    memo: HashMap<&'a str, u64>,
    visiting: HashSet<&'a str>,
}

impl<'a> Resolver<'_, 'a> {
    /// Maximum brace depth of `tokens`, where a named spread at depth `d`
    /// reaches `d` plus the depth inside the fragment's own selection set.
    /// `None` signals a fragment cycle.
    fn depth(&mut self, tokens: &[Token<'a>]) -> Option<u64> {
        let mut depth = 0_u64;
        let mut maximum = 0_u64;
        for (position, token) in tokens.iter().enumerate() {
            match token {
                Token::Open => {
                    depth += 1;
                    maximum = maximum.max(depth);
                }
                Token::Close => depth = depth.saturating_sub(1),
                Token::Spread => {
                    let Some(Token::Name(name)) = tokens.get(position + 1) else {
                        continue;
                    };
                    if *name == "on" {
                        continue;
                    }
                    let inner = self.fragment_depth(name)?;
                    maximum = maximum.max(depth + inner.saturating_sub(1));
                }
                _ => {}
            }
        }
        Some(maximum)
    }

    fn fragment_depth(&mut self, name: &'a str) -> Option<u64> {
        if let Some(depth) = self.memo.get(name) {
            return Some(*depth);
        }
        let Some(definition) = self.fragments.get(name).copied() else {
            // Unknown fragments are left for the upstream to reject.
            return Some(0);
        };
        if !self.visiting.insert(name) {
            return None;
        }
        let depth = self.depth(&definition.tokens)?;
        self.visiting.remove(name);
        self.memo.insert(name, depth);
        Some(depth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected(query: &str, operation_name: Option<&str>) -> (Option<String>, u64) {
        match analyse_operation(query, operation_name).expect("parsed") {
            OperationAnalysis::Selected { name, depth } => (name.map(str::to_owned), depth),
            OperationAnalysis::FragmentCycle => panic!("unexpected cycle"),
        }
    }

    #[test]
    fn single_operation_depth_matches_brace_count() {
        assert_eq!(selected("{ a { b { c } } }", None), (None, 3));
        assert_eq!(
            selected("query Q($i: In = {x: 1}) { a(arg: '{') { b } }", None),
            (Some("Q".to_owned()), 2)
        );
    }

    #[test]
    fn honours_operation_name() {
        let query = "query A { x } query B { y { z } }";
        assert_eq!(selected(query, Some("B")), (Some("B".to_owned()), 2));
        assert_eq!(selected(query, None), (Some("A".to_owned()), 1));
        assert_eq!(selected(query, Some("missing")), (Some("A".to_owned()), 1));
    }

    #[test]
    fn expands_named_fragments() {
        let query = "query Q { a { ...F } } fragment F on T { b { c { d } } }";
        assert_eq!(selected(query, None), (Some("Q".to_owned()), 4));
        let inline = "{ a { ... on T { b } } }";
        assert_eq!(selected(inline, None), (None, 3));
    }

    #[test]
    fn fragment_cycles_are_detected() {
        let query = "{ ...A } fragment A on T { ...B } fragment B on T { ...A }";
        assert_eq!(
            analyse_operation(query, None),
            Some(OperationAnalysis::FragmentCycle)
        );
    }
}
