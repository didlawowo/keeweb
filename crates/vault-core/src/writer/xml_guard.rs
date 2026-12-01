//! Fail-closed comparison of the authenticated XML exposed by keepass.
//! This is a restricted XML reader, not a general XML parser. Unsupported
//! syntax is rejected rather than silently normalized. No external entities.

use std::collections::BTreeMap;

use super::{FieldEdit, WriteError};

type Result<T> = std::result::Result<T, WriteError>;

struct Node {
    name: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<Node>,
}

fn syntax() -> WriteError {
    WriteError::XmlLoss("unsupported XML syntax".into())
}

fn loss(path: &str) -> WriteError {
    WriteError::XmlLoss(path.into())
}

fn whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn decode(mut text: &str) -> Result<String> {
    let mut out = String::new();
    while let Some(i) = text.find('&') {
        out.push_str(&text[..i]);
        let (entity, rest) = text[i + 1..].split_once(';').ok_or_else(syntax)?;
        let c = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let value = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16)
                } else if let Some(decimal) = entity.strip_prefix('#') {
                    decimal.parse()
                } else {
                    return Err(syntax());
                };
                char::from_u32(value.map_err(|_| syntax())?).ok_or_else(syntax)?
            }
        };
        if !matches!(c, '\t' | '\n' | '\r') && c < ' ' {
            return Err(syntax());
        }
        out.push(c);
        text = rest;
    }
    out.push_str(text);
    Ok(out)
}

struct Parser<'a> {
    rest: &'a str,
    remaining: usize,
}

impl<'a> Parser<'a> {
    fn space(&mut self) {
        self.rest = self.rest.trim_start_matches(whitespace);
    }

    fn take(&mut self, prefix: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn require(&mut self, prefix: &str) -> Result<()> {
        if self.take(prefix) {
            Ok(())
        } else {
            Err(syntax())
        }
    }

    fn name(&mut self) -> Result<String> {
        let n = self
            .rest
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':'))
            .count();
        let name = &self.rest[..n];
        if n == 0 || n > 128 || !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return Err(syntax());
        }
        self.rest = &self.rest[n..];
        Ok(name.into())
    }

    fn node(&mut self, depth: usize) -> Result<Node> {
        if depth > 128 || self.remaining == 0 {
            return Err(loss("XML resource limit"));
        }
        self.remaining -= 1;
        self.require("<")?;
        let name = self.name()?;
        let mut node = Node {
            name,
            attrs: BTreeMap::new(),
            text: String::new(),
            children: Vec::new(),
        };
        loop {
            let before = self.rest.len();
            self.space();
            if self.take("/>") {
                return Ok(node);
            }
            if self.take(">") {
                break;
            }
            if before == self.rest.len() {
                return Err(syntax());
            }
            let name = self.name()?;
            self.space();
            self.require("=")?;
            self.space();
            let quote = self.rest.chars().next().ok_or_else(syntax)?;
            if !matches!(quote, '\'' | '"') {
                return Err(syntax());
            }
            self.rest = &self.rest[1..];
            let (value, rest) = self.rest.split_once(quote).ok_or_else(syntax)?;
            if value.contains('<') || node.attrs.insert(name, decode(value)?).is_some() {
                return Err(syntax());
            }
            self.rest = rest;
        }
        loop {
            if self.take("</") {
                if self.name()? != node.name {
                    return Err(syntax());
                }
                self.space();
                self.require(">")?;
                if !node.children.is_empty() {
                    if !node.text.chars().all(whitespace) {
                        return Err(loss(&node.name));
                    }
                    node.text.clear();
                }
                return Ok(node);
            }
            if self.rest.starts_with('<') {
                node.children.push(self.node(depth + 1)?);
            } else {
                let i = self.rest.find('<').ok_or_else(syntax)?;
                node.text.push_str(&decode(&self.rest[..i])?);
                self.rest = &self.rest[i..];
            }
        }
    }
}

fn parse(bytes: &[u8], max_bytes: usize) -> Result<Node> {
    if bytes.len() > max_bytes {
        return Err(loss("XML resource limit"));
    }
    let rest = std::str::from_utf8(bytes).map_err(|_| syntax())?;
    let mut parser = Parser {
        rest: rest.strip_prefix('\u{feff}').unwrap_or(rest),
        remaining: 1_000_000,
    };
    parser.space();
    if parser.take("<?xml ") {
        let (_, rest) = parser.rest.split_once("?>").ok_or_else(syntax)?;
        parser.rest = rest;
        parser.space();
    }
    let root = parser.node(0)?;
    parser.space();
    if !parser.rest.is_empty() || root.name != "KeePassFile" {
        return Err(syntax());
    }
    Ok(root)
}

fn child_text<'a>(node: &'a Node, name: &str) -> Option<&'a str> {
    let mut matches = node.children.iter().filter(|n| n.name == name);
    let first = matches.next()?;
    if matches.next().is_some() || !first.children.is_empty() || !first.attrs.is_empty() {
        return None;
    }
    Some(&first.text)
}

// The only sibling collections with order-independent identities are the
// maps serialized by keepass. Other repeated tags (including history) retain
// their order. Never use an arbitrary field value in an error message.
fn map_key<'a>(parent: &str, node: &'a Node) -> Result<Option<&'a str>> {
    let key = match (parent, node.name.as_str()) {
        ("Entry", "String" | "Binary") | ("CustomData", "Item") => "Key",
        ("CustomIcons", "Icon") | ("DeletedObjects", "DeletedObject") => "UUID",
        _ => return Ok(None),
    };
    child_text(node, key)
        .map(Some)
        .ok_or_else(|| loss(&node.name))
}

type Children<'a> = BTreeMap<(&'a str, Option<&'a str>), Vec<&'a Node>>;

fn children(node: &Node) -> Result<Children<'_>> {
    let mut result: Children<'_> = BTreeMap::new();
    for child in &node.children {
        let key = map_key(&node.name, child)?;
        let list = result.entry((&child.name, key)).or_default();
        if key.is_some() && !list.is_empty() {
            return Err(loss(&child.name));
        }
        list.push(child);
    }
    Ok(result)
}

// Base64 encoding of a 16-byte UUID, not cryptographic code.
fn uuid_text(id: &[u8; 16]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in id.chunks(3) {
        let a = usize::from(part[0]);
        let b = usize::from(part.get(1).copied().unwrap_or(0));
        let c = usize::from(part.get(2).copied().unwrap_or(0));
        out.push(char::from(alphabet[a >> 2]));
        out.push(char::from(alphabet[((a & 3) << 4) | (b >> 4)]));
        out.push(if part.len() > 1 {
            char::from(alphabet[((b & 15) << 2) | (c >> 6)])
        } else {
            '='
        });
        out.push(if part.len() > 2 {
            char::from(alphabet[c & 63])
        } else {
            '='
        });
    }
    out
}

struct Context<'a> {
    edit: Option<&'a FieldEdit<'a>>,
    uuid: Option<String>,
}

fn compare(
    source: &Node,
    candidate: &Node,
    path: &str,
    context: &Context<'_>,
    active_entry: bool,
    edited_field: bool,
) -> Result<()> {
    for (name, value) in &source.attrs {
        if candidate.attrs.get(name) != Some(value) {
            return Err(loss(&format!("{path}/@{name}")));
        }
    }
    if source.attrs.len() != candidate.attrs.len() {
        return Err(loss(path));
    }
    // Only the known String/Value protected payload is randomized. Its
    // plaintext and protection are checked independently by model equality.
    // Unknown attributes and descendants are still compared.
    let protected = source.name == "Value"
        && path.ends_with("/Entry/String/Value")
        && source.attrs.get("Protected").is_some_and(|v| v == "True");
    if !protected && !edited_field && source.text != candidate.text {
        return Err(loss(path));
    }
    if edited_field && !protected {
        let edit = context.edit.ok_or_else(syntax)?;
        if candidate.text != edit.value {
            return Err(loss(path));
        }
    }

    let source_children = children(source)?;
    let candidate_children = children(candidate)?;
    for (key, items) in source_children {
        let child_path = format!("{path}/{}", key.0);
        let others = candidate_children
            .get(&key)
            .ok_or_else(|| loss(&child_path))?;
        if items.len() != others.len() {
            return Err(loss(&child_path));
        }
        for (item, other) in items.iter().zip(others) {
            let active = if item.name == "Entry" {
                source.name == "Group"
                    && context.uuid.as_deref() == child_text(item, "UUID")
                    && context.uuid.is_some()
            } else {
                active_entry && item.name != "History"
            };
            let edit_value = active_entry
                && source.name == "String"
                && item.name == "Value"
                && context
                    .edit
                    .is_some_and(|e| child_text(source, "Key") == Some(e.name));
            compare(item, other, &child_path, context, active, edit_value)?;
        }
    }
    // The serializer may add defaults absent from the source. It may not
    // add descendants to a leaf with a value, or change any source content.
    if source.children.is_empty() && !source.text.is_empty() && !candidate.children.is_empty() {
        return Err(loss(path));
    }
    Ok(())
}

pub(super) fn verify(
    source: &[u8],
    candidate: &[u8],
    edit: Option<&FieldEdit<'_>>,
    max_bytes: usize,
) -> Result<()> {
    let source = parse(source, max_bytes)?;
    let candidate = parse(candidate, max_bytes)?;
    let context = Context {
        edit,
        uuid: edit.map(|e| uuid_text(&e.entry)),
    };
    compare(&source, &candidate, "/KeePassFile", &context, false, false)
}
