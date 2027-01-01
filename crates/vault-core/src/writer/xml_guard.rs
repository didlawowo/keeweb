//! Fail-closed comparison of the authenticated XML exposed by keepass.
//! This is a restricted XML reader, not a general XML parser. Unsupported
//! syntax is rejected rather than silently normalized. No external entities.

use std::collections::BTreeMap;

use super::{FieldEdit, PatchOp, WriteError};

type Result<T> = std::result::Result<T, WriteError>;

#[derive(Clone)]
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

// Base64 encoding of UUIDs and timestamps, not cryptographic code.
fn base64_text(bytes: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in bytes.chunks(3) {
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

fn uuid_text(id: &[u8; 16]) -> String {
    base64_text(id)
}

fn protected_flag(node: &Node) -> Result<bool> {
    match node.attrs.get("Protected").map(String::as_str) {
        None => Ok(false),
        Some(value) if value.eq_ignore_ascii_case("true") || value == "1" => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("false") || value == "0" => Ok(false),
        _ => Err(loss("Entry/String/Value/@Protected")),
    }
}

fn contains_protected(node: &Node) -> bool {
    node.attrs.contains_key("Protected") && protected_flag(node).unwrap_or(true)
        || node.children.iter().any(contains_protected)
}

fn group_order(node: &Node) -> impl Iterator<Item = &str> {
    node.children.iter().filter_map(|child| {
        matches!(child.name.as_str(), "Group" | "Entry").then_some(child.name.as_str())
    })
}

struct Context<'a> {
    edit: Option<&'a FieldEdit<'a>>,
    uuid: Option<String>,
    strict: bool,
}

fn compare(
    source: &Node,
    candidate: &Node,
    path: &str,
    context: &Context<'_>,
    active_entry: bool,
    edited_field: bool,
) -> Result<()> {
    // The source's inner cipher is consumed in document order. keepass
    // processes an entry's strings before its history; do not rely on its
    // plaintext model if the source violates that order.
    if source.name == "Entry" {
        let mut protected_history = false;
        for child in &source.children {
            if child.name == "History" && contains_protected(child) {
                protected_history = true;
            }
            if protected_history && child.name == "String" && contains_protected(child) {
                return Err(loss(&format!("{path}/History (protected stream order)")));
            }
        }
    }
    if source.name == "Group" && !group_order(source).eq(group_order(candidate)) {
        return Err(loss(&format!("{path}/Group or Entry (order)")));
    }
    let protected_string = source.name == "Value" && path.ends_with("/Entry/String/Value");
    let protected = protected_string && protected_flag(source)?;
    if protected_string && protected != protected_flag(candidate)? {
        return Err(loss(&format!("{path}/@Protected")));
    }
    // Only the known String/Value protected flag may be normalized. All
    // other attributes are compared exactly, including unknown attributes.
    for (name, value) in &source.attrs {
        if protected_string && name == "Protected" {
            continue;
        }
        if candidate.attrs.get(name) != Some(value) {
            return Err(loss(&format!("{path}/@{name}")));
        }
    }
    for name in candidate.attrs.keys() {
        if !(source.attrs.contains_key(name) || protected_string && name == "Protected") {
            return Err(loss(&format!("{path}/@{name}")));
        }
    }
    // Only the known protected payload is randomized. Its plaintext and
    // protection are checked independently by the full model equality.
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
    if context.strict {
        for key in candidate_children.keys() {
            if !source_children.contains_key(key) {
                return Err(loss(&format!("{path}/{}", key.0)));
            }
        }
    }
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
        strict: false,
    };
    compare(&source, &candidate, "/KeePassFile", &context, false, false)
}

// The baseline is the serializer's pre-patch XML, not the candidate. Keep
// both trees: applying the operations to the authenticated source ensures
// that even unknown source content survives unless explicitly deleted.
pub(super) struct PatchGuard {
    source: Node,
    expected: Node,
}

fn context(strict: bool) -> Context<'static> {
    Context {
        edit: None,
        uuid: None,
        strict,
    }
}

impl PatchGuard {
    pub(super) fn new(source: &[u8], baseline: &[u8], max_bytes: usize) -> Result<Self> {
        let source = parse(source, max_bytes)?;
        let expected = parse(baseline, max_bytes)?;
        // Validate duplicate map keys and protected stream ordering before
        // applying edits, including in subtrees that may later be deleted.
        compare(
            &source,
            &source,
            "/KeePassFile",
            &context(true),
            false,
            false,
        )?;
        Ok(Self { source, expected })
    }

    pub(super) fn apply(&mut self, op: &PatchOp, times: Option<&keepass::db::Times>) -> Result<()> {
        // The model operation has already succeeded. An absent XML target
        // now means the source or serializer cannot preserve its structure.
        let apply = |root: &mut Node| match apply_op(root, op, times) {
            Err(WriteError::MissingField) => Err(loss("Root/Group/Entry (patch target XML)")),
            result => result,
        };
        apply(&mut self.source)?;
        apply(&mut self.expected)
    }

    pub(super) fn verify(self, candidate: &[u8], max_bytes: usize) -> Result<()> {
        let candidate = parse(candidate, max_bytes)?;
        // T3 permits defaults absent from the source. Those defaults can
        // only come from the independent pre-patch serialization.
        compare(
            &self.source,
            &self.expected,
            "/KeePassFile",
            &context(false),
            false,
            false,
        )?;
        // Unlike the legacy comparison, every candidate child must be
        // accounted for by the expected tree. No wildcard for new entries.
        compare(
            &self.expected,
            &candidate,
            "/KeePassFile",
            &context(true),
            false,
            false,
        )
    }
}

fn live_container(node: &Node) -> bool {
    matches!(node.name.as_str(), "KeePassFile" | "Root" | "Group")
}

fn find_live<'a>(node: &'a mut Node, tag: &str, uuid: &str) -> Option<&'a mut Node> {
    if node.name == tag && child_text(node, "UUID") == Some(uuid) {
        return Some(node);
    }
    if !live_container(node) {
        return None;
    }
    node.children
        .iter_mut()
        .filter(|child| matches!(child.name.as_str(), "Root" | "Group" | "Entry"))
        .find_map(|child| find_live(child, tag, uuid))
}

fn remove_live(node: &mut Node, uuid: &str) -> bool {
    if !live_container(node) {
        return false;
    }
    if node.name == "Group" {
        if let Some(index) = node
            .children
            .iter()
            .position(|child| child.name == "Entry" && child_text(child, "UUID") == Some(uuid))
        {
            node.children.remove(index);
            return true;
        }
    }
    node.children
        .iter_mut()
        .filter(|child| matches!(child.name.as_str(), "Root" | "Group"))
        .any(|child| remove_live(child, uuid))
}

fn leaf(name: &str, text: impl Into<String>) -> Node {
    Node {
        name: name.into(),
        attrs: BTreeMap::new(),
        text: text.into(),
        children: Vec::new(),
    }
}

fn container(name: &str, children: Vec<Node>) -> Node {
    Node {
        children,
        ..leaf(name, "")
    }
}

// KDBX 4.x timestamps are little-endian seconds since 0001-01-01.
// Use the actual backend defaults captured at creation, not candidate data.
fn timestamp(unix_seconds: i64) -> String {
    base64_text(&(unix_seconds + 62_135_596_800).to_le_bytes())
}

fn entry_times(times: &keepass::db::Times) -> Node {
    let mut children = Vec::new();
    for (name, time) in [
        ("CreationTime", times.creation),
        ("LastModificationTime", times.last_modification),
        ("LastAccessTime", times.last_access),
        ("LocationChanged", times.location_changed),
    ] {
        if let Some(time) = time {
            children.push(leaf(name, timestamp(time.and_utc().timestamp())));
        }
    }
    children.push(leaf(
        "ExpiryTime",
        timestamp(times.expiry.and_utc().timestamp()),
    ));
    if let Some(expires) = times.expires {
        children.push(leaf("Expires", if expires { "True" } else { "False" }));
    }
    if let Some(count) = times.usage_count {
        children.push(leaf("UsageCount", count.to_string()));
    }
    container("Times", children)
}

fn new_entry(id: &[u8; 16], fields: &[(String, String, bool)], times: &keepass::db::Times) -> Node {
    let mut children = vec![
        leaf("UUID", uuid_text(id)),
        entry_times(times),
        container("History", Vec::new()),
        leaf("QualityCheck", "True"),
    ];
    for (name, value, protected) in fields {
        children.push(string_node(name, value, *protected));
    }
    container("Entry", children)
}

fn string_node(name: &str, value: &str, protected: bool) -> Node {
    let mut node = leaf("Value", if protected { "" } else { value });
    if protected {
        node.attrs.insert("Protected".into(), "True".into());
    }
    container("String", vec![leaf("Key", name), node])
}

fn set_text(entry: &mut Node, name: &str, value: &str) -> Result<()> {
    let mut fields = entry
        .children
        .iter_mut()
        .filter(|child| child.name == "String" && child_text(child, "Key") == Some(name));
    let field = fields.next().ok_or(WriteError::MissingField)?;
    if fields.next().is_some() {
        return Err(loss("Entry/String"));
    }
    let mut values = field
        .children
        .iter_mut()
        .filter(|child| child.name == "Value");
    let target = values.next().ok_or(WriteError::MissingField)?;
    if values.next().is_some() {
        return Err(loss("Entry/String/Value"));
    }
    if !protected_flag(target)? {
        target.text = value.into();
    }
    Ok(())
}

fn apply_op(root: &mut Node, op: &PatchOp, times: Option<&keepass::db::Times>) -> Result<()> {
    match op {
        PatchOp::UpdateField { entry, name, value } => {
            let entry =
                find_live(root, "Entry", &uuid_text(entry)).ok_or(WriteError::MissingField)?;
            set_text(entry, name, value)?;
        }
        PatchOp::SetField {
            entry,
            name,
            value,
            protected,
        } => {
            let entry =
                find_live(root, "Entry", &uuid_text(entry)).ok_or(WriteError::MissingField)?;
            let exists = entry.children.iter().any(|child| {
                child.name == "String" && child_text(child, "Key") == Some(name.as_str())
            });
            if exists {
                set_text(entry, name, value)?;
            } else {
                // The inner stream cipher reads an entry's strings before its
                // history: an addition must come before it too.
                let index = entry
                    .children
                    .iter()
                    .position(|child| child.name == "History")
                    .unwrap_or(entry.children.len());
                entry
                    .children
                    .insert(index, string_node(name, value, *protected));
            }
        }
        PatchOp::CreateEntry {
            group,
            entry,
            fields,
        } => {
            let parent =
                find_live(root, "Group", &uuid_text(group)).ok_or(WriteError::MissingField)?;
            let times = times.ok_or(WriteError::Verification)?;
            parent.children.push(new_entry(entry, fields, times));
        }
        PatchOp::DeleteEntry { entry } => {
            if !remove_live(root, &uuid_text(entry)) {
                return Err(WriteError::MissingField);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_history_before_current_strings_is_rejected() {
        let xml = br#"<KeePassFile><Root><Group><Entry><History><Entry><String><Key>Password</Key><Value Protected="True">AAAA</Value></String></Entry></History><String><Key>Password</Key><Value Protected="True">BBBB</Value></String></Entry></Group></Root></KeePassFile>"#;
        assert!(matches!(
            verify(xml, xml, None, 4096),
            Err(WriteError::XmlLoss(path)) if path.contains("protected stream order")
        ));
    }

    #[test]
    fn group_and_entry_relative_order_is_not_discarded() {
        let source = b"<KeePassFile><Root><Group><Entry/><Group/></Group></Root></KeePassFile>";
        let candidate = b"<KeePassFile><Root><Group><Group/><Entry/></Group></Root></KeePassFile>";
        assert!(matches!(
            verify(source, candidate, None, 4096),
            Err(WriteError::XmlLoss(path)) if path.contains("order")
        ));
    }

    #[test]
    fn patch_comparison_rejects_unexpected_children_attributes_and_history() -> Result<()> {
        let id = [1; 16];
        let uuid = uuid_text(&id);
        let source = format!(
            "<KeePassFile><Root><Group><Entry><UUID>{uuid}</UUID><String><Key>Title</Key><Value>old</Value></String><History><Entry><UUID>{uuid}</UUID><String><Key>Title</Key><Value>history</Value></String></Entry></History></Entry></Group></Root></KeePassFile>"
        );
        let updated = source.replace("<Value>old</Value>", "<Value>new</Value>");
        for candidate in [
            updated.clone(),
            updated.replace("</Entry></Group>", "<VendorExtra/></Entry></Group>"),
            updated.replace("<Value>new", "<Value VendorFlag=\"x\">new"),
            updated.replace("<Value>history", "<Value>changed"),
            updated.replace("<Value>new", "<Value Protected=\"True\">new"),
            updated.replace("</Group>", "<Entry/></Group>"),
            updated.replace("</Root>", "<VendorExtra/></Root>"),
        ] {
            let mut guard = PatchGuard::new(source.as_bytes(), source.as_bytes(), 4096)?;
            guard.apply(
                &PatchOp::UpdateField {
                    entry: id,
                    name: "Title".into(),
                    value: "new".into(),
                },
                None,
            )?;
            let result = guard.verify(candidate.as_bytes(), 4096);
            if candidate == updated {
                result?;
            } else {
                assert!(matches!(result, Err(WriteError::XmlLoss(_))));
            }
        }
        Ok(())
    }

    #[test]
    fn patch_missing_xml_target_is_loss_after_model_validation() -> Result<()> {
        let id = [1; 16];
        let uuid = uuid_text(&id);
        let baseline = format!(
            "<KeePassFile><Root><Group><Entry><UUID>{uuid}</UUID><String><Key>Title</Key><Value>old</Value></String></Entry></Group></Root></KeePassFile>"
        );
        let source = baseline.replace("<UUID>", "<UUID VendorFlag=\"x\">");
        let mut guard = PatchGuard::new(source.as_bytes(), baseline.as_bytes(), 4096)?;
        assert!(matches!(
            guard.apply(
                &PatchOp::UpdateField {
                    entry: id,
                    name: "Title".into(),
                    value: "new".into(),
                },
                None,
            ),
            Err(WriteError::XmlLoss(_))
        ));
        Ok(())
    }

    #[test]
    fn patch_creation_defaults_are_not_a_wildcard() -> Result<()> {
        let times = keepass::db::Times::new();
        let fields = vec![("Title".into(), "new".into(), false)];
        let expected = new_entry(&[3; 16], &fields, &times);
        let mut candidate = expected.clone();
        let strict = context(true);
        compare(
            &expected,
            &candidate,
            "/KeePassFile/Root/Group/Entry",
            &strict,
            false,
            false,
        )?;
        candidate.children.push(leaf("VendorExtra", ""));
        assert!(matches!(
            compare(
                &expected,
                &candidate,
                "/KeePassFile/Root/Group/Entry",
                &strict,
                false,
                false
            ),
            Err(WriteError::XmlLoss(_))
        ));
        let mut candidate = expected.clone();
        let times = candidate
            .children
            .iter_mut()
            .find(|n| n.name == "Times")
            .ok_or_else(syntax)?;
        times.children.push(leaf("VendorExtra", ""));
        assert!(matches!(
            compare(
                &expected,
                &candidate,
                "/KeePassFile/Root/Group/Entry",
                &strict,
                false,
                false
            ),
            Err(WriteError::XmlLoss(_))
        ));
        Ok(())
    }
}
