//! Just enough XML for EC2's answers: elements and their text. Attributes, namespaces and
//! mixed content don't matter there and are dropped.

/// An element: its name (without a namespace prefix), its text and its child elements.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Element {
    pub(super) name: String,
    pub(super) text: String,
    pub(super) children: Vec<Self>,
}

impl Element {
    pub(super) fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|c| c.name == name)
    }

    /// The element at `path`, child names separated by `/`.
    pub(super) fn at(&self, path: &str) -> Option<&Self> {
        path.split('/').try_fold(self, |e, name| e.child(name))
    }

    /// The trimmed text of the element at `path`, if it has any.
    pub(super) fn text_at(&self, path: &str) -> Option<&str> {
        self.at(path)
            .map(|e| e.text.trim())
            .filter(|t| !t.is_empty())
    }

    /// The `<item>`s of the list at `path` (`<instancesSet><item>...</item></instancesSet>`).
    pub(super) fn items<'a>(&'a self, path: &str) -> impl Iterator<Item = &'a Self> {
        self.at(path)
            .into_iter()
            .flat_map(|list| list.children.iter().filter(|c| c.name == "item"))
    }
}

/// The document element of `xml`; `None` if it isn't well-formed enough to tell. (No `>` in
/// attribute values: EC2 sends none.)
pub(super) fn parse(xml: &str) -> Option<Element> {
    let mut document = Element::default();
    let mut open: Vec<Element> = Vec::new();
    let mut rest = xml;
    while let Some((text, markup)) = rest.split_once('<') {
        if let Some(top) = open.last_mut() {
            top.text.push_str(&unescape(text)?);
        }
        if let Some(r) = markup.strip_prefix("![CDATA[") {
            let (data, after) = r.split_once("]]>")?;
            if let Some(top) = open.last_mut() {
                top.text.push_str(data);
            }
            rest = after;
        } else if let Some(r) = markup.strip_prefix('?') {
            rest = r.split_once("?>")?.1;
        } else if let Some(r) = markup.strip_prefix("!--") {
            rest = r.split_once("-->")?.1;
        } else if let Some(r) = markup.strip_prefix('!') {
            rest = r.split_once('>')?.1;
        } else if let Some(r) = markup.strip_prefix('/') {
            let (name, after) = r.split_once('>')?;
            let element = open.pop()?;
            if element.name != local(name.trim()) {
                return None;
            }
            open.last_mut()
                .unwrap_or(&mut document)
                .children
                .push(element);
            rest = after;
        } else {
            let (tag, after) = markup.split_once('>')?;
            let (tag, closed) = match tag.strip_suffix('/') {
                Some(t) => (t, true),
                None => (tag, false),
            };
            let name = local(tag.split(char::is_whitespace).next().unwrap_or_default());
            if name.is_empty() {
                return None;
            }
            let element = Element {
                name: name.to_string(),
                ..Element::default()
            };
            if closed {
                open.last_mut()
                    .unwrap_or(&mut document)
                    .children
                    .push(element);
            } else {
                open.push(element);
            }
            rest = after;
        }
    }
    if !open.is_empty() {
        return None;
    }
    document.children.into_iter().next()
}

/// `name` without its namespace prefix.
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// `s` with its character and entity references replaced.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some((text, reference)) = rest.split_once('&') {
        out.push_str(text);
        let (entity, after) = reference.split_once(';')?;
        let c = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = entity.strip_prefix('#')?;
                let code = match code.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => code.parse().ok()?,
                };
                char::from_u32(code)?
            }
        };
        out.push(c);
        rest = after;
    }
    out.push_str(rest);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ec2_answers() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
    <requestId>abc</requestId>
    <reservationSet>
        <item>
            <instancesSet>
                <item>
                    <instanceId>i-1</instanceId>
                    <instanceState><code>16</code><name>running</name></instanceState>
                    <tagSet><item><key>Name</key><value>a &amp; b &lt;&#x41;&#66;&gt;</value></item></tagSet>
                    <empty/>
                    <groupName attr="x" />
                </item>
            </instancesSet>
        </item>
    </reservationSet>
</DescribeInstancesResponse>"#;
        let doc = parse(xml).unwrap();
        assert_eq!(doc.name, "DescribeInstancesResponse");
        assert_eq!(doc.text_at("requestId"), Some("abc"));
        let instances: Vec<&Element> = doc
            .items("reservationSet")
            .flat_map(|r| r.items("instancesSet"))
            .collect();
        assert_eq!(instances.len(), 1);
        let i = instances[0];
        assert_eq!(i.text_at("instanceId"), Some("i-1"));
        assert_eq!(i.text_at("instanceState/name"), Some("running"));
        assert_eq!(i.text_at("empty"), None);
        assert!(i.child("groupName").is_some());
        let tag = i.items("tagSet").next().unwrap();
        assert_eq!(tag.text_at("value"), Some("a & b <AB>"));
        assert_eq!(doc.items("nothing").count(), 0);
    }

    #[test]
    fn refuses_broken_xml() {
        for bad in [
            "<a><b></a>",
            "<a>",
            "<a>&nope;</a>",
            "<a></a",
            "text only",
            "<a",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(parse("<x:a><![CDATA[<b>]]></x:a>").unwrap().text, "<b>");
    }
}
