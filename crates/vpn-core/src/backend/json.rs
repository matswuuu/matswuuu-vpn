//! Small accessors for the JSON configs of xray and sing-box.

use serde_json::{json, Map, Value};
use vpn_i18n::tr;

use crate::error::{config_err, BackendError};

/// The string at JSON pointer `pointer`.
pub(crate) fn str_at<'a>(v: &'a Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(Value::as_str)
}

/// The strings of the array at `pointer`, or the string there as a list of one (sing-box
/// accepts both for many list fields).
pub(crate) fn strings_at(v: &Value, pointer: &str) -> Vec<String> {
    match v.pointer(pointer) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether `v` has the string `s` at `key`.
pub(crate) fn has_str(v: &Value, key: &str, s: &str) -> bool {
    v.get(key).and_then(Value::as_str) == Some(s)
}

/// The array at `obj[key]`, created if missing.
pub(crate) fn array_mut<'a>(
    obj: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Vec<Value>, BackendError> {
    obj.entry(key)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| config_err(tr!("config {key} must be an array")))
}

/// The object at `obj[key]`, created if missing.
pub(crate) fn object_mut<'a>(
    obj: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>, BackendError> {
    obj.entry(key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| config_err(tr!("config {key} must be an object")))
}

/// A string or number as text, and `""` for nothing (a missing or null value).
pub(crate) fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessors() {
        let v = json!({ "a": { "b": "x" }, "list": ["p", 1, "q"], "one": "s" });
        assert_eq!(str_at(&v, "/a/b"), Some("x"));
        assert_eq!(strings_at(&v, "/list"), ["p", "q"]);
        assert_eq!(strings_at(&v, "/one"), ["s"]);
        assert!(strings_at(&v, "/missing").is_empty());
        assert!(has_str(&v, "one", "s"));

        let mut root = Map::new();
        array_mut(&mut root, "rules").unwrap().push(json!(1));
        object_mut(&mut root, "route").unwrap();
        assert_eq!(
            Value::Object(root.clone()),
            json!({ "rules": [1], "route": {} })
        );
        assert!(object_mut(&mut root, "rules").is_err());
        assert!(array_mut(&mut root, "route").is_err());
    }
}
