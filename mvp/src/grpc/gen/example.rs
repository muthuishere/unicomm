//! Example JSON (proto3 JSON) for a message descriptor: deterministic, always accepted by DynamicMessage::deserialize.
use prost_reflect::{Kind, MessageDescriptor, FieldDescriptor};
use serde_json::{json, Map, Value};

const MAX_DEPTH: usize = 4;

/// skeleton (fill = false): every scalar field with a typed placeholder, nested messages as {}.
/// fill = true: nested messages, one repeated element, one map entry, one member per oneof, name-aware sample values.
pub fn example(m: &MessageDescriptor, fill: bool) -> Value { msg(m, fill, 0, &mut vec![]) }

fn msg(m: &MessageDescriptor, fill: bool, depth: usize, stack: &mut Vec<String>) -> Value {
    if let Some(v) = wkt(m.full_name()) { return v; }
    let mut o = Map::new();
    if depth > MAX_DEPTH || stack.iter().filter(|s| *s == m.full_name()).count() > 1 { return Value::Object(o); }
    stack.push(m.full_name().to_string());
    let mut seen_oneof = std::collections::BTreeSet::new();
    for f in m.fields() {
        if let Some(oo) = f.containing_oneof() { if !oo.is_synthetic() { if !seen_oneof.insert(oo.name().to_string()) { continue; } } }
        if !fill && !f.is_map() && !f.is_list() { if let Kind::Message(x) = f.kind() { o.insert(f.json_name().to_string(), wkt(x.full_name()).unwrap_or_else(|| json!({}))); continue; } }
        let v = field(&f, fill, depth, stack);
        if let Some(v) = v { o.insert(f.json_name().to_string(), v); }
    }
    stack.pop();
    Value::Object(o)
}

fn field(f: &FieldDescriptor, fill: bool, depth: usize, stack: &mut Vec<String>) -> Option<Value> {
    if f.is_map() {
        let Kind::Message(e) = f.kind() else { return None };
        if !fill { return Some(json!({})); }
        let k = match e.map_entry_key_field().kind() { Kind::Bool => "true".to_string(), Kind::String => "key".to_string(), _ => "1".to_string() };
        let v = single(&e.map_entry_value_field(), fill, depth + 1, stack)?;
        return Some(json!({ k: v }));
    }
    if f.is_list() { return Some(if fill { Value::Array(single(f, fill, depth + 1, stack).into_iter().collect()) } else { json!([]) }); }
    single(f, fill, depth + 1, stack)
}

fn single(f: &FieldDescriptor, fill: bool, depth: usize, stack: &mut Vec<String>) -> Option<Value> {
    Some(match f.kind() {
        Kind::Message(m) => { if depth > MAX_DEPTH || stack.iter().filter(|s| *s == m.full_name()).count() > 1 { return None; } msg(&m, fill, depth, stack) }
        Kind::Enum(e) => { let v = e.values().find(|v| v.number() != 0).or_else(|| e.values().next())?; json!(v.name()) }
        k => scalar(&k, f.name(), fill),
    })
}

fn scalar(k: &Kind, name: &str, fill: bool) -> Value {
    let n = name.to_ascii_lowercase();
    match k {
        Kind::String => if !fill { json!("string") } else if n.contains("email") { json!("user@example.com") } else if n.contains("url") || n.contains("uri") || n.contains("link") { json!("https://example.com") }
            else if n.contains("phone") { json!("+15555550100") } else if n == "id" || n.ends_with("_id") || n.ends_with("id") && n.len() > 2 { json!("id-123") } else if n.contains("name") { json!("example") } else if n.contains("date") || n.contains("time") { json!("2025-01-01T00:00:00Z") } else { json!(format!("example {name}")) },
        Kind::Bool => json!(fill),
        Kind::Bytes => json!("ZXhhbXBsZQ=="),
        Kind::Double | Kind::Float => json!(if fill { 1.5 } else { 0.0 }),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 | Kind::Uint32 | Kind::Fixed32 => json!(if fill { 1 } else { 0 }),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 | Kind::Uint64 | Kind::Fixed64 => json!(if fill { "1" } else { "0" }),
        _ => Value::Null,
    }
}

fn wkt(n: &str) -> Option<Value> {
    Some(match n {
        "google.protobuf.Timestamp" => json!("2025-01-01T00:00:00Z"), "google.protobuf.Duration" => json!("1s"), "google.protobuf.Empty" => json!({}),
        "google.protobuf.Struct" => json!({}), "google.protobuf.Value" => json!("example"), "google.protobuf.ListValue" => json!([]),
        "google.protobuf.Any" => json!({"@type": "type.googleapis.com/google.protobuf.Empty"}), "google.protobuf.FieldMask" => json!("name"),
        "google.protobuf.StringValue" => json!("example"), "google.protobuf.BytesValue" => json!("ZXhhbXBsZQ=="), "google.protobuf.BoolValue" => json!(true),
        "google.protobuf.Int32Value" | "google.protobuf.UInt32Value" | "google.protobuf.DoubleValue" | "google.protobuf.FloatValue" => json!(1),
        "google.protobuf.Int64Value" | "google.protobuf.UInt64Value" => json!("1"),
        _ => return None,
    })
}

/// Round-trips an example through DynamicMessage to prove it is valid.
pub fn validate(m: &MessageDescriptor, v: &Value) -> anyhow::Result<()> {
    prost_reflect::DynamicMessage::deserialize(m.clone(), v.clone()).map(|_| ()).map_err(|e| anyhow::anyhow!("example for {} is invalid: {e}", m.full_name()))
}
