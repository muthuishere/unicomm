//! Protobuf descriptors to JSON Schema (proto3 JSON mapping), example requests and doc comments.
use prost_reflect::{FieldDescriptor, Kind, MessageDescriptor};
use serde_json::{json, Map, Value};

/// Leading comment of the element at `path` in `file`'s source info (empty when the descriptor set has no source info).
pub fn comment(file: &prost_types::FileDescriptorProto, path: &[i32]) -> Option<String> {
    let loc = file.source_code_info.as_ref()?.location.iter().find(|l| l.path == path)?;
    let c = loc.leading_comments.as_deref()?.trim();
    if c.is_empty() { None } else { Some(c.lines().map(|l| l.trim()).collect::<Vec<_>>().join(" ")) }
}
fn msg_comment(m: &MessageDescriptor) -> Option<String> { comment(m.parent_file_descriptor_proto(), m.path()) }
fn field_comment(f: &FieldDescriptor) -> Option<String> { comment(f.parent_message().parent_file_descriptor_proto(), f.path()) }
pub fn method_comment(m: &prost_reflect::MethodDescriptor) -> Option<String> { comment(m.parent_service().parent_file_descriptor_proto(), m.path()) }

fn wkt(name: &str) -> Option<Value> {
    Some(match name {
        "google.protobuf.Timestamp" => json!({"type": "string", "format": "date-time"}),
        "google.protobuf.Duration" => json!({"type": "string", "description": "seconds with an s suffix, e.g. 1.5s"}),
        "google.protobuf.FieldMask" => json!({"type": "string"}),
        "google.protobuf.Struct" => json!({"type": "object"}),
        "google.protobuf.Value" => json!({}),
        "google.protobuf.ListValue" => json!({"type": "array"}),
        "google.protobuf.Any" => json!({"type": "object", "properties": {"@type": {"type": "string"}}, "required": ["@type"]}),
        "google.protobuf.Empty" => json!({"type": "object", "properties": {}, "additionalProperties": false}),
        "google.protobuf.BoolValue" => json!({"type": "boolean"}),
        "google.protobuf.StringValue" => json!({"type": "string"}),
        "google.protobuf.BytesValue" => json!({"type": "string", "contentEncoding": "base64"}),
        "google.protobuf.Int32Value" | "google.protobuf.UInt32Value" => json!({"type": "integer"}),
        "google.protobuf.Int64Value" | "google.protobuf.UInt64Value" => json!({"type": ["integer", "string"]}),
        "google.protobuf.DoubleValue" | "google.protobuf.FloatValue" => json!({"type": "number"}),
        _ => return None,
    })
}

fn kind_schema(k: &Kind, defs: &mut Map<String, Value>) -> Value {
    match k {
        Kind::Double | Kind::Float => json!({"type": "number"}),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 | Kind::Uint32 | Kind::Fixed32 => json!({"type": "integer"}),
        Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 | Kind::Uint64 | Kind::Fixed64 => json!({"type": ["integer", "string"]}),
        Kind::Bool => json!({"type": "boolean"}),
        Kind::String => json!({"type": "string"}),
        Kind::Bytes => json!({"type": "string", "contentEncoding": "base64"}),
        Kind::Enum(e) => json!({"type": "string", "enum": e.values().map(|v| v.name().to_string()).collect::<Vec<_>>()}),
        Kind::Message(m) => {
            if let Some(w) = wkt(m.full_name()) { return w; }
            let key = m.full_name().to_string();
            if !defs.contains_key(&key) {
                defs.insert(key.clone(), Value::Null); // placeholder: breaks recursion
                let s = object_schema(m, defs);
                defs.insert(key.clone(), s);
            }
            json!({"$ref": format!("#/$defs/{key}")})
        }
    }
}

fn field_schema(f: &FieldDescriptor, defs: &mut Map<String, Value>) -> Value {
    let mut s = if f.is_map() {
        let Kind::Message(entry) = f.kind() else { return json!({"type": "object"}) };
        json!({"type": "object", "additionalProperties": kind_schema(&entry.map_entry_value_field().kind(), defs)})
    } else if f.is_list() {
        json!({"type": "array", "items": kind_schema(&f.kind(), defs)})
    } else { kind_schema(&f.kind(), defs) };
    if let Some(c) = field_comment(f) { if let Some(o) = s.as_object_mut() { if !o.contains_key("$ref") { o.insert("description".into(), c.into()); } else { s = json!({"allOf": [s], "description": c}); } } }
    s
}

fn object_schema(m: &MessageDescriptor, defs: &mut Map<String, Value>) -> Value {
    let mut props = Map::new();
    for f in m.fields() { props.insert(f.json_name().to_string(), field_schema(&f, defs)); }
    let mut o = json!({"type": "object", "properties": props});
    if let Some(c) = msg_comment(m) { o["description"] = c.into(); }
    o
}

/// JSON Schema (2020-12) for a request message: the object inline, nested messages under `$defs`.
pub fn message_schema(m: &MessageDescriptor) -> Value {
    if let Some(w) = wkt(m.full_name()) { if w.get("type") == Some(&json!("object")) { return w; } }
    let mut defs = Map::new();
    let mut s = object_schema(m, &mut defs);
    s["$schema"] = "https://json-schema.org/draft/2020-12/schema".into();
    if !defs.is_empty() { s["$defs"] = Value::Object(defs); }
    s
}

/// A filled-in example request (zero values, first enum value, one list element, depth-limited).
pub fn example(m: &MessageDescriptor) -> Value { ex_msg(m, 0) }
fn ex_msg(m: &MessageDescriptor, depth: usize) -> Value {
    if depth > 3 { return json!({}); }
    let mut o = Map::new();
    for f in m.fields() {
        let v = if f.is_map() {
            let Kind::Message(e) = f.kind() else { continue };
            json!({"key": ex_kind(&e.map_entry_value_field().kind(), depth + 1)})
        } else if f.is_list() { json!([ex_kind(&f.kind(), depth + 1)]) } else { ex_kind(&f.kind(), depth + 1) };
        o.insert(f.json_name().to_string(), v);
    }
    Value::Object(o)
}
fn ex_kind(k: &Kind, depth: usize) -> Value {
    match k {
        Kind::Double | Kind::Float => json!(0.0),
        Kind::Int32 | Kind::Sint32 | Kind::Sfixed32 | Kind::Uint32 | Kind::Fixed32 | Kind::Int64 | Kind::Sint64 | Kind::Sfixed64 | Kind::Uint64 | Kind::Fixed64 => json!(0),
        Kind::Bool => json!(false),
        Kind::String => json!("string"),
        Kind::Bytes => json!(""),
        Kind::Enum(e) => e.values().next().map(|v| json!(v.name())).unwrap_or(json!("")),
        Kind::Message(m) => match m.full_name() {
            "google.protobuf.Timestamp" => json!("2026-01-01T00:00:00Z"),
            "google.protobuf.Duration" => json!("1s"),
            n if wkt(n).is_some() => json!({}),
            _ => ex_msg(m, depth),
        },
    }
}
