//! FileDescriptorProto -> readable .proto text (with comments from source info and google.api.http options).
use super::{HttpRuleX, camel};
use prost_types::{DescriptorProto, EnumDescriptorProto, FieldDescriptorProto, FileDescriptorProto};
use std::collections::BTreeMap;
use std::fmt::Write;

pub type HttpLookup<'a> = &'a dyn Fn(&str, &str) -> Option<HttpRuleX>;

pub struct Printer<'a> { f: &'a FileDescriptorProto, comments: BTreeMap<Vec<i32>, String>, http: HttpLookup<'a>, out: String }

pub fn print_file(f: &FileDescriptorProto, http: HttpLookup) -> String {
    let mut comments = BTreeMap::new();
    if let Some(si) = &f.source_code_info { for l in &si.location { if let Some(c) = &l.leading_comments { comments.insert(l.path.clone(), c.clone()); } } }
    let mut p = Printer { f, comments, http, out: String::new() };
    p.file();
    p.out
}

fn scalar(t: i32) -> Option<&'static str> {
    Some(match t { 1 => "double", 2 => "float", 3 => "int64", 4 => "uint64", 5 => "int32", 6 => "fixed64", 7 => "fixed32", 8 => "bool", 9 => "string", 12 => "bytes", 13 => "uint32", 15 => "sfixed32", 16 => "sfixed64", 17 => "sint32", 18 => "sint64", _ => return None })
}
fn q(s: &str) -> String { format!("{:?}", s) }

impl Printer<'_> {
    fn comment(&mut self, path: &[i32], ind: &str) {
        if let Some(c) = self.comments.get(path) { for l in c.trim_end_matches('\n').lines() { let _ = writeln!(self.out, "{ind}//{}", if l.is_empty() { String::new() } else { l.to_string() }); } }
    }
    fn tname(&self, n: &str) -> String {
        let n = n.trim_start_matches('.');
        let pkg = self.f.package();
        if !pkg.is_empty() { if let Some(r) = n.strip_prefix(pkg).and_then(|r| r.strip_prefix('.')) { return r.to_string(); } }
        n.to_string()
    }
    fn file(&mut self) {
        let f = self.f;
        let _ = writeln!(self.out, "syntax = \"proto3\";\n");
        if !f.package().is_empty() { let _ = writeln!(self.out, "package {};\n", f.package()); }
        for d in &f.dependency { let _ = writeln!(self.out, "import {};", q(d)); }
        if !f.dependency.is_empty() { self.out.push('\n'); }
        for (i, s) in f.service.iter().enumerate() { self.service(i, s); }
        for (i, m) in f.message_type.iter().enumerate() { self.message(&[4, i as i32], m, ""); }
        for (i, e) in f.enum_type.iter().enumerate() { self.enm(&[5, i as i32], e, ""); }
        while self.out.ends_with("\n\n") { self.out.pop(); }
    }
    fn service(&mut self, i: usize, s: &prost_types::ServiceDescriptorProto) {
        let path = [6, i as i32];
        self.comment(&path, "");
        let _ = writeln!(self.out, "service {} {{", s.name());
        for (k, m) in s.method.iter().enumerate() {
            self.comment(&[6, i as i32, 2, k as i32], "  ");
            let (a, b) = (if m.client_streaming() { "stream " } else { "" }, if m.server_streaming() { "stream " } else { "" });
            let head = format!("  rpc {}({}{}) returns ({}{})", m.name(), a, self.tname(m.input_type()), b, self.tname(m.output_type()));
            match (self.http)(s.name(), m.name()) {
                Some(h) => {
                    let _ = writeln!(self.out, "{head} {{\n    option (google.api.http) = {{");
                    if let Some((v, p)) = h.verb_path() { let _ = writeln!(self.out, "      {}: {}", v.to_lowercase(), q(p)); }
                    if let Some(b) = &h.body { let _ = writeln!(self.out, "      body: {}", q(b)); }
                    let _ = writeln!(self.out, "    }};\n  }}");
                }
                None => { let _ = writeln!(self.out, "{head};"); }
            }
        }
        let _ = writeln!(self.out, "}}\n");
    }
    fn enm(&mut self, path: &[i32], e: &EnumDescriptorProto, ind: &str) {
        self.comment(path, ind);
        let _ = writeln!(self.out, "{ind}enum {} {{", e.name());
        for (i, v) in e.value.iter().enumerate() {
            let mut p = path.to_vec(); p.extend([2, i as i32]);
            self.comment(&p, &format!("{ind}  "));
            let _ = writeln!(self.out, "{ind}  {} = {};", v.name(), v.number());
        }
        let _ = writeln!(self.out, "{ind}}}\n");
    }
    fn field_ty(&self, f: &FieldDescriptorProto) -> String {
        match f.r#type() { prost_types::field_descriptor_proto::Type::Message | prost_types::field_descriptor_proto::Type::Enum | prost_types::field_descriptor_proto::Type::Group => self.tname(f.type_name()), t => scalar(t as i32).unwrap_or("bytes").to_string() }
    }
    fn field(&mut self, path: &[i32], m: &DescriptorProto, f: &FieldDescriptorProto, ind: &str) {
        self.comment(path, ind);
        let opt = if f.json_name() != camel(f.name()) { format!(" [json_name = {}]", q(f.json_name())) } else { String::new() };
        let entry = f.type_name().rsplit('.').next().and_then(|n| m.nested_type.iter().find(|x| x.name() == n && x.options.as_ref().map(|o| o.map_entry()).unwrap_or(false)));
        let ty = if let (true, Some(e)) = (f.label() == prost_types::field_descriptor_proto::Label::Repeated, entry) {
            format!("map<{}, {}>", self.field_ty(&e.field[0]), self.field_ty(&e.field[1]))
        } else {
            let label = if f.label() == prost_types::field_descriptor_proto::Label::Repeated { "repeated " } else if f.proto3_optional() { "optional " } else { "" };
            format!("{label}{}", self.field_ty(f))
        };
        let _ = writeln!(self.out, "{ind}{ty} {} = {}{opt};", f.name(), f.number());
    }
    fn message(&mut self, path: &[i32], m: &DescriptorProto, ind: &str) {
        self.comment(path, ind);
        let _ = writeln!(self.out, "{ind}message {} {{", m.name());
        let inner = format!("{ind}  ");
        let synth: Vec<bool> = m.oneof_decl.iter().enumerate().map(|(i, _)| m.field.iter().any(|f| f.proto3_optional() && f.oneof_index == Some(i as i32))).collect();
        for (i, e) in m.enum_type.iter().enumerate() { let mut p = path.to_vec(); p.extend([4, i as i32]); self.enm(&p, e, &inner); }
        for (i, n) in m.nested_type.iter().enumerate() { if n.options.as_ref().map(|o| o.map_entry()).unwrap_or(false) { continue; } let mut p = path.to_vec(); p.extend([3, i as i32]); self.message(&p, n, &inner); }
        for (fi, f) in m.field.iter().enumerate() {
            let mut p = path.to_vec(); p.extend([2, fi as i32]);
            if f.oneof_index.is_some() && !f.proto3_optional() { continue; }
            self.field(&p, m, f, &inner);
        }
        for (oi, o) in m.oneof_decl.iter().enumerate() {
            if synth[oi] { continue; }
            let _ = writeln!(self.out, "{inner}oneof {} {{", o.name());
            for (fi, f) in m.field.iter().enumerate().filter(|(_, f)| f.oneof_index == Some(oi as i32)) {
                let mut p = path.to_vec(); p.extend([2, fi as i32]);
                self.field(&p, m, f, &format!("{inner}  "));
            }
            let _ = writeln!(self.out, "{inner}}}");
        }
        let _ = writeln!(self.out, "{ind}}}\n");
    }
}
