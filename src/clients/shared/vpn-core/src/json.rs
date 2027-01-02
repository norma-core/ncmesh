//! Minimal zero-dependency RFC 8259 JSON serializer for FFI snapshot payloads.

use std::fmt::Write as _;

/// Append-only UTF-8 JSON buffer with strict escaping and finite float handling.
pub(crate) struct JsonWriter {
    buf: String,
}

impl JsonWriter {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            buf: String::with_capacity(cap),
        }
    }

    pub(crate) fn finish(self) -> String {
        self.buf
    }

    pub(crate) fn begin_object(&mut self) {
        self.buf.push('{');
    }

    pub(crate) fn end_object(&mut self) {
        self.buf.push('}');
    }

    pub(crate) fn begin_array(&mut self) {
        self.buf.push('[');
    }

    pub(crate) fn end_array(&mut self) {
        self.buf.push(']');
    }

    pub(crate) fn comma(&mut self) {
        self.buf.push(',');
    }

    pub(crate) fn key(&mut self, name: &str) {
        self.str_val(name);
        self.buf.push(':');
    }

    pub(crate) fn field_str(&mut self, name: &str, value: &str, first: bool) {
        if !first {
            self.comma();
        }
        self.key(name);
        self.str_val(value);
    }

    pub(crate) fn field_opt_str(&mut self, name: &str, value: Option<&str>, first: bool) {
        if !first {
            self.comma();
        }
        self.key(name);
        match value {
            Some(s) => self.str_val(s),
            None => self.null_val(),
        }
    }

    pub(crate) fn field_bool(&mut self, name: &str, value: bool, first: bool) {
        if !first {
            self.comma();
        }
        self.key(name);
        self.buf.push_str(if value { "true" } else { "false" });
    }

    pub(crate) fn field_u64(&mut self, name: &str, value: u64, first: bool) {
        if !first {
            self.comma();
        }
        self.key(name);
        let _ = write!(self.buf, "{value}");
    }

    pub(crate) fn field_opt_u64(&mut self, name: &str, value: Option<u64>, first: bool) {
        if !first {
            self.comma();
        }
        self.key(name);
        match value {
            Some(v) => {
                let _ = write!(self.buf, "{v}");
            }
            None => self.null_val(),
        }
    }

    pub(crate) fn field_f64(&mut self, name: &str, value: f64, first: bool) {
        if !first {
            self.comma();
        }
        self.key(name);
        self.f64_val(value);
    }

    pub(crate) fn field_opt_f64(&mut self, name: &str, value: Option<f64>, first: bool) {
        if !first {
            self.comma();
        }
        self.key(name);
        match value {
            Some(v) if v.is_finite() => self.f64_val(v),
            _ => self.null_val(),
        }
    }

    pub(crate) fn null_val(&mut self) {
        self.buf.push_str("null");
    }

    pub(crate) fn f64_val(&mut self, value: f64) {
        if value.is_finite() {
            // Round to 2 decimal places for compact deterministic telemetry JSON.
            let rounded = (value * 100.0).round() / 100.0;
            let normalized = if rounded == 0.0 { 0.0 } else { rounded };
            let _ = write!(self.buf, "{normalized}");
        } else {
            self.buf.push_str("0.0");
        }
    }

    pub(crate) fn str_val(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\x08' => self.buf.push_str("\\b"),
                '\x0c' => self.buf.push_str("\\f"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }
}
