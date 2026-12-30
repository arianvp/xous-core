//! CBOR helpers over ciborium's `Value`.

use ciborium::Value;

pub fn int(value: i64) -> Value {
    Value::Integer(value.into())
}

pub fn map(entries: Vec<(Value, Value)>) -> Value {
    Value::Map(entries)
}

pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("writing to a Vec does not fail");
    out
}

/// The value of the integer key `key` of the map `value`.
pub fn get(value: &Value, key: i64) -> Option<&Value> {
    value.as_map()?.iter().find(|(k, _)| k.as_integer().map(i128::from) == Some(key.into())).map(|(_, v)| v)
}

pub fn get_text(value: &Value, key: i64) -> Option<&str> {
    get(value, key)?.as_text()
}
