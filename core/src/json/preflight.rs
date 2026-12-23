//! Reject expanded array work before allocating typed collections. The second
//! pass enforces the exact struct fields, canonical scalar encodings and types.
use crate::{query::Budget, Result};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::fmt;
pub(super) fn check(data: &[u8]) -> Result<()> {
    let mut d = serde_json::Deserializer::from_slice(data);
    Field {
        budget: &mut Budget::default(),
        name: "",
        parent: "",
    }
    .deserialize(&mut d)
    .map_err(|_| "invalid JSON shape or budget")?;
    d.end().map_err(|_| "trailing JSON")
}
struct Field<'a> {
    budget: &'a mut Budget,
    name: &'a str,
    parent: &'a str,
}
impl<'de> DeserializeSeed<'de> for Field<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Field<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("authentication field")
    }
    fn visit_str<E: Error>(self, v: &str) -> std::result::Result<(), E> {
        if matches!(
            self.name,
            "label"
                | "steps[]"
                | "reference"
                | "cells[]"
                | "cell"
                | "metadata"
                | "proof"
                | "metadata_proof"
        ) {
            let n = v.len() / 4 * 3
                - usize::from(v.len() >= 4 && v.ends_with('='))
                - usize::from(v.len() >= 4 && v.ends_with("=="));
            self.budget.reserve(0, n).map_err(E::custom)?
        }
        Ok(())
    }
    fn visit_bool<E: Error>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: Error>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: Error>(self, _: u64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<(), M::Error> {
        while let Some(key) = map.next_key::<String>()? {
            map.next_value_seed(Field {
                budget: self.budget,
                name: &key,
                parent: self.name,
            })?;
        }
        Ok(())
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> std::result::Result<(), S::Error> {
        let (max, cost, nodes) = match self.name {
            "steps" => (256, 24, 0),
            "results" => (256, 128, 0),
            "segments" => (65536, 128, 0),
            "candidates" => (4096, 24, 0),
            "changes" | "entries" => (1 << 20, 24, 0),
            "cells" => (4096, 24, 0),
            "nodes" if self.parent == "proof" => (256, 0, 1),
            "nodes" => (crate::MAX_BYTES / 48, 48, 0),
            _ => return Err(S::Error::custom("unexpected array")),
        };
        let item = format!("{}[]", self.name);
        let mut count = 0;
        while seq
            .next_element_seed(Field {
                budget: self.budget,
                name: &item,
                parent: self.name,
            })?
            .is_some()
        {
            count += 1;
            if count > max {
                return Err(S::Error::custom("array limit"));
            }
            self.budget.reserve(nodes, cost).map_err(S::Error::custom)?;
        }
        Ok(())
    }
}
