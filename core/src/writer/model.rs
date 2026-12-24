//! One wire format for typed exports and sparse host input. A decoded KZG
//! vector needs storage only for the slots that were not JSON null.
use super::*;
use serde::de::{SeqAccess, Visitor};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Vector<C> {
    #[serde(with = "binary")]
    pub reference: Vec<u8>,
    pub cells: C,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Candidate<C> {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub previous: String,
    pub profile: String,
    pub root: String,
    pub state: State,
    pub nodes: Vec<Vector<C>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch<C> {
    pub profile: String,
    pub transaction_id: String,
    pub base: String,
    pub root: String,
    pub candidates: Vec<Candidate<C>>,
}

pub trait CellSequence: Serialize {
    fn width(&self) -> usize;
    fn slots(&self) -> impl Iterator<Item = Option<&Bytes>>;
}

impl CellSequence for Vec<Option<Bytes>> {
    fn width(&self) -> usize {
        self.len()
    }
    fn slots(&self) -> impl Iterator<Item = Option<&Bytes>> {
        self.iter().map(Option::as_ref)
    }
}

#[derive(Default)]
pub(crate) struct SparseCells {
    width: usize,
    values: Vec<(usize, Bytes)>,
}

impl CellSequence for SparseCells {
    fn width(&self) -> usize {
        self.width
    }
    fn slots(&self) -> impl Iterator<Item = Option<&Bytes>> {
        let mut values = self.values.iter().peekable();
        (0..self.width).map(move |i| {
            values
                .next_if(|(slot, _)| *slot == i)
                .map(|(_, value)| value)
        })
    }
}

impl Serialize for SparseCells {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        // Reproduce the normalized dense sequence for the Go batch digest,
        // including explicit empty byte strings, in the original slot order.
        s.collect_seq(self.slots())
    }
}

impl<'de> Deserialize<'de> for SparseCells {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct CellsVisitor;
        impl<'de> Visitor<'de> for CellsVisitor {
            type Value = SparseCells;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a vector of nullable cells")
            }
            fn visit_seq<S: SeqAccess<'de>>(
                self,
                mut seq: S,
            ) -> std::result::Result<Self::Value, S::Error> {
                let mut cells = SparseCells::default();
                while let Some(value) = seq.next_element::<Option<Bytes>>()? {
                    if let Some(bytes) = value {
                        cells.values.push((cells.width, bytes));
                    }
                    cells.width += 1;
                }
                Ok(cells)
            }
        }
        d.deserialize_seq(CellsVisitor)
    }
}
