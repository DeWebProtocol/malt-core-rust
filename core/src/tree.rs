//! Immutable authenticated vectors, with caller-owned storage.
use crate::{
    commitment::Cells,
    json::{binary, decimal},
    *,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

mod edit;
pub use edit::{append, apply, set_payload, truncate};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(with = "binary")]
    pub label: Vec<u8>,
    pub target: Cid,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub descriptor: Descriptor,
    pub entries: Vec<Entry>,
    pub payload_cid: Option<Cid>,
    // Go's normalized batch digest distinguishes absent/null entries from [].
    pub(crate) null_entries: bool,
}
impl Serialize for State {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = s.serialize_struct("State", 3)?;
        out.serialize_field("descriptor", &self.descriptor)?;
        out.serialize_field(
            "entries",
            &(!self.null_entries || !self.entries.is_empty()).then_some(&self.entries),
        )?;
        out.serialize_field("payload_cid", &self.payload_cid)?;
        out.end()
    }
}
impl<'de> Deserialize<'de> for State {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            descriptor: Descriptor,
            entries: Option<Vec<Entry>>,
            payload_cid: Option<Cid>,
        }
        let raw = Raw::deserialize(d)?;
        Ok(Self {
            descriptor: raw.descriptor,
            null_entries: raw.entries.is_none(),
            entries: raw.entries.unwrap_or_default(),
            payload_cid: raw.payload_cid,
        })
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    #[serde(with = "decimal")]
    pub count: u64,
    pub payload_cid: Option<Cid>,
}
impl Metadata {
    pub fn cell(&self) -> Vec<u8> {
        let mut data = vec![4];
        data.extend(self.count.to_be_bytes());
        if let Some(cid) = &self.payload_cid {
            data.extend(cid.bytes())
        }
        data
    }
    pub fn parse(cell: &[u8]) -> Result<Self> {
        require(cell.len() >= 9 && cell[0] == 4, "invalid List metadata")?;
        Ok(Self {
            count: u64::from_be_bytes(cell[1..9].try_into().unwrap()),
            payload_cid: if cell.len() == 9 {
                None
            } else {
                Some(Cid::from_bytes(&cell[9..])?)
            },
        })
    }
}
pub fn leaf(layout: Layout, label: &[u8], cid: &Cid) -> Vec<u8> {
    let mut v = match layout {
        Layout::Map => {
            let mut v = vec![1];
            uint(&mut v, label.len() as u64);
            v.extend(label);
            v
        }
        Layout::List => vec![3],
    };
    v.extend(cid.bytes());
    v
}
pub(crate) fn parse_map(cell: &[u8]) -> Result<(&[u8], Cid)> {
    let mut data = cell.strip_prefix(&[1]).ok_or("expected Map leaf")?;
    let n = usize::try_from(read_uint(&mut data)?).map_err(|_| "oversized Map label")?;
    require(n > 0 && n < data.len(), "invalid Map label")?;
    Ok((&data[..n], Cid::from_bytes(&data[n..])?))
}
impl NodeRef {
    pub(crate) fn child(&self, cell: &[u8]) -> Result<Self> {
        require(
            cell.len() == 1 + self.profile.width() && cell[0] == 2,
            "invalid child reference",
        )?;
        Ok(Self {
            commitment: cell[1..].to_vec(),
            ..*self
        })
    }
    pub fn validate(&self, cells: &Cells) -> Result<()> {
        check_cells(self, cells, &mut MAX_BYTES.clone())?;
        require(
            self.profile.commit(cells)? == self.commitment,
            "incorrect vector commitment",
        )
    }
}
pub(crate) fn check_cells(r: &NodeRef, cells: &Cells, budget: &mut usize) -> Result<()> {
    require(cells.len() == r.profile.slots(), "invalid vector width")?;
    check_vector(r, cells.iter(), budget)
}
pub(crate) fn check_vector<'a>(
    r: &NodeRef,
    cells: impl Iterator<Item = &'a Vec<u8>>,
    budget: &mut usize,
) -> Result<()> {
    *budget = budget
        .checked_sub(24 * r.profile.slots())
        .ok_or("node budget")?;
    for (slot, c) in cells.enumerate() {
        *budget = budget.checked_sub(c.len()).ok_or("node budget")?;
        match c.first() {
            None => (),
            Some(1) if r.layout == Layout::Map => {
                parse_map(c)?;
            }
            Some(2) => {
                r.child(c)?;
            }
            Some(3) if r.layout == Layout::List => {
                Cid::from_bytes(&c[1..])?;
            }
            Some(4) if r.layout == Layout::List && slot == 0 => {
                Metadata::parse(c)?;
            }
            _ => return Err("invalid node cell"),
        }
    }
    Ok(())
}
pub trait Lookup {
    fn get_node(&self, key: &NodeRef) -> Result<Arc<Cells>>;
}
pub trait Updater {
    fn put_node(&mut self, key: NodeRef, cells: Arc<Cells>) -> Result<()>;
}
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Nodes(pub HashMap<NodeRef, Arc<Cells>>);
impl Lookup for Nodes {
    fn get_node(&self, key: &NodeRef) -> Result<Arc<Cells>> {
        self.0
            .get(key)
            .cloned()
            .ok_or("missing authentication node")
    }
}
impl Updater for Nodes {
    fn put_node(&mut self, key: NodeRef, cells: Arc<Cells>) -> Result<()> {
        if let Some(old) = self.0.get(&key) {
            return require(*old == cells, "conflicting materialization");
        }
        self.0.insert(key, cells);
        Ok(())
    }
}

pub(crate) fn height(count: u64, p: Profile) -> usize {
    let mut high = count.saturating_sub(1);
    let mut h = 0;
    while high >= p.slots() as u64 - 1 {
        high >>= p.bits();
        h += 1
    }
    h
}
/// Map consumes most-significant bits first. For List the root reserves slot zero.
/// The last level of a Map is padded with low zero bits.
pub(crate) fn slot(key: Coordinate, p: Profile, depth: usize, h: usize) -> Result<usize> {
    let bits = p.bits();
    match key {
        Coordinate::Key(k) => {
            require(depth < 256usize.div_ceil(bits), "Map depth exceeded")?;
            // The supported widths are 8 and 12 bits. A 12-bit digit
            // starts at bit 0 or 4 of its first byte. Pad the final digit.
            let start = depth * bits;
            let byte = start / 8;
            let word = u16::from_be_bytes([k[byte], k.get(byte + 1).copied().unwrap_or(0)]);
            Ok((usize::from(word) >> (16 - bits - start % 8)) & (p.slots() - 1))
        }
        Coordinate::Index(i) => {
            require(depth <= h, "List depth exceeded")?;
            let shift = (h - depth) * bits;
            let digit = ((i as u128 >> shift) as usize) & (p.slots() - 1);
            let s = digit + usize::from(depth == 0);
            require(s < p.slots(), "invalid List slot")?;
            Ok(s)
        }
    }
}
impl State {
    pub fn new(descriptor: Descriptor) -> Self {
        Self {
            descriptor,
            entries: vec![],
            null_entries: false,
            payload_cid: None,
        }
    }
    pub fn insert(&mut self, label: impl Into<Vec<u8>>, target: Cid) {
        self.entries.push(Entry {
            label: label.into(),
            target,
        })
    }
    pub(crate) fn coordinates(&self) -> Result<Vec<(Coordinate, &Entry)>> {
        let d = self.descriptor;
        d.check()?;
        require(
            d.layout == Layout::List || self.payload_cid.is_none(),
            "Map payload",
        )?;
        require(self.entries.len() <= 1 << 20, "too many entries")?;
        self.entries
            .iter()
            .map(|e| Ok((d.coordinate(&e.label)?, e)))
            .collect()
    }
    pub(crate) fn sort_entries(items: &mut [(Coordinate, &Entry)]) -> Result<()> {
        items.sort_unstable_by_key(|x| x.0);
        require(
            items.windows(2).all(|w| w[0].0 != w[1].0),
            "duplicate or colliding coordinate",
        )?;
        Ok(())
    }
    pub(crate) fn ordered(&self) -> Result<Vec<(Coordinate, &Entry)>> {
        let mut items = self.coordinates()?;
        Self::sort_entries(&mut items)?;
        Ok(items)
    }
    pub fn build(&self, out: &mut dyn Updater) -> Result<Cid> {
        Execution::default().build(self, out)
    }
    pub(crate) fn build_ordered(
        &self,
        execution: &Execution,
        items: &[(Coordinate, &Entry)],
        out: &mut dyn Updater,
    ) -> Result<Cid> {
        let d = self.descriptor;
        let count = match items.last() {
            Some((Coordinate::Index(i), _)) => i.checked_add(1).ok_or("List overflow")?,
            _ => 0,
        };
        let mut builder = Builder {
            execution,
            d,
            out,
            meta: Metadata {
                count,
                payload_cid: self.payload_cid.clone(),
            },
            h: height(count, d.vc_profile),
            budget: &AtomicUsize::new(MAX_BYTES),
        };
        d.root(&builder.build(items, 0)?)
    }
}
struct Builder<'a> {
    execution: &'a Execution,
    d: Descriptor,
    out: &'a mut dyn Updater,
    meta: Metadata,
    h: usize,
    budget: &'a AtomicUsize,
}

// Preserve every logical write, including repeated identical List pages.
#[derive(Default)]
struct Staged(Vec<(NodeRef, Arc<Cells>)>);
impl Updater for Staged {
    fn put_node(&mut self, key: NodeRef, cells: Arc<Cells>) -> Result<()> {
        self.0.push((key, cells));
        Ok(())
    }
}

impl Builder<'_> {
    fn build(&mut self, mut items: &[(Coordinate, &Entry)], depth: usize) -> Result<Vec<u8>> {
        let d = self.d;
        let p = d.vc_profile;
        let mut cells = vec![vec![]; p.slots()];
        if depth == 0 && d.layout == Layout::List {
            cells[0] = self.meta.cell()
        }
        let split = depth == 0 && parallel::enabled();
        let mut branches = Vec::new();
        while !items.is_empty() {
            let i = slot(items[0].0, p, depth, self.h)?;
            let n = 1 + items[1..]
                .iter()
                .take_while(|x| slot(x.0, p, depth, self.h) == Ok(i))
                .count();
            let (group, rest) = items.split_at(n);
            items = rest;
            let terminal = match d.layout {
                Layout::Map => n == 1,
                Layout::List => depth == self.h,
            };
            if terminal {
                let e = group[0].1;
                cells[i] = leaf(d.layout, &e.label, &e.target);
            } else if split {
                branches.push((i, group));
            } else {
                cells[i].push(2);
                cells[i].extend(self.build(group, depth + 1)?);
            }
        }
        // Limit temporary storage and keep the caller's Updater on this
        // thread. Replay depth-first in slot order regardless of scheduling.
        for chunk in branches.chunks(32) {
            let h = self.h;
            let budget = self.budget;
            let results = parallel::map(chunk.len(), |j| -> Result<_> {
                let (i, group) = chunk[j];
                let mut staged = Staged::default();
                let mut child = Builder {
                    execution: self.execution,
                    d,
                    out: &mut staged,
                    meta: Metadata::default(),
                    h,
                    budget,
                };
                let commitment = child.build(group, depth + 1)?;
                Ok((i, commitment, staged))
            });
            for result in results {
                let (i, commitment, staged) = result?;
                for (key, node) in staged.0 {
                    self.out.put_node(key, node)?;
                }
                cells[i].push(2);
                cells[i].extend(commitment);
            }
        }
        let mut r = NodeRef {
            layout: d.layout,
            profile: p,
            commitment: vec![],
        };
        // A single logical byte limit covers all outstanding subtrees.
        let mut left = MAX_BYTES;
        check_cells(&r, &cells, &mut left)?;
        self.budget
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| {
                b.checked_sub(MAX_BYTES - left)
            })
            .map_err(|_| "node budget")?;
        r.commitment = self.execution.commit(p, &cells)?;
        let commitment = r.commitment.clone();
        self.out.put_node(r, Arc::new(cells))?;
        Ok(commitment)
    }
}

/// Recover labels and validate the complete canonical representation, including
/// shared subtrees, prefix routing, sparse gaps, collapse and List padding.
pub fn snapshot(root: &Cid, source: &dyn Lookup, max_bindings: usize) -> Result<State> {
    Execution::default().snapshot(root, source, max_bindings)
}
impl Execution {
    pub fn build(&self, state: &State, out: &mut dyn Updater) -> Result<Cid> {
        state.build_ordered(self, &state.ordered()?, out)
    }
    pub fn snapshot(&self, root: &Cid, source: &dyn Lookup, max_bindings: usize) -> Result<State> {
        let (d, r) = root.checked()?;
        let mut walk = Snapshot {
            state: State::new(d),
            source,
            max_bindings,
            budget: MAX_BYTES,
            h: 0,
            seen: Nodes::default(),
        };
        walk.visit(r, 0, 0)?;
        let mut rebuilt = Nodes::default();
        require(
            self.build(&walk.state, &mut rebuilt)? == *root && walk.seen == rebuilt,
            "noncanonical snapshot",
        )?;
        Ok(walk.state)
    }
}
struct Snapshot<'a> {
    state: State,
    source: &'a dyn Lookup,
    max_bindings: usize,
    budget: usize,
    h: usize,
    seen: Nodes,
}
impl Snapshot<'_> {
    fn visit(&mut self, r: NodeRef, depth: usize, offset: u128) -> Result<()> {
        let p = r.profile;
        let cells = self.source.get_node(&r)?;
        check_cells(&r, &cells, &mut self.budget)?;
        self.seen.put_node(r.clone(), cells.clone())?;
        let list = r.layout == Layout::List;
        if list && depth == 0 {
            let meta = Metadata::parse(&cells[0])?;
            self.h = height(meta.count, p);
            self.state.payload_cid = meta.payload_cid;
        }
        require(
            if list {
                depth <= self.h
            } else {
                depth < 256usize.div_ceil(p.bits())
            },
            "invalid node depth",
        )?;
        let base = usize::from(list && depth == 0);
        for (i, c) in cells
            .iter()
            .enumerate()
            .skip(base)
            .filter(|(_, c)| !c.is_empty())
        {
            let pos = if list {
                offset + (((i - base) as u128) << ((self.h - depth) * p.bits()))
            } else {
                0
            };
            require(pos < u64::MAX as u128, "invalid List offset")?;
            if c[0] == 2 {
                self.visit(r.child(c)?, depth + 1, pos)?;
                continue;
            }
            require(
                self.state.entries.len() < self.max_bindings,
                "snapshot expansion",
            )?;
            if list {
                require(depth == self.h && c[0] == 3, "invalid List leaf")?;
                self.state
                    .insert((pos as u64).to_be_bytes(), Cid::from_bytes(&c[1..])?);
            } else {
                let (label, cid) = parse_map(c)?;
                self.state.insert(label, cid)
            }
        }
        Ok(())
    }
}

#[test]
fn map_digit_matches_bit_order_including_final_padding() -> Result<()> {
    let k = std::array::from_fn(|i| (i * 73 + 9) as u8);
    for p in [Profile::Ipa256, Profile::Kzg4096] {
        let bits = p.bits();
        for d in 0..256usize.div_ceil(bits) {
            let mut expected = 0;
            for j in d * bits..(d + 1) * bits {
                expected <<= 1;
                if j < 256 {
                    expected |= usize::from((k[j / 8] >> (7 - j % 8)) & 1);
                }
            }
            assert_eq!(slot(Coordinate::Key(k), p, d, 0)?, expected);
        }
    }
    Ok(())
}
