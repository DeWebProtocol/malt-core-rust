//! Map internal vectors to CID-valued ArcSet coordinates. The caller owns
//! execution scope, persistence, atomicity and availability.
use crate::{commitment::Cells, tree::*, *};
use std::{collections::BTreeMap, sync::Arc};
pub const PREFIX: &str = "runtime/auth/nodes/";
pub type ArcSet = BTreeMap<String, Cid>;
pub fn path(raw: &str) -> Result<String> {
    let value = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    require(!value.is_empty(), "empty ArcSet path")?;
    Ok(value)
}
fn prefix(r: &NodeRef) -> Result<String> {
    Ok(format!("{PREFIX}{}/", hex::encode(r.bytes()?)))
}
pub fn paths(r: &NodeRef) -> Result<Vec<String>> {
    let prefix = prefix(r)?;
    let mut out = vec![format!("{prefix}width")];
    out.extend((0..r.profile.slots()).map(|i| format!("{prefix}slots/{i}")));
    Ok(out)
}
pub fn match_paths(keys: &[String]) -> Result<NodeRef> {
    let raw = keys
        .first()
        .and_then(|s| s.strip_prefix(PREFIX))
        .and_then(|s| s.strip_suffix("/width"))
        .ok_or("missing width key")?;
    let r = NodeRef::from_bytes(&hex::decode(raw).map_err(|_| "invalid node key")?)?;
    let prefix = prefix(&r)?;
    require(
        keys.len() == r.profile.slots() + 1
            && keys[0].strip_prefix(&prefix) == Some("width")
            && keys[1..]
                .iter()
                .enumerate()
                .all(|(i, k)| slot_index(k, &prefix) == Some(i)),
        "incorrect node paths",
    )?;
    Ok(r)
}
fn slot_index(key: &str, prefix: &str) -> Option<usize> {
    let digits = key.strip_prefix(prefix)?.strip_prefix("slots/")?;
    if digits.len() > 1 && digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}
fn carrier(bytes: &[u8]) -> Result<Cid> {
    let mut raw = vec![1, 0x55, 0];
    uint(&mut raw, bytes.len() as u64);
    raw.extend(bytes);
    Cid::from_bytes(&raw)
}
fn extract(cid: &Cid) -> Result<&[u8]> {
    let mut rest = cid
        .bytes()
        .strip_prefix(&[1, 0x55, 0])
        .ok_or("invalid cell carrier")?;
    require(
        read_uint(&mut rest)? == rest.len() as u64,
        "incorrect carrier length",
    )?;
    Ok(rest)
}
pub fn identity(r: &NodeRef) -> Result<Cid> {
    carrier(&r.bytes()?)
}
pub fn parse_identity(cid: &Cid) -> Result<NodeRef> {
    NodeRef::from_bytes(extract(cid)?)
}
fn width(r: &NodeRef) -> Vec<u8> {
    let mut v = vec![];
    uint(&mut v, r.profile.slots() as u64);
    v
}
pub trait ArcLookup {
    fn batch_get(&self, scope: &str, keys: &[String]) -> Result<ArcSet>;
    /// Stores with a node or prefix index can return the complete sparse
    /// node in one snapshot without enumerating all possible slot keys.
    fn get_node_arcs(&self, scope: &str, node: &NodeRef) -> Result<ArcSet> {
        self.batch_get(scope, &paths(node)?)
    }
}
pub trait ArcUpdater {
    fn update_node(&mut self, scope: &str, id: Cid, values: ArcSet) -> Result<()>;
}
pub struct Encoded<T> {
    pub scope: String,
    pub store: T,
}
impl<T: ArcLookup> Lookup for Encoded<T> {
    fn get_node(&self, r: &NodeRef) -> Result<Arc<Cells>> {
        let prefix = prefix(r)?;
        let mut values = self.store.get_node_arcs(&self.scope, r)?;
        require(
            values.remove(&format!("{prefix}width")) == Some(carrier(&width(r))?),
            "missing vector width",
        )?;
        let mut cells = vec![vec![]; r.profile.slots()];
        let mut left = MAX_BYTES - 24 * cells.len();
        for (key, cid) in values {
            let i = slot_index(&key, &prefix)
                .filter(|&i| i < cells.len())
                .ok_or("unexpected ArcSet keys")?;
            let raw = extract(&cid)?;
            require(!raw.is_empty(), "explicit empty cell")?;
            left = left.checked_sub(raw.len()).ok_or("vector budget")?;
            cells[i] = raw.to_vec();
        }
        check_cells(r, &cells, &mut MAX_BYTES.clone())?;
        Ok(Arc::new(cells))
    }
}
impl<T: ArcUpdater> Updater for Encoded<T> {
    fn put_node(&mut self, r: NodeRef, cells: Arc<Cells>) -> Result<()> {
        check_cells(&r, &cells, &mut MAX_BYTES.clone())?;
        let prefix = prefix(&r)?;
        let mut values = ArcSet::from([(format!("{prefix}width"), carrier(&width(&r))?)]);
        for (i, cell) in cells.iter().enumerate() {
            if !cell.is_empty() {
                values.insert(format!("{prefix}slots/{i}"), carrier(cell)?);
            }
        }
        self.store.update_node(&self.scope, identity(&r)?, values)
    }
}
