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
pub fn paths(r: &NodeRef) -> Result<Vec<String>> {
    let prefix = format!("{PREFIX}{}/", hex::encode(r.bytes()?));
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
    require(paths(&r)? == keys, "incorrect node paths")?;
    Ok(r)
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
        let keys = paths(r)?;
        let mut values = self.store.batch_get(&self.scope, &keys)?;
        require(
            values.remove(&keys[0]) == Some(carrier(&width(r))?),
            "missing vector width",
        )?;
        let mut cells = vec![vec![]; r.profile.slots()];
        let mut left = MAX_BYTES - 24 * cells.len();
        for (i, key) in keys[1..].iter().enumerate() {
            if let Some(cid) = values.remove(key) {
                let raw = extract(&cid)?;
                require(!raw.is_empty(), "explicit empty cell")?;
                left = left.checked_sub(raw.len()).ok_or("vector budget")?;
                cells[i] = raw.to_vec()
            }
        }
        require(values.is_empty(), "unexpected ArcSet keys")?;
        check_cells(r, &cells, &mut MAX_BYTES.clone())?;
        Ok(Arc::new(cells))
    }
}
impl<T: ArcUpdater> Updater for Encoded<T> {
    fn put_node(&mut self, r: NodeRef, cells: Arc<Cells>) -> Result<()> {
        check_cells(&r, &cells, &mut MAX_BYTES.clone())?;
        let mut keys = paths(&r)?.into_iter();
        let mut values = ArcSet::from([(keys.next().unwrap(), carrier(&width(&r))?)]);
        for (key, cell) in keys.zip(cells.iter()) {
            if !cell.is_empty() {
                values.insert(key, carrier(cell)?);
            }
        }
        self.store.update_node(&self.scope, identity(&r)?, values)
    }
}
