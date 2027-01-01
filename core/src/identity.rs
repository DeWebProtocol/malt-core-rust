use crate::{require, Result};
use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};
use serde_repr::{Deserialize_repr, Serialize_repr};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

fn varint(mut n: u64, buf: &mut [u8; 10]) -> &[u8] {
    let mut end = 0;
    while n >= 128 {
        buf[end] = n as u8 | 128;
        n >>= 7;
        end += 1;
    }
    buf[end] = n as u8;
    &buf[..=end]
}
pub(crate) fn uint(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(varint(n, &mut [0; 10]));
}
pub(crate) fn read_uint(input: &mut &[u8]) -> Result<u64> {
    let mut value = 0;
    for i in 0..9 {
        let (&b, tail) = input.split_first().ok_or("truncated varint")?;
        *input = tail;
        value |= ((b & 127) as u64) << (7 * i);
        if b < 128 {
            require(i == 0 || b != 0, "nonminimal varint")?;
            return Ok(value);
        }
    }
    Err("oversized varint")
}
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Cid(Vec<u8>);
impl Cid {
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let mut rest = raw;
        let cid = Self::read(&mut rest)?;
        require(rest.is_empty(), "trailing CID bytes")?;
        Ok(cid)
    }
    pub(crate) fn read(input: &mut &[u8]) -> Result<Self> {
        let raw = *input;
        if raw.starts_with(&[18, 32]) {
            *input = raw.get(34..).ok_or("truncated CIDv0")?;
        } else {
            require(read_uint(input)? == 1, "invalid CID version")?;
            read_uint(input)?;
            read_uint(input)?;
            let n = usize::try_from(read_uint(input)?).map_err(|_| "oversized CID")?;
            require(n <= i32::MAX as usize, "oversized digest")?;
            *input = input.get(n..).ok_or("truncated CID")?;
        }
        Ok(Self(raw[..raw.len() - input.len()].to_vec()))
    }
    /// Portable raw identity Map terminals use one byte for the length.
    pub const MAX_INLINE_BYTES: usize = 64;

    /// Encode a self-contained, public terminal at an eligible Map label.
    /// Non-membership proofs can disclose these bytes to other readers.
    pub fn inline_raw(data: &[u8]) -> Result<Self> {
        require(
            data.len() <= Self::MAX_INLINE_BYTES,
            "oversized inline raw value",
        )?;
        let mut bytes = vec![1, 0x55, 0, data.len() as u8];
        bytes.extend_from_slice(data);
        Ok(Self(bytes))
    }

    /// Interpret an eligible terminal after checking the original binding.
    /// Some(&[]) is an empty value. A Root or ordinary reference returns None.
    pub fn inline_bytes(&self) -> Option<&[u8]> {
        let [1, 0x55, 0, size, data @ ..] = self.bytes() else {
            return None;
        };
        (data.len() <= Self::MAX_INLINE_BYTES && data.len() == usize::from(*size)).then_some(data)
    }

    pub fn raw(data: &[u8]) -> Self {
        let mut bytes = vec![1, 0x55, 18, 32];
        bytes.extend(Sha256::digest(data));
        Self(bytes)
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn root(&self) -> Result<(Descriptor, NodeRef)> {
        let mut data = self.bytes();
        require(read_uint(&mut data)? == 1, "root requires CIDv1")?;
        let codec = read_uint(&mut data)?;
        require(codec >> 12 == 0x300, "unsupported root codec or version")?;
        let layout = Layout::parse(((codec >> 8) & 15) as u8)?;
        require(read_uint(&mut data)? == 0, "expected identity multihash")?;
        require(
            read_uint(&mut data)? == data.len() as u64,
            "wrong multicommitment length",
        )?;
        let node = NodeRef::parse_mc(layout, data)?;
        let d = Descriptor {
            version: 0,
            layout,
            derivation_profile: codec as u8,
            vc_profile: node.profile,
        };
        Ok((d, node))
    }
    pub(crate) fn checked(&self) -> Result<(Descriptor, NodeRef)> {
        let (d, r) = self.root()?;
        d.check()?;
        Ok((d, r))
    }
}
/// CIDv1 uses lowercase unpadded Base32. CIDv0 retains its bare Base58BTC form.
impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use multibase::Base;
        if self.0[0] == 18 {
            f.write_str(&Base::Base58Btc.encode(&self.0))
        } else {
            f.write_str(&multibase::encode(Base::Base32Lower, &self.0))
        }
    }
}
impl FromStr for Cid {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self> {
        let bytes = if s.starts_with("Qm") && s.len() == 46 {
            multibase::Base::Base58Btc.decode(s)
        } else {
            // Match the text encodings accepted by Go Core's go-multibase.
            use multibase::Base;
            let base = Base::from_code(s.chars().next().ok_or("empty CID")?)
                .map_err(|_| "invalid CID text")?;
            require(
                !matches!(
                    base,
                    Base::Base8 | Base::Base10 | Base::Base32Z | Base::Base45
                ),
                "unsupported CID encoding",
            )?;
            base.decode(&s[base.code().len_utf8()..])
        }
        .map_err(|_| "invalid CID text")?;
        Self::from_bytes(&bytes)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    #[serde(rename = "/")]
    value: String,
}
impl Serialize for Cid {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        Link {
            value: self.to_string(),
        }
        .serialize(s)
    }
}
impl<'de> Deserialize<'de> for Cid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Link::deserialize(d)?
            .value
            .parse()
            .map_err(D::Error::custom)
    }
}
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
pub enum Layout {
    Map = 1,
    List = 2,
}
impl Layout {
    fn parse(id: u8) -> Result<Self> {
        match id {
            1 => Ok(Self::Map),
            2 => Ok(Self::List),
            _ => Err("unknown layout"),
        }
    }
}
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize_repr, Deserialize_repr)]
#[repr(u8)]
pub enum Profile {
    Kzg4096 = 1,
    Ipa256 = 2,
}
impl Profile {
    pub fn slots(self) -> usize {
        1 << self.bits()
    }
    pub fn bits(self) -> usize {
        match self {
            Self::Kzg4096 => 12,
            Self::Ipa256 => 8,
        }
    }
    pub fn width(self) -> usize {
        match self {
            Self::Kzg4096 => 48,
            Self::Ipa256 => 32,
        }
    }
    pub fn witness_size(self) -> usize {
        match self {
            Self::Kzg4096 => 48,
            Self::Ipa256 => 544,
        }
    }
    pub fn proof_size(self) -> usize {
        match self {
            Self::Kzg4096 => 84,
            Self::Ipa256 => 552,
        }
    }
    pub fn parameters_sha256(self) -> &'static str {
        match self {
            Self::Kzg4096 => "0229b43f4fac9b17374809520eb621b5ee1a7f74547e7d36918e7d4b122e178d",
            Self::Ipa256 => "3799df0a77d1843b13a3a08744165180a12e1cd2dca529bee64ad691ac63adaf",
        }
    }
}
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    #[serde(default)]
    pub version: u8,
    pub layout: Layout,
    pub derivation_profile: u8,
    pub vc_profile: Profile,
}
impl Descriptor {
    pub fn map(p: Profile) -> Self {
        Self {
            version: 0,
            layout: Layout::Map,
            derivation_profile: 2,
            vc_profile: p,
        }
    }
    pub fn direct_map(p: Profile) -> Self {
        Self {
            derivation_profile: 1,
            ..Self::map(p)
        }
    }
    pub fn list(p: Profile) -> Self {
        Self {
            layout: Layout::List,
            ..Self::direct_map(p)
        }
    }
    pub fn check(self) -> Result<()> {
        require(
            self.version == 0
                && (self.derivation_profile == 1
                    || self.derivation_profile == 2 && self.layout == Layout::Map),
            "unsupported descriptor",
        )
    }
    pub fn coordinate(self, label: &[u8]) -> Result<Coordinate> {
        self.check()?;
        require(!label.is_empty(), "label must be nonempty")?;
        match (self.layout, self.derivation_profile) {
            (Layout::Map, 2) => Ok(Coordinate::Key(
                Sha256::new()
                    .chain_update(b"malt:coordinate:sha256:0\0")
                    .chain_update(varint(label.len() as u64, &mut [0; 10]))
                    .chain_update(label)
                    .finalize()
                    .into(),
            )),
            (Layout::Map, 1) => Ok(Coordinate::Key(
                label.try_into().map_err(|_| "expected 32-byte key")?,
            )),
            (Layout::List, 1) => Ok(Coordinate::Index(u64::from_be_bytes(
                label.try_into().map_err(|_| "expected 8-byte index")?,
            ))),
            _ => Err("invalid derivation"),
        }
    }
    pub fn root(self, commitment: &[u8]) -> Result<Cid> {
        require(
            self.version == 0 && commitment.len() == self.vc_profile.width(),
            "invalid root",
        )?;
        let mut bytes = vec![1];
        uint(
            &mut bytes,
            0x300000 | ((self.layout as u64) << 8) | self.derivation_profile as u64,
        );
        bytes.extend([
            0,
            commitment.len() as u8 + 2,
            self.vc_profile as u8,
            commitment.len() as u8,
        ]);
        bytes.extend(commitment);
        Ok(Cid(bytes))
    }
}
#[derive(Hash, Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Coordinate {
    Key([u8; 32]),
    Index(u64),
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct NodeRef {
    pub layout: Layout,
    pub profile: Profile,
    pub commitment: Vec<u8>,
}
impl NodeRef {
    fn parse_mc(layout: Layout, mut data: &[u8]) -> Result<Self> {
        let profile = match read_uint(&mut data)? {
            1 => Profile::Kzg4096,
            2 => Profile::Ipa256,
            _ => return Err("unknown profile"),
        };
        require(
            read_uint(&mut data)? == profile.width() as u64 && data.len() == profile.width(),
            "bad commitment length",
        )?;
        Ok(Self {
            layout,
            profile,
            commitment: data.to_vec(),
        })
    }
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        require(
            data.len() >= 4 && data.starts_with(b"MN\0"),
            "invalid node reference",
        )?;
        Self::parse_mc(Layout::parse(data[3])?, &data[4..])
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        require(
            self.commitment.len() == self.profile.width(),
            "wrong commitment length",
        )?;
        let mut v = vec![
            b'M',
            b'N',
            0,
            self.layout as u8,
            self.profile as u8,
            self.profile.width() as u8,
        ];
        v.extend(&self.commitment);
        Ok(v)
    }
}
