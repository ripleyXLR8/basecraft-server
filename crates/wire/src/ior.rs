//! Interoperable Object References (OMG CORBA 3.3 Part 2, §7.6 and §9.7.2).

use crate::cdr::{Decoder, Result};

pub const TAG_INTERNET_IOP: u32 = 0;
pub const TAG_ORB_TYPE: u32 = 0;
pub const TAG_CODE_SETS: u32 = 1;
pub const TAG_ALTERNATE_IIOP_ADDRESS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ior {
    pub type_id: String,
    /// TAG_INTERNET_IOP profiles; other profiles are skipped.
    pub iiop: Vec<IiopProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IiopProfile {
    pub version: (u8, u8),
    pub host: String,
    pub port: u16,
    pub object_key: Vec<u8>,
    /// (tag, component data) — IIOP 1.1 and later.
    pub components: Vec<(u32, Vec<u8>)>,
}

impl IiopProfile {
    /// Hosts and ports of the TAG_ALTERNATE_IIOP_ADDRESS components.
    pub fn alternate_addresses(&self) -> Vec<(String, u16)> {
        self.components
            .iter()
            .filter(|(tag, _)| *tag == TAG_ALTERNATE_IIOP_ADDRESS)
            .filter_map(|(_, data)| {
                let mut d = Decoder::new(data, 1, data.first()? & 1 == 1);
                Some((d.string().ok()?, d.ushort().ok()?))
            })
            .collect()
    }
}

pub fn read_ior(d: &mut Decoder) -> Result<Ior> {
    let type_id = d.string()?;
    let n = d.ulong()?;
    let mut iiop = Vec::new();
    for _ in 0..n {
        let tag = d.ulong()?;
        if tag != TAG_INTERNET_IOP {
            d.octets()?;
            continue;
        }
        let mut p = d.encapsulation()?;
        let version = (p.octet()?, p.octet()?);
        let host = p.string()?;
        let port = p.ushort()?;
        let object_key = p.octets()?.to_vec();
        let mut components = Vec::new();
        if version.1 >= 1 {
            for _ in 0..p.ulong()? {
                let t = p.ulong()?;
                components.push((t, p.octets()?.to_vec()));
            }
        }
        iiop.push(IiopProfile {
            version,
            host,
            port,
            object_key,
            components,
        });
    }
    Ok(Ior { type_id, iiop })
}
