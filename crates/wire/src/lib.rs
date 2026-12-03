//! Wire layer of basecraft-server: GIOP 1.0–1.2 messages, CDR encoding and IORs,
//! as defined by OMG CORBA 3.3 Part 2 (formal/2012-11-14), chapter 9.

pub mod cdr;
pub mod giop;
pub mod ior;

pub use cdr::{Decoder, Encoder, Error, Result};
