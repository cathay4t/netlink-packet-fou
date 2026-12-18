// SPDX-License-Identifier: MIT

//! The `netlink-packet-fou` crate is designed to parse and emit generic
//! netlink packets of the FOU (foo over UDP) family. The goal of this crate
//! is saving crate users from reading the kernel netlink code.
//!
//! The FOU generic netlink family is defined in
//! `Documentation/netlink/specs/fou.yaml` of the Linux kernel and
//! `include/uapi/linux/fou.h`.
//!
//! ```no_run
//! use netlink_packet_fou::{
//!     FouAddressFamily, FouAttribute, FouCmd, FouEncapType, FouMessage,
//!     FouIpProtocol, IpProtocol,
//! };
//!
//! let message = FouMessage::new(FouCmd::Add).with_attributes(vec![
//!     FouAttribute::Port(5555),
//!     FouAttribute::Family(FouAddressFamily::Ipv4),
//!     FouAttribute::EncapType(FouEncapType::Direct),
//!     FouAttribute::IpProtocol(FouIpProtocol::from(IpProtocol::Udp)),
//! ]);
//! ```

mod attribute;
mod message;
#[cfg(test)]
mod test;

pub use attribute::{
    FouAddressFamily, FouAttribute, FouEncapType, FouIpProtocol,
};
pub use message::{FouCmd, FouMessage};
pub use netlink_packet_core::IpProtocol;
