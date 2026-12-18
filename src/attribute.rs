// SPDX-License-Identifier: MIT

use std::{
    hash::{Hash, Hasher},
    net::{Ipv4Addr, Ipv6Addr},
};

use netlink_packet_core::{
    DecodeError, DecodeErrorKind, DefaultNla, EmitWriter, EncodeError,
    EncodeErrorKind, ErrorContext, IpProtocol, Nla, NlaBuffer, Parseable,
    append_bytes, append_i32, append_u16_be, parse_i32, parse_u8, parse_u16_be,
};

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const FOU_ATTR_PORT: u16 = 1;
const FOU_ATTR_AF: u16 = 2;
const FOU_ATTR_IPPROTO: u16 = 3;
const FOU_ATTR_TYPE: u16 = 4;
const FOU_ATTR_REMCSUM_NOPARTIAL: u16 = 5;
const FOU_ATTR_LOCAL_V4: u16 = 6;
const FOU_ATTR_LOCAL_V6: u16 = 7;
const FOU_ATTR_PEER_V4: u16 = 8;
const FOU_ATTR_PEER_V6: u16 = 9;
const FOU_ATTR_PEER_PORT: u16 = 10;
const FOU_ATTR_IFINDEX: u16 = 11;

/// Unspecified encapsulation type.
const FOU_ENCAP_UNSPEC: u8 = 0;
/// Foo over UDP.
const FOU_ENCAP_DIRECT: u8 = 1;
/// Generic UDP encapsulation.
const FOU_ENCAP_GUE: u8 = 2;

/// No IP protocol configured for a FOU listener.
const FOU_IPPROTO_NONE: u8 = 0;

/// Encapsulation type of a FOU listener, see the `FOU_ENCAP_*` constants of
/// the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FouEncapType {
    /// Unspecified encapsulation type, `FOU_ENCAP_UNSPEC`.
    ///
    /// The kernel does not accept this value when adding a listener.
    #[default]
    Unspec,
    /// Foo over UDP.
    Direct,
    /// Generic UDP encapsulation.
    Gue,
    /// An encapsulation type not known by this crate.
    Other(u8),
}

impl From<u8> for FouEncapType {
    fn from(value: u8) -> Self {
        match value {
            FOU_ENCAP_UNSPEC => Self::Unspec,
            FOU_ENCAP_DIRECT => Self::Direct,
            FOU_ENCAP_GUE => Self::Gue,
            value => Self::Other(value),
        }
    }
}

impl From<FouEncapType> for u8 {
    fn from(value: FouEncapType) -> Self {
        match value {
            FouEncapType::Unspec => FOU_ENCAP_UNSPEC,
            FouEncapType::Direct => FOU_ENCAP_DIRECT,
            FouEncapType::Gue => FOU_ENCAP_GUE,
            FouEncapType::Other(value) => value,
        }
    }
}

/// Address family of a FOU listener, see `FOU_ATTR_AF` of the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FouAddressFamily {
    /// Unspecified address family (`AF_UNSPEC`).
    ///
    /// The kernel does not accept this value when adding a listener.
    #[default]
    Unspec,
    /// IPv4 (`AF_INET`).
    Ipv4,
    /// IPv6 (`AF_INET6`).
    Ipv6,
    /// An address family not supported by FOU.
    Other(u8),
}

impl From<u8> for FouAddressFamily {
    fn from(value: u8) -> Self {
        match value {
            AF_UNSPEC => Self::Unspec,
            AF_INET => Self::Ipv4,
            AF_INET6 => Self::Ipv6,
            value => Self::Other(value),
        }
    }
}

impl From<FouAddressFamily> for u8 {
    fn from(value: FouAddressFamily) -> Self {
        match value {
            FouAddressFamily::Unspec => AF_UNSPEC,
            FouAddressFamily::Ipv4 => AF_INET,
            FouAddressFamily::Ipv6 => AF_INET6,
            FouAddressFamily::Other(value) => value,
        }
    }
}

/// IP protocol configured for a FOU listener, see `FOU_ATTR_IPPROTO`.
///
/// The kernel emits wire value zero for a GUE listener even though IPv6 uses
/// protocol number zero for Hop-by-Hop options. [`FouIpProtocol`] therefore
/// gives zero a FOU-specific no-protocol meaning instead of reporting it as
/// [`IpProtocol::Hopopts`]. Non-zero wire values use [`IpProtocol`], including
/// values unknown to the crate.
///
/// Representations with the same wire value are equal. For example,
/// `FouIpProtocol::Protocol(IpProtocol::Hopopts)` equals
/// [`FouIpProtocol::NoProtocol`].
#[derive(Clone, Copy, Debug, Default, Eq)]
#[non_exhaustive]
pub enum FouIpProtocol {
    /// No IP protocol is configured, `FOU_ATTR_IPPROTO = 0`.
    #[default]
    NoProtocol,
    /// A non-zero IP protocol number.
    Protocol(IpProtocol),
}

impl FouIpProtocol {
    fn wire_value(self) -> i32 {
        match self {
            Self::NoProtocol => i32::from(FOU_IPPROTO_NONE),
            Self::Protocol(protocol) => i32::from(protocol),
        }
    }
}

impl PartialEq for FouIpProtocol {
    fn eq(&self, other: &Self) -> bool {
        self.wire_value() == other.wire_value()
    }
}

impl Hash for FouIpProtocol {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.wire_value().hash(state);
    }
}

impl From<u8> for FouIpProtocol {
    fn from(value: u8) -> Self {
        if value == FOU_IPPROTO_NONE {
            Self::NoProtocol
        } else {
            Self::Protocol(IpProtocol::from(value))
        }
    }
}

impl From<IpProtocol> for FouIpProtocol {
    fn from(protocol: IpProtocol) -> Self {
        if i32::from(protocol) == i32::from(FOU_IPPROTO_NONE) {
            Self::NoProtocol
        } else {
            Self::Protocol(protocol)
        }
    }
}

/// Convert to the one-byte wire value without truncating.
impl TryFrom<FouIpProtocol> for u8 {
    type Error = std::num::TryFromIntError;

    fn try_from(protocol: FouIpProtocol) -> Result<Self, Self::Error> {
        match protocol {
            FouIpProtocol::NoProtocol => Ok(FOU_IPPROTO_NONE),
            FouIpProtocol::Protocol(protocol) => u8::try_from(protocol),
        }
    }
}

/// An attribute of a FOU generic netlink message.
///
/// Known attributes parse through [`Nla::kind_bare`], so input carrying
/// `NLA_F_NET_BYTEORDER` is accepted. Emission writes the canonical bare kind
/// observed in kernel nlmon captures because every typed field already fixes
/// its byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FouAttribute {
    /// The local UDP port.
    ///
    /// The host-order value is serialized in network byte order.
    Port(u16),
    /// The address family of the listener and its local and peer addresses.
    Family(FouAddressFamily),
    /// The L4 protocol number to receive, `FOU_ATTR_IPPROTO`.
    ///
    /// The kernel emits [`FouIpProtocol::NoProtocol`] for a GUE listener even
    /// though IPv6 uses protocol number zero for Hop-by-Hop options.
    IpProtocol(FouIpProtocol),
    /// The encapsulation type.
    EncapType(FouEncapType),
    /// Process remote checksum offload without `CHECKSUM_PARTIAL`.
    ///
    /// This is an empty-payload flag attribute. Its presence enables the
    /// kernel option.
    RemCsumNoPartial,
    /// The local IPv4 address.
    LocalV4(Ipv4Addr),
    /// The local IPv6 address.
    LocalV6(Ipv6Addr),
    /// The peer IPv4 address.
    PeerV4(Ipv4Addr),
    /// The peer IPv6 address.
    PeerV6(Ipv6Addr),
    /// The peer UDP port.
    ///
    /// The host-order value is serialized in network byte order.
    PeerPort(u16),
    /// The signed interface index, serialized in host byte order.
    IfIndex(i32),
    /// An attribute not known by this crate.
    ///
    /// Emitting this variant fails when its bare kind matches a known FOU
    /// attribute, because known wire fields must use their typed variants.
    Other(DefaultNla),
}

impl Nla for FouAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Port(_) => FOU_ATTR_PORT,
            Self::Family(_) => FOU_ATTR_AF,
            Self::IpProtocol(_) => FOU_ATTR_IPPROTO,
            Self::EncapType(_) => FOU_ATTR_TYPE,
            Self::RemCsumNoPartial => FOU_ATTR_REMCSUM_NOPARTIAL,
            Self::LocalV4(_) => FOU_ATTR_LOCAL_V4,
            Self::LocalV6(_) => FOU_ATTR_LOCAL_V6,
            Self::PeerV4(_) => FOU_ATTR_PEER_V4,
            Self::PeerV6(_) => FOU_ATTR_PEER_V6,
            Self::PeerPort(_) => FOU_ATTR_PEER_PORT,
            Self::IfIndex(_) => FOU_ATTR_IFINDEX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Port(port) | Self::PeerPort(port) => {
                append_u16_be(out, *port);
            }
            Self::Family(family) => out.push((*family).into()),
            Self::IpProtocol(ipproto) => {
                let ipproto = u8::try_from(*ipproto).map_err(|_| {
                    EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "FOU IP protocol {ipproto:?} cannot be encoded in \
                             one byte"
                        ),
                    )
                })?;
                out.push(ipproto);
            }
            Self::EncapType(encap) => out.push((*encap).into()),
            Self::RemCsumNoPartial => (),
            Self::LocalV4(addr) | Self::PeerV4(addr) => {
                append_bytes(out, &addr.octets());
            }
            Self::LocalV6(addr) | Self::PeerV6(addr) => {
                append_bytes(out, &addr.octets());
            }
            Self::IfIndex(index) => append_i32(out, *index),
            Self::Other(attr) => {
                let kind = attr.kind_bare();
                if is_known_kind(kind) {
                    return Err(EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!(
                            "known FOU attribute type {kind} must use its \
                             typed variant"
                        ),
                    ));
                }
                return attr.emit_value(out);
            }
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for FouAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            FOU_ATTR_PORT => Self::Port(
                parse_u16_be(payload).context("invalid FOU_ATTR_PORT value")?,
            ),
            FOU_ATTR_AF => Self::Family(
                parse_u8(payload)
                    .context("invalid FOU_ATTR_AF value")?
                    .into(),
            ),
            FOU_ATTR_IPPROTO => Self::IpProtocol(FouIpProtocol::from(
                parse_u8(payload).context("invalid FOU_ATTR_IPPROTO value")?,
            )),
            FOU_ATTR_TYPE => Self::EncapType(
                parse_u8(payload)
                    .context("invalid FOU_ATTR_TYPE value")?
                    .into(),
            ),
            FOU_ATTR_REMCSUM_NOPARTIAL => {
                parse_flag(payload, "FOU_ATTR_REMCSUM_NOPARTIAL")?;
                Self::RemCsumNoPartial
            }
            FOU_ATTR_LOCAL_V4 => Self::LocalV4(
                parse_ipv4(payload)
                    .context("invalid FOU_ATTR_LOCAL_V4 value")?,
            ),
            FOU_ATTR_LOCAL_V6 => Self::LocalV6(
                parse_ipv6(payload)
                    .context("invalid FOU_ATTR_LOCAL_V6 value")?,
            ),
            FOU_ATTR_PEER_V4 => Self::PeerV4(
                parse_ipv4(payload)
                    .context("invalid FOU_ATTR_PEER_V4 value")?,
            ),
            FOU_ATTR_PEER_V6 => Self::PeerV6(
                parse_ipv6(payload)
                    .context("invalid FOU_ATTR_PEER_V6 value")?,
            ),
            FOU_ATTR_PEER_PORT => Self::PeerPort(
                parse_u16_be(payload)
                    .context("invalid FOU_ATTR_PEER_PORT value")?,
            ),
            FOU_ATTR_IFINDEX => Self::IfIndex(
                parse_i32(payload).context("invalid FOU_ATTR_IFINDEX value")?,
            ),
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}

fn is_known_kind(kind: u16) -> bool {
    matches!(
        kind,
        FOU_ATTR_PORT
            | FOU_ATTR_AF
            | FOU_ATTR_IPPROTO
            | FOU_ATTR_TYPE
            | FOU_ATTR_REMCSUM_NOPARTIAL
            | FOU_ATTR_LOCAL_V4
            | FOU_ATTR_LOCAL_V6
            | FOU_ATTR_PEER_V4
            | FOU_ATTR_PEER_V6
            | FOU_ATTR_PEER_PORT
            | FOU_ATTR_IFINDEX
    )
}

fn parse_flag(payload: &[u8], name: &str) -> Result<(), DecodeError> {
    if payload.is_empty() {
        return Ok(());
    }
    Err(DecodeError::new(
        DecodeErrorKind::InvalidLength,
        format!(
            "invalid {name} value: expected an empty payload, got {} bytes",
            payload.len()
        ),
    ))
}

fn parse_ipv4(payload: &[u8]) -> Result<Ipv4Addr, DecodeError> {
    let octets: [u8; 4] =
        payload
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| {
                DecodeError::from(e.to_string())
            })?;
    Ok(Ipv4Addr::from(octets))
}

fn parse_ipv6(payload: &[u8]) -> Result<Ipv6Addr, DecodeError> {
    let octets: [u8; 16] =
        payload
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| {
                DecodeError::from(e.to_string())
            })?;
    Ok(Ipv6Addr::from(octets))
}
