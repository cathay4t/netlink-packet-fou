// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, NlasIterator,
    Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::FouAttribute;

/// Unspecified command.
const FOU_CMD_UNSPEC: u8 = 0;
/// Add a FOU listener.
const FOU_CMD_ADD: u8 = 1;
/// Delete a FOU listener.
const FOU_CMD_DEL: u8 = 2;
/// Get or dump FOU listeners.
const FOU_CMD_GET: u8 = 3;

/// Commands of the FOU generic netlink family, see the `FOU_CMD_*` constants
/// of the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FouCmd {
    /// Unspecified command, `FOU_CMD_UNSPEC`.
    ///
    /// This is the default command code, not a kernel operation.
    #[default]
    Unspec,
    /// Add a FOU listener.
    Add,
    /// Delete a FOU listener.
    Del,
    /// Get or dump FOU listeners.
    Get,
    /// A command not known by this crate.
    Other(u8),
}

impl From<FouCmd> for u8 {
    fn from(cmd: FouCmd) -> Self {
        match cmd {
            FouCmd::Unspec => FOU_CMD_UNSPEC,
            FouCmd::Add => FOU_CMD_ADD,
            FouCmd::Del => FOU_CMD_DEL,
            FouCmd::Get => FOU_CMD_GET,
            FouCmd::Other(cmd) => cmd,
        }
    }
}

impl From<u8> for FouCmd {
    fn from(value: u8) -> Self {
        match value {
            FOU_CMD_UNSPEC => Self::Unspec,
            FOU_CMD_ADD => Self::Add,
            FOU_CMD_DEL => Self::Del,
            FOU_CMD_GET => Self::Get,
            cmd => Self::Other(cmd),
        }
    }
}

/// A FOU generic netlink command and its attributes.
///
/// `FouMessage::default()` contains [`FouCmd::Unspec`] and no attributes.
///
/// Emission does not validate command-specific kernel policy. The same
/// attribute enum represents requests and replies, and kernel replies
/// legitimately contain values that request validation would reject, such as
/// [`FouIpProtocol::NoProtocol`](crate::FouIpProtocol::NoProtocol) for GUE.
///
/// Parsing does not require generic netlink family version 1. The outer
/// `GenlMessage` preserves the received version for callers which inspect it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FouMessage {
    /// The FOU command.
    pub cmd: FouCmd,
    /// The FOU attributes in wire order.
    pub attributes: Vec<FouAttribute>,
}

impl FouMessage {
    /// Create a message with no attributes.
    pub fn new(cmd: FouCmd) -> Self {
        Self::from_parts(cmd, Vec::new())
    }

    /// Create a message from its command and attributes.
    pub fn from_parts(cmd: FouCmd, attributes: Vec<FouAttribute>) -> Self {
        Self { cmd, attributes }
    }

    /// Replace the attributes of this message.
    pub fn with_attributes(mut self, attributes: Vec<FouAttribute>) -> Self {
        self.attributes = attributes;
        self
    }
}

impl GenlFamily for FouMessage {
    fn family_name() -> &'static str {
        "fou"
    }

    fn outbound_version() -> u8 {
        1
    }

    fn command(&self) -> u8 {
        self.cmd.into()
    }
}

impl Emitable for FouMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)
    }
}

impl ParseableParametrized<[u8], GenlHeader> for FouMessage {
    fn parse_with_param(
        buf: &[u8],
        header: GenlHeader,
    ) -> Result<Self, DecodeError> {
        Ok(Self {
            cmd: header.cmd.into(),
            attributes: parse_attributes(buf)?,
        })
    }
}

fn parse_attributes(buf: &[u8]) -> Result<Vec<FouAttribute>, DecodeError> {
    let mut attributes = Vec::new();
    let error_msg = "failed to parse fou netlink attributes";
    for nla in NlasIterator::new(buf)? {
        attributes.push(FouAttribute::parse(&nla).context(error_msg)?);
    }
    Ok(attributes)
}
