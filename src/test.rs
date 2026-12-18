// SPDX-License-Identifier: MIT

use std::net::{Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{
    DecodeErrorKind, DefaultNla, Emitable, EncodeErrorKind, IpProtocol,
    NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_TYPE_MASK, NetlinkMessage,
    NetlinkPayload, Nla, NlaBuffer, Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};
use pretty_assertions::assert_eq;

use crate::{
    FouAddressFamily, FouAttribute, FouCmd, FouEncapType, FouIpProtocol,
    FouMessage,
};

/// Family ID assigned to `fou` on the `dev` host during the captures below.
const CAPTURED_FAMILY_ID: u16 = 0x37;

const FOU_ATTR_IFINDEX: u16 = 11;

/// Parse `raw` (generic netlink header followed by attributes) and check
/// that emitting the parsed message reproduces `raw` byte for byte.
fn assert_parse_and_emit(raw: &[u8], expected: &FouMessage) {
    let header = GenlHeader::parse(raw).unwrap();
    assert_eq!(
        &FouMessage::parse_with_param(&raw[4..], header).unwrap(),
        expected
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(&buffer, &raw);
}

/// Convert native-endian header fields in a little-endian nlmon capture to the
/// target endianness. Attribute payloads are either network byte order or
/// byte-sized, except for the native-endian interface index.
fn native_generic_capture(raw: &[u8]) -> Vec<u8> {
    let mut native = raw.to_vec();
    if cfg!(target_endian = "big") {
        swap_native_capture_word(&mut native, 2, 2);
        normalize_capture_attributes(&mut native, 4);
    }
    native
}

/// Convert native-endian header fields in a complete little-endian nlmon
/// capture to the target endianness.
fn native_netlink_capture(raw: &[u8]) -> Vec<u8> {
    let mut native = raw.to_vec();
    if cfg!(target_endian = "big") {
        for (offset, width) in
            [(0, 4), (4, 2), (6, 2), (8, 4), (12, 4), (18, 2)]
        {
            swap_native_capture_word(&mut native, offset, width);
        }
        normalize_capture_attributes(&mut native, 20);
    }
    native
}

fn swap_native_capture_word(raw: &mut [u8], offset: usize, width: usize) {
    match width {
        2 => {
            let value =
                u16::from_le_bytes(raw[offset..offset + 2].try_into().unwrap());
            raw[offset..offset + 2].copy_from_slice(&value.to_ne_bytes());
        }
        4 => {
            let value =
                u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
            raw[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }
        _ => unreachable!("unsupported native capture word width {width}"),
    }
}

fn normalize_capture_attributes(raw: &mut [u8], mut offset: usize) {
    while offset < raw.len() {
        let len =
            u16::from_le_bytes(raw[offset..offset + 2].try_into().unwrap());
        let kind =
            u16::from_le_bytes(raw[offset + 2..offset + 4].try_into().unwrap());
        let attr_len = usize::from(len);
        assert!(attr_len >= 4);
        let padded_len = (attr_len + 3) & !3;
        assert!(padded_len <= raw.len() - offset);

        raw[offset..offset + 2].copy_from_slice(&len.to_ne_bytes());
        raw[offset + 2..offset + 4].copy_from_slice(&kind.to_ne_bytes());

        if kind & NLA_TYPE_MASK == FOU_ATTR_IFINDEX {
            assert_eq!(attr_len, 8);
            swap_native_capture_word(raw, offset + 4, 4);
        }
        offset += padded_len;
    }
}

/// Parse a captured generic netlink payload after translating the
/// little-endian capture's native words for the current target.
fn assert_capture_parse_and_emit(raw: &[u8], expected: &FouMessage) {
    assert_parse_and_emit(&native_generic_capture(raw), expected);
}

/// Parse a complete netlink packet and check that emitting it reproduces the
/// captured bytes, including the netlink header and resolved family ID.
fn assert_netlink_round_trip(raw: &[u8], expected: &FouMessage) {
    assert_netlink_round_trip_with_version(raw, expected, 1);
}

/// Parse a complete netlink packet with the expected generic netlink version
/// and check that emitting it reproduces the captured bytes.
fn assert_netlink_round_trip_with_version(
    raw: &[u8],
    expected: &FouMessage,
    version: u8,
) {
    let raw = native_netlink_capture(raw);
    let parsed =
        NetlinkMessage::<GenlMessage<FouMessage>>::deserialize(&raw).unwrap();

    let mut expected_inner = GenlMessage::from_payload(expected.clone());
    expected_inner.header.version = version;
    expected_inner.set_resolved_family_id(CAPTURED_FAMILY_ID);
    assert_eq!(parsed.payload, NetlinkPayload::InnerMessage(expected_inner));

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

fn emit_nla(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    DefaultNla::new(kind, payload.to_vec())
        .emit(&mut raw)
        .unwrap();
    raw
}

// nlmon capture, using RFC documentation addresses, of the request sent by:
//
//   ip fou add port 5555 gue local 192.0.2.10 \
//       peer 192.0.2.20 peer_port 6666 dev fou-review0
//
// The netlink header was removed, leaving the generic netlink header as the
// first four bytes. On a GUE listener the request omits FOU_ATTR_IPPROTO.
#[test]
fn test_parse_kernel_add_request_ipv4_gue() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        0x01, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_ADD, version 1
        // FOU_ATTR_PORT: 5555
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb3, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 192.0.2.10
        0x08, 0x00, 0x06, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        // FOU_ATTR_PEER_V4: 192.0.2.20
        0x08, 0x00, 0x08, 0x00, 0xc0, 0x00, 0x02, 0x14,
        // FOU_ATTR_PEER_PORT: 6666
        0x06, 0x00, 0x0a, 0x00, 0x1a, 0x0a, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 3
        0x08, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x00, 0x00,
    ];

    assert_capture_parse_and_emit(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Add,
            vec![
                FouAttribute::Port(5555),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::LocalV4(Ipv4Addr::new(192, 0, 2, 10)),
                FouAttribute::PeerV4(Ipv4Addr::new(192, 0, 2, 20)),
                FouAttribute::PeerPort(6666),
                FouAttribute::IfIndex(3),
            ],
        ),
    );
}

// nlmon capture, using RFC documentation addresses, of the request sent by:
//
//   ip -6 fou add port 5556 ipproto 17 local 2001:db8::10
#[test]
fn test_parse_kernel_add_request_ipv6_direct() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        0x01, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_ADD, version 1
        // FOU_ATTR_PORT: 5556
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb4, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_DIRECT
        0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET6
        0x05, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: UDP (17)
        0x05, 0x00, 0x03, 0x00, 0x11, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V6: 2001:db8::10
        0x14, 0x00, 0x07, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ];

    assert_capture_parse_and_emit(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Add,
            vec![
                FouAttribute::Port(5556),
                FouAttribute::EncapType(FouEncapType::Direct),
                FouAttribute::Family(FouAddressFamily::Ipv6),
                FouAttribute::IpProtocol(FouIpProtocol::Protocol(
                    IpProtocol::Udp,
                )),
                FouAttribute::LocalV6(Ipv6Addr::new(
                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10,
                )),
            ],
        ),
    );
}

// nlmon capture of the FOU_CMD_GET dump reply for the listener in
// `test_parse_kernel_add_request_ipv6_direct`.
#[test]
fn test_parse_kernel_reply_ipv6() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_GET, version 1
        // FOU_ATTR_AF: AF_INET6
        0x05, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5556
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb4, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 0
        0x06, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: UDP (17)
        0x05, 0x00, 0x03, 0x00, 0x11, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_DIRECT
        0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 0
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V6: 2001:db8::10
        0x14, 0x00, 0x07, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        // FOU_ATTR_PEER_V6: ::
        0x14, 0x00, 0x09, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    assert_capture_parse_and_emit(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv6),
                FouAttribute::Port(5556),
                FouAttribute::PeerPort(0),
                FouAttribute::IpProtocol(FouIpProtocol::Protocol(
                    IpProtocol::Udp,
                )),
                FouAttribute::EncapType(FouEncapType::Direct),
                FouAttribute::IfIndex(0),
                FouAttribute::LocalV6(Ipv6Addr::new(
                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10,
                )),
                FouAttribute::PeerV6(Ipv6Addr::UNSPECIFIED),
            ],
        ),
    );
}

// nlmon capture of the FOU_CMD_GET dump reply for the listener in
// `test_parse_kernel_add_request_ipv4_gue`.
#[test]
fn test_parse_kernel_reply_ipv4_gue() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_GET, version 1
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5555
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb3, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 6666
        0x06, 0x00, 0x0a, 0x00, 0x1a, 0x0a, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: 0
        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 3
        0x08, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 192.0.2.10
        0x08, 0x00, 0x06, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        // FOU_ATTR_PEER_V4: 192.0.2.20
        0x08, 0x00, 0x08, 0x00, 0xc0, 0x00, 0x02, 0x14,
    ];

    assert_capture_parse_and_emit(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5555),
                FouAttribute::PeerPort(6666),
                FouAttribute::IpProtocol(FouIpProtocol::NoProtocol),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::IfIndex(3),
                FouAttribute::LocalV4(Ipv4Addr::new(192, 0, 2, 10)),
                FouAttribute::PeerV4(Ipv4Addr::new(192, 0, 2, 20)),
            ],
        ),
    );
}

// nlmon capture of a raw FOU_CMD_ADD request carrying
// FOU_ATTR_REMCSUM_NOPARTIAL, which iproute2 has no command-line option for.
#[test]
fn test_parse_kernel_add_request_remcsum_nopartial() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        0x01, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_ADD, version 1
        // FOU_ATTR_PORT: 5557
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb5, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_REMCSUM_NOPARTIAL
        0x04, 0x00, 0x05, 0x00,
        // FOU_ATTR_LOCAL_V4: 192.0.2.10
        0x08, 0x00, 0x06, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        // FOU_ATTR_PEER_V4: 192.0.2.20
        0x08, 0x00, 0x08, 0x00, 0xc0, 0x00, 0x02, 0x14,
        // FOU_ATTR_PEER_PORT: 6666
        0x06, 0x00, 0x0a, 0x00, 0x1a, 0x0a, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 3
        0x08, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x00, 0x00,
    ];

    assert_capture_parse_and_emit(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Add,
            vec![
                FouAttribute::Port(5557),
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::RemCsumNoPartial,
                FouAttribute::LocalV4(Ipv4Addr::new(192, 0, 2, 10)),
                FouAttribute::PeerV4(Ipv4Addr::new(192, 0, 2, 20)),
                FouAttribute::PeerPort(6666),
                FouAttribute::IfIndex(3),
            ],
        ),
    );
}

// nlmon capture of the FOU_CMD_GET dump reply for the listener in
// `test_parse_kernel_add_request_remcsum_nopartial`.
#[test]
fn test_parse_kernel_reply_remcsum_nopartial() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_GET, version 1
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5557
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb5, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 6666
        0x06, 0x00, 0x0a, 0x00, 0x1a, 0x0a, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: 0
        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 3
        0x08, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x00, 0x00,
        // FOU_ATTR_REMCSUM_NOPARTIAL
        0x04, 0x00, 0x05, 0x00,
        // FOU_ATTR_LOCAL_V4: 192.0.2.10
        0x08, 0x00, 0x06, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        // FOU_ATTR_PEER_V4: 192.0.2.20
        0x08, 0x00, 0x08, 0x00, 0xc0, 0x00, 0x02, 0x14,
    ];

    assert_capture_parse_and_emit(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5557),
                FouAttribute::PeerPort(6666),
                FouAttribute::IpProtocol(FouIpProtocol::NoProtocol),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::IfIndex(3),
                FouAttribute::RemCsumNoPartial,
                FouAttribute::LocalV4(Ipv4Addr::new(192, 0, 2, 10)),
                FouAttribute::PeerV4(Ipv4Addr::new(192, 0, 2, 20)),
            ],
        ),
    );
}

// Complete nlmon capture from Linux 7.3.9 of an explicit non-dump
// FOU_CMD_GET request for the direct listener on port 5598 and its reply.
// iproute2 has no command which emits this request, so the request was sent
// directly through a generic netlink socket.
#[test]
fn test_netlink_kernel_explicit_get_direct_round_trip() {
    #[rustfmt::skip]
    let request: Vec<u8> = vec![
        // nlmsghdr: length 36, family ID 0x37, NLM_F_REQUEST,
        // sequence 501, port ID 0
        0x24, 0x00, 0x00, 0x00, 0x37, 0x00, 0x01, 0x00,
        0xf5, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5598
        0x06, 0x00, 0x01, 0x00, 0x15, 0xde, 0x00, 0x00,
    ];
    assert_netlink_round_trip(
        &request,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5598),
            ],
        ),
    );

    #[rustfmt::skip]
    let reply: Vec<u8> = vec![
        // nlmsghdr: length 84, family ID 0x37, sequence 501,
        // port ID 177357
        0x54, 0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00,
        0xf5, 0x01, 0x00, 0x00, 0xcd, 0xb4, 0x02, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5598
        0x06, 0x00, 0x01, 0x00, 0x15, 0xde, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 0
        0x06, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: UDP (17)
        0x05, 0x00, 0x03, 0x00, 0x11, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_DIRECT
        0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 0
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 0.0.0.0
        0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_PEER_V4: 0.0.0.0
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_netlink_round_trip(
        &reply,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5598),
                FouAttribute::PeerPort(0),
                FouAttribute::IpProtocol(FouIpProtocol::Protocol(
                    IpProtocol::Udp,
                )),
                FouAttribute::EncapType(FouEncapType::Direct),
                FouAttribute::IfIndex(0),
                FouAttribute::LocalV4(Ipv4Addr::UNSPECIFIED),
                FouAttribute::PeerV4(Ipv4Addr::UNSPECIFIED),
            ],
        ),
    );
}

// Complete nlmon capture from Linux 7.3.9 of an explicit non-dump
// FOU_CMD_GET request for the GUE listener on port 5599 and its reply.
#[test]
fn test_netlink_kernel_explicit_get_gue_round_trip() {
    #[rustfmt::skip]
    let request: Vec<u8> = vec![
        // nlmsghdr: length 36, family ID 0x37, NLM_F_REQUEST,
        // sequence 502, port ID 0
        0x24, 0x00, 0x00, 0x00, 0x37, 0x00, 0x01, 0x00,
        0xf6, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5599
        0x06, 0x00, 0x01, 0x00, 0x15, 0xdf, 0x00, 0x00,
    ];
    assert_netlink_round_trip(
        &request,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5599),
            ],
        ),
    );

    #[rustfmt::skip]
    let reply: Vec<u8> = vec![
        // nlmsghdr: length 84, family ID 0x37, sequence 502,
        // port ID 177357
        0x54, 0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00,
        0xf6, 0x01, 0x00, 0x00, 0xcd, 0xb4, 0x02, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5599
        0x06, 0x00, 0x01, 0x00, 0x15, 0xdf, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 0
        0x06, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: 0
        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 0
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 0.0.0.0
        0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_PEER_V4: 0.0.0.0
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_netlink_round_trip(
        &reply,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5599),
                FouAttribute::PeerPort(0),
                FouAttribute::IpProtocol(FouIpProtocol::NoProtocol),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::IfIndex(0),
                FouAttribute::LocalV4(Ipv4Addr::UNSPECIFIED),
                FouAttribute::PeerV4(Ipv4Addr::UNSPECIFIED),
            ],
        ),
    );
}

// Payload of the FOU_CMD_GET GUE reply captured above. A request carrying an
// empty IP protocol would fail the kernel policy, but emission must preserve
// reply values without context-specific validation.
#[test]
fn test_emission_does_not_enforce_request_policy() {
    #[rustfmt::skip]
    let captured_payload: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_GET, version 1
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5599
        0x06, 0x00, 0x01, 0x00, 0x15, 0xdf, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 0
        0x06, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: 0
        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 0
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 0.0.0.0
        0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_PEER_V4: 0.0.0.0
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let message = FouMessage::from_parts(
        FouCmd::Get,
        vec![
            FouAttribute::Family(FouAddressFamily::Ipv4),
            FouAttribute::Port(5599),
            FouAttribute::PeerPort(0),
            FouAttribute::IpProtocol(FouIpProtocol::NoProtocol),
            FouAttribute::EncapType(FouEncapType::Gue),
            FouAttribute::IfIndex(0),
            FouAttribute::LocalV4(Ipv4Addr::UNSPECIFIED),
            FouAttribute::PeerV4(Ipv4Addr::UNSPECIFIED),
        ],
    );

    let mut emitted = Vec::new();
    let header = GenlHeader {
        cmd: u8::from(FouCmd::Get),
        version: FouMessage::outbound_version(),
    };
    header.emit(&mut emitted).unwrap();
    message.emit(&mut emitted).unwrap();
    assert_eq!(emitted, native_generic_capture(&captured_payload));
}

// Complete nlmon capture from Linux 7.3.9 of an explicit FOU_CMD_GET request
// using generic netlink version 2 and the kernel's version 1 reply. The
// kernel accepted the request and preserved no alternate version semantics.
#[test]
fn test_netlink_kernel_nonstandard_version_round_trip() {
    #[rustfmt::skip]
    let request: Vec<u8> = vec![
        // nlmsghdr: length 36, family ID 0x37, NLM_F_REQUEST,
        // sequence 504, port ID 0
        0x24, 0x00, 0x00, 0x00, 0x37, 0x00, 0x01, 0x00,
        0xf8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 2
        0x03, 0x02, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5599
        0x06, 0x00, 0x01, 0x00, 0x15, 0xdf, 0x00, 0x00,
    ];
    assert_netlink_round_trip_with_version(
        &request,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5599),
            ],
        ),
        2,
    );

    #[rustfmt::skip]
    let reply: Vec<u8> = vec![
        // nlmsghdr: length 84, family ID 0x37, sequence 504,
        // port ID 177357
        0x54, 0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00,
        0xf8, 0x01, 0x00, 0x00, 0xcd, 0xb4, 0x02, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5599
        0x06, 0x00, 0x01, 0x00, 0x15, 0xdf, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 0
        0x06, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: 0
        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 0
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 0.0.0.0
        0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_PEER_V4: 0.0.0.0
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_netlink_round_trip(
        &reply,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5599),
                FouAttribute::PeerPort(0),
                FouAttribute::IpProtocol(FouIpProtocol::NoProtocol),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::IfIndex(0),
                FouAttribute::LocalV4(Ipv4Addr::UNSPECIFIED),
                FouAttribute::PeerV4(Ipv4Addr::UNSPECIFIED),
            ],
        ),
    );
}

// Complete nlmon capture from Linux 7.3.9 of an explicit FOU_CMD_GET request
// carrying NLA_F_NET_BYTEORDER on FOU_ATTR_PORT and the canonical bare-kind
// reply. The kernel accepted the request, and emission does not retain the
// redundant flag.
#[test]
fn test_netlink_kernel_network_byteorder_flag_canonicalized() {
    #[rustfmt::skip]
    let request: Vec<u8> = vec![
        // nlmsghdr: length 36, family ID 0x37, NLM_F_REQUEST,
        // sequence 503, port ID 0
        0x24, 0x00, 0x00, 0x00, 0x37, 0x00, 0x01, 0x00,
        0xf7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT | NLA_F_NET_BYTEORDER: 5598
        0x06, 0x00, 0x01, 0x40, 0x15, 0xde, 0x00, 0x00,
    ];
    let request = native_netlink_capture(&request);
    let parsed =
        NetlinkMessage::<GenlMessage<FouMessage>>::deserialize(&request)
            .unwrap();
    let mut expected_inner = GenlMessage::from_payload(FouMessage::from_parts(
        FouCmd::Get,
        vec![
            FouAttribute::Family(FouAddressFamily::Ipv4),
            FouAttribute::Port(5598),
        ],
    ));
    expected_inner.set_resolved_family_id(CAPTURED_FAMILY_ID);
    assert_eq!(parsed.payload, NetlinkPayload::InnerMessage(expected_inner));

    #[rustfmt::skip]
    let canonical_request: Vec<u8> = vec![
        // nlmsghdr: length 36, family ID 0x37, NLM_F_REQUEST,
        // sequence 503, port ID 0
        0x24, 0x00, 0x00, 0x00, 0x37, 0x00, 0x01, 0x00,
        0xf7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5598
        0x06, 0x00, 0x01, 0x00, 0x15, 0xde, 0x00, 0x00,
    ];
    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, native_netlink_capture(&canonical_request));

    #[rustfmt::skip]
    let reply: Vec<u8> = vec![
        // nlmsghdr: length 84, family ID 0x37, sequence 503,
        // port ID 177357
        0x54, 0x00, 0x00, 0x00, 0x37, 0x00, 0x00, 0x00,
        0xf7, 0x01, 0x00, 0x00, 0xcd, 0xb4, 0x02, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5598
        0x06, 0x00, 0x01, 0x00, 0x15, 0xde, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 0
        0x06, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: UDP (17)
        0x05, 0x00, 0x03, 0x00, 0x11, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_DIRECT
        0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 0
        0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 0.0.0.0
        0x08, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_PEER_V4: 0.0.0.0
        0x08, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_netlink_round_trip(
        &reply,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5598),
                FouAttribute::PeerPort(0),
                FouAttribute::IpProtocol(FouIpProtocol::Protocol(
                    IpProtocol::Udp,
                )),
                FouAttribute::EncapType(FouEncapType::Direct),
                FouAttribute::IfIndex(0),
                FouAttribute::LocalV4(Ipv4Addr::UNSPECIFIED),
                FouAttribute::PeerV4(Ipv4Addr::UNSPECIFIED),
            ],
        ),
    );
}

// Complete nlmon capture from Linux 7.3.9 of a raw FOU_CMD_ADD request
// carrying FOU_ATTR_REMCSUM_NOPARTIAL. The packet includes the netlink header
// and the dynamically assigned family ID.
#[test]
fn test_netlink_kernel_add_request_round_trip() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        // nlmsghdr: length 80, family ID 0x37, NLM_F_REQUEST | NLM_F_ACK,
        // sequence 101, port ID 141302
        0x50, 0x00, 0x00, 0x00, 0x37, 0x00, 0x05, 0x00,
        0x65, 0x00, 0x00, 0x00, 0xf6, 0x27, 0x02, 0x00,
        // genlmsghdr: FOU_CMD_ADD, version 1
        0x01, 0x01, 0x00, 0x00,
        // FOU_ATTR_PORT: 5557
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb5, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_REMCSUM_NOPARTIAL
        0x04, 0x00, 0x05, 0x00,
        // FOU_ATTR_LOCAL_V4: 192.0.2.10
        0x08, 0x00, 0x06, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        // FOU_ATTR_PEER_V4: 192.0.2.20
        0x08, 0x00, 0x08, 0x00, 0xc0, 0x00, 0x02, 0x14,
        // FOU_ATTR_PEER_PORT: 6666
        0x06, 0x00, 0x0a, 0x00, 0x1a, 0x0a, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 3
        0x08, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x00, 0x00,
    ];

    assert_netlink_round_trip(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Add,
            vec![
                FouAttribute::Port(5557),
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::RemCsumNoPartial,
                FouAttribute::LocalV4(Ipv4Addr::new(192, 0, 2, 10)),
                FouAttribute::PeerV4(Ipv4Addr::new(192, 0, 2, 20)),
                FouAttribute::PeerPort(6666),
                FouAttribute::IfIndex(3),
            ],
        ),
    );
}

// Complete nlmon capture from Linux 7.3.9 of the FOU_CMD_GET reply for the
// listener in `test_netlink_kernel_add_request_round_trip`.
#[test]
fn test_netlink_kernel_reply_round_trip() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        // nlmsghdr: length 88, family ID 0x37, NLM_F_MULTI, sequence 0,
        // port ID 141303
        0x58, 0x00, 0x00, 0x00, 0x37, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xf7, 0x27, 0x02, 0x00,
        // genlmsghdr: FOU_CMD_GET, version 1
        0x03, 0x01, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_PORT: 5557
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb5, 0x00, 0x00,
        // FOU_ATTR_PEER_PORT: 6666
        0x06, 0x00, 0x0a, 0x00, 0x1a, 0x0a, 0x00, 0x00,
        // FOU_ATTR_IPPROTO: 0
        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_GUE
        0x05, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_IFINDEX: 3
        0x08, 0x00, 0x0b, 0x00, 0x03, 0x00, 0x00, 0x00,
        // FOU_ATTR_REMCSUM_NOPARTIAL
        0x04, 0x00, 0x05, 0x00,
        // FOU_ATTR_LOCAL_V4: 192.0.2.10
        0x08, 0x00, 0x06, 0x00, 0xc0, 0x00, 0x02, 0x0a,
        // FOU_ATTR_PEER_V4: 192.0.2.20
        0x08, 0x00, 0x08, 0x00, 0xc0, 0x00, 0x02, 0x14,
    ];

    assert_netlink_round_trip(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::Port(5557),
                FouAttribute::PeerPort(6666),
                FouAttribute::IpProtocol(FouIpProtocol::NoProtocol),
                FouAttribute::EncapType(FouEncapType::Gue),
                FouAttribute::IfIndex(3),
                FouAttribute::RemCsumNoPartial,
                FouAttribute::LocalV4(Ipv4Addr::new(192, 0, 2, 10)),
                FouAttribute::PeerV4(Ipv4Addr::new(192, 0, 2, 20)),
            ],
        ),
    );
}

// Complete nlmon capture from Linux 7.3.9 of the request sent by:
//
//   ip fou del port 5558 local 127.0.0.1
//
// The listener was created by `ip fou add port 5558 ipproto 17 local
// 127.0.0.1` before the capture.
#[test]
fn test_netlink_kernel_del_request_round_trip() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        // nlmsghdr: length 52, family ID 0x37, NLM_F_REQUEST | NLM_F_ACK,
        // sequence 1797602156, port ID 0
        0x34, 0x00, 0x00, 0x00, 0x37, 0x00, 0x05, 0x00,
        0x6c, 0x3b, 0x25, 0x6b, 0x00, 0x00, 0x00, 0x00,
        // genlmsghdr: FOU_CMD_DEL, version 1
        0x02, 0x01, 0x00, 0x00,
        // FOU_ATTR_PORT: 5558
        0x06, 0x00, 0x01, 0x00, 0x15, 0xb6, 0x00, 0x00,
        // FOU_ATTR_TYPE: FOU_ENCAP_DIRECT
        0x05, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
        // FOU_ATTR_AF: AF_INET
        0x05, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00,
        // FOU_ATTR_LOCAL_V4: 127.0.0.1
        0x08, 0x00, 0x06, 0x00, 0x7f, 0x00, 0x00, 0x01,
    ];

    assert_netlink_round_trip(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Del,
            vec![
                FouAttribute::Port(5558),
                FouAttribute::EncapType(FouEncapType::Direct),
                FouAttribute::Family(FouAddressFamily::Ipv4),
                FouAttribute::LocalV4(Ipv4Addr::LOCALHOST),
            ],
        ),
    );
}

// nlmon capture of the request sent by `ip fou show`.
#[test]
fn test_parse_kernel_dump_request() {
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_GET, version 1
    ];

    assert_parse_and_emit(&raw, &FouMessage::new(FouCmd::Get));
}

#[test]
fn test_default_message() {
    assert_eq!(FouMessage::default(), FouMessage::new(FouCmd::Unspec));
    assert_eq!(FouEncapType::default(), FouEncapType::Unspec);
    assert_eq!(FouAddressFamily::default(), FouAddressFamily::Unspec);
}

#[test]
fn test_message_constructors() {
    let attributes = vec![FouAttribute::Port(5555)];
    assert_eq!(
        FouMessage::new(FouCmd::Add).with_attributes(attributes.clone()),
        FouMessage::from_parts(FouCmd::Add, attributes)
    );
}

#[test]
fn test_enum_conversions() {
    assert_eq!(FouCmd::from(0), FouCmd::Unspec);
    assert_eq!(u8::from(FouCmd::Unspec), 0);
    assert_eq!(FouCmd::from(1), FouCmd::Add);
    assert_eq!(u8::from(FouCmd::Add), 1);
    assert_eq!(FouCmd::from(2), FouCmd::Del);
    assert_eq!(u8::from(FouCmd::Del), 2);
    assert_eq!(FouCmd::from(3), FouCmd::Get);
    assert_eq!(u8::from(FouCmd::Get), 3);
    assert_eq!(FouCmd::from(4), FouCmd::Other(4));
    assert_eq!(u8::from(FouCmd::Other(4)), 4);

    assert_eq!(FouEncapType::from(0), FouEncapType::Unspec);
    assert_eq!(u8::from(FouEncapType::Unspec), 0);
    assert_eq!(FouEncapType::from(1), FouEncapType::Direct);
    assert_eq!(u8::from(FouEncapType::Direct), 1);
    assert_eq!(FouEncapType::from(2), FouEncapType::Gue);
    assert_eq!(u8::from(FouEncapType::Gue), 2);
    assert_eq!(FouEncapType::from(3), FouEncapType::Other(3));
    assert_eq!(u8::from(FouEncapType::Other(3)), 3);

    assert_eq!(FouAddressFamily::from(0), FouAddressFamily::Unspec);
    assert_eq!(u8::from(FouAddressFamily::Unspec), 0);
    assert_eq!(FouAddressFamily::from(2), FouAddressFamily::Ipv4);
    assert_eq!(u8::from(FouAddressFamily::Ipv4), 2);
    assert_eq!(FouAddressFamily::from(10), FouAddressFamily::Ipv6);
    assert_eq!(u8::from(FouAddressFamily::Ipv6), 10);
    assert_eq!(FouAddressFamily::from(99), FouAddressFamily::Other(99));
    assert_eq!(u8::from(FouAddressFamily::Other(99)), 99);

    assert_eq!(FouIpProtocol::from(0), FouIpProtocol::NoProtocol);
    assert_eq!(u8::try_from(FouIpProtocol::NoProtocol), Ok(0));
    assert_eq!(
        FouIpProtocol::from(17),
        FouIpProtocol::Protocol(IpProtocol::Udp)
    );
    assert_eq!(
        u8::try_from(FouIpProtocol::Protocol(IpProtocol::Udp)),
        Ok(17)
    );
}

#[test]
fn test_enum_conversions_preserve_every_u8() {
    for value in u8::MIN..=u8::MAX {
        assert_eq!(u8::from(FouCmd::from(value)), value);
        assert_eq!(u8::from(FouEncapType::from(value)), value);
        assert_eq!(u8::from(FouAddressFamily::from(value)), value);
        assert_eq!(u8::try_from(FouIpProtocol::from(value)), Ok(value));
    }
}

#[test]
fn test_no_protocol_has_one_meaning() {
    assert_eq!(FouIpProtocol::from(0), FouIpProtocol::NoProtocol);
    assert_eq!(
        FouIpProtocol::from(IpProtocol::Hopopts),
        FouIpProtocol::NoProtocol
    );
    assert_eq!(
        FouIpProtocol::Protocol(IpProtocol::Hopopts),
        FouIpProtocol::NoProtocol
    );
    assert_eq!(
        FouIpProtocol::from(IpProtocol::Other(0)),
        FouIpProtocol::NoProtocol
    );
}

#[test]
fn test_unspec_command_round_trip() {
    assert_parse_and_emit(&[0x00, 0x01, 0x00, 0x00], &FouMessage::default());
}

#[test]
fn test_unknown_ip_protocol_round_trip() {
    let raw = emit_nla(3, &[253]);
    let parsed = FouAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(
        parsed,
        FouAttribute::IpProtocol(FouIpProtocol::Protocol(IpProtocol::Other(
            253
        )))
    );

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_ip_protocol_rejects_unrepresentable_value() {
    for protocol in [
        FouIpProtocol::Protocol(IpProtocol::Mptcp),
        FouIpProtocol::Protocol(IpProtocol::Other(-1)),
        FouIpProtocol::Protocol(IpProtocol::Other(256)),
    ] {
        let mut emitted = Vec::new();
        let error = FouAttribute::IpProtocol(protocol)
            .emit(&mut emitted)
            .unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert!(emitted.is_empty());
    }
}

#[test]
fn test_unknown_command_round_trip() {
    assert_parse_and_emit(&[42, 1, 0, 0], &FouMessage::new(FouCmd::Other(42)));
}

#[test]
fn test_unknown_attribute_round_trip() {
    let raw: Vec<u8> = vec![
        0x03, 0x01, 0x00, 0x00, // genlmsghdr: FOU_CMD_GET, version 1
        0x07, 0x00, 0x63, 0x00, 0x01, 0x02, 0x03, 0x00,
    ];
    assert_capture_parse_and_emit(
        &raw,
        &FouMessage::from_parts(
            FouCmd::Get,
            vec![FouAttribute::Other(DefaultNla::new(99, vec![1, 2, 3]))],
        ),
    );
}

#[test]
fn test_attribute_type_flags() {
    let raw = emit_nla(1 | NLA_F_NET_BYTEORDER, &5555u16.to_be_bytes());
    let parsed = FouAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, FouAttribute::Port(5555));

    let mut emitted_port = Vec::new();
    parsed.emit(&mut emitted_port).unwrap();
    assert_eq!(emitted_port, emit_nla(1, &5555u16.to_be_bytes()));

    let kind = NLA_F_NESTED | NLA_F_NET_BYTEORDER | 100;
    let attribute = FouAttribute::Other(DefaultNla::new(kind, vec![1, 2, 3]));
    assert_eq!(attribute.kind(), kind);
    let mut emitted = Vec::new();
    attribute.emit(&mut emitted).unwrap();
    assert_eq!(NlaBuffer::new(&emitted).unwrap().kind(), kind);
}

#[test]
fn test_other_rejects_known_attribute_kinds() {
    for kind in 1..=11 {
        for flags in [0, NLA_F_NESTED, NLA_F_NET_BYTEORDER] {
            let attribute =
                FouAttribute::Other(DefaultNla::new(kind | flags, vec![1]));
            let mut emitted = Vec::new();
            let error = attribute.emit(&mut emitted).unwrap_err();
            assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
            assert!(emitted.is_empty());
        }
    }
}

#[test]
fn test_remcsum_nopartial_rejects_nonempty_payloads() {
    for payload in [&[0][..], &[0, 0][..]] {
        let raw = emit_nla(5, payload);
        let error =
            FouAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap_err();
        assert_eq!(error.kind(), DecodeErrorKind::InvalidLength);
    }
}

#[test]
fn test_known_attribute_payload_lengths() {
    for (kind, payload) in [
        (1, &[0][..]),
        (1, &[0, 0, 0][..]),
        (2, &[][..]),
        (2, &[0, 0][..]),
        (3, &[][..]),
        (3, &[0, 0][..]),
        (4, &[][..]),
        (4, &[0, 0][..]),
        (6, &[0, 0, 0][..]),
        (6, &[0, 0, 0, 0, 0][..]),
        (7, &[0; 15][..]),
        (7, &[0; 17][..]),
        (8, &[0, 0, 0][..]),
        (8, &[0, 0, 0, 0, 0][..]),
        (9, &[0; 15][..]),
        (9, &[0; 17][..]),
        (10, &[0][..]),
        (10, &[0, 0, 0][..]),
        (11, &[0, 0, 0][..]),
        (11, &[0, 0, 0, 0, 0][..]),
    ] {
        let raw = emit_nla(kind, payload);
        assert!(
            FouAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_err(),
            "accepted NLA kind {kind} with {} payload bytes",
            payload.len()
        );
    }
}

#[test]
fn test_ifindex_uses_native_endian() {
    for value in [0, 42, -1, i32::MIN, i32::MAX] {
        let raw = emit_nla(11, &value.to_ne_bytes());
        let parsed =
            FouAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(parsed, FouAttribute::IfIndex(value));

        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }
}

#[test]
fn test_family_name() {
    assert_eq!(FouMessage::family_name(), "fou");
}
