// SPDX-License-Identifier: MIT

use netlink_packet_fou::{
    FouAddressFamily, FouAttribute, FouCmd, FouEncapType, FouIpProtocol,
    FouMessage, IpProtocol,
};

#[test]
fn public_api_is_constructible() {
    let attributes = vec![
        FouAttribute::Port(5555),
        FouAttribute::Family(FouAddressFamily::Ipv4),
        FouAttribute::IpProtocol(FouIpProtocol::from(IpProtocol::Udp)),
        FouAttribute::EncapType(FouEncapType::Direct),
        FouAttribute::RemCsumNoPartial,
    ];
    let message = FouMessage::from_parts(FouCmd::Add, attributes.clone());
    assert_eq!(
        message,
        FouMessage::new(FouCmd::Add).with_attributes(attributes)
    );
    assert_eq!(FouAddressFamily::default(), FouAddressFamily::Unspec);
    assert_eq!(FouEncapType::default(), FouEncapType::Unspec);
    assert_eq!(FouIpProtocol::default(), FouIpProtocol::NoProtocol);
}
