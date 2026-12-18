# TODO

## Public API

- Decide whether parsing should require generic netlink family version 1.
  The outer `GenlMessage` preserves the received version, so rejecting other
  versions would trade strict validation for forward compatibility.
- Update `nl-fou` for the non-exhaustive message API and the renamed and typed
  `FouEncapType`, `FouAttribute::EncapType`, `RemCsumNoPartial`, and
  `IpProtocol` fields. Its configuration API currently stores `ipproto` as
  `Option<u8>`.

## Validation and capture coverage

- Run the hard-coded capture fixtures on a big-endian target. They are gated on
  little-endian builds, while the dynamic `ifindex` test remains portable.
- Decide whether known attributes carrying `NLA_F_NET_BYTEORDER` should retain
  that flag when emitted. Parsing accepts it through `kind_bare()`, while
  emission currently writes the canonical bare type observed in nlmon captures.
