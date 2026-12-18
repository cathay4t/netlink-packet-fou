# TODO

- Decide whether GUE dump replies carrying `FOU_ATTR_IPPROTO = 0` should keep
  mapping to `IpProtocol::Hopopts` or use a FOU-specific type with an explicit
  no-protocol variant.
- Decide whether `FouAttribute::Other(DefaultNla)` should reject raw
  attributes whose bare kind matches a known FOU attribute. Keeping it open
  preserves raw wire data, while validation prevents callers from emitting
  malformed known attributes.
- Decide whether message emission should validate per-command kernel policy.
  The same attribute enum is used for requests and replies, and kernel replies
  legitimately contain values such as `IpProtocol::Hopopts` that request
  validation would reject.
- Decide whether parsing should require generic netlink family version 1.
  The outer `GenlMessage` preserves the received version, so rejecting other
  versions would trade strict validation for forward compatibility.
- Update `nl-fou` for the non-exhaustive message API and the renamed and typed
  `FouEncapType`, `FouAttribute::EncapType`, `RemCsumNoPartial`, and
  `IpProtocol` fields. Its configuration API currently stores `ipproto` as
  `Option<u8>`.
