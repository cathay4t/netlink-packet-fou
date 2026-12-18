# TODO

- Decide whether GUE dump replies carrying `FOU_ATTR_IPPROTO = 0` should keep
  mapping to `IpProtocol::Hopopts` or use a FOU-specific type with an explicit
  no-protocol variant.
- Decide whether to rename `FouEncap` to `FouEncapType` and the
  `FouAttribute::Encap` variant to `Type`, matching the kernel spec's
  `encap-type` name.
- Decide whether `FouAddressFamily` should expose `Unspec` for `AF_UNSPEC`
  instead of mapping zero to `Other(0)`. The kernel rejects zero for FOU
  listeners, so keeping `Other(0)` distinguishes unsupported values from
  explicit protocol constants.
- Decide whether `FouAttribute::Other(DefaultNla)` should reject raw
  attributes whose bare kind matches a known FOU attribute. Keeping it open
  preserves raw wire data, while validation prevents callers from emitting
  malformed known attributes.
- Decide whether message emission should validate per-command kernel policy.
  The same attribute enum is used for requests and replies, and kernel replies
  legitimately contain values such as `Ipproto(0)` that request validation
  would reject.
- Decide whether parsing should require generic netlink family version 1.
  The outer `GenlMessage` preserves the received version, so rejecting other
  versions would trade strict validation for forward compatibility.
- Update `nl-fou` to use `FouMessage::from_parts` or `with_attributes` instead
  of struct literals before releasing the non-exhaustive message API.
