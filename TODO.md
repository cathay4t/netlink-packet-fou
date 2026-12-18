# TODO

- Decide whether `FouAttribute::Ipproto(u8)` should use
  `netlink_packet_core::IpProtocol` and whether public acronyms such as
  `Ipproto` and `RemcsumNopartial` should be normalized. This is an API-breaking
  change and should be coordinated with `nl-fou`.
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
