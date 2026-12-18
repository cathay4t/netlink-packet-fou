# TODO

## Public API

- Update `nl-fou` for the non-exhaustive message API and the renamed and typed
  `FouEncapType`, `FouAttribute::EncapType`, `RemCsumNoPartial`, and
  `IpProtocol` fields. Its configuration API currently stores `ipproto` as
  `Option<u8>`.

## Validation and capture coverage

- Run the hard-coded capture fixtures on a big-endian target. They are gated on
  little-endian builds, while the dynamic `ifindex` test remains portable.
