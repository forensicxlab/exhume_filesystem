# Exhume Filesystem

The `exhume_filesystem` documentation is maintained at [forensicxlab.com](https://www.forensicxlab.com/docs/exhume_filesystem/getting-started).

APFS payload reads expose the bytes supplied by the acquisition reader without
performing APFS decryption. Acquisitions can contain decrypted payloads while
retaining nonzero extent crypto IDs; these IDs are preserved and do not prevent
reads. Payloads that remain encrypted are returned as ciphertext. Compressed
content still requires valid AppleFSCompression metadata and data.

APFS logical content and the `decmpfs` decoder are implemented by `exhume_apfs`.
This crate delegates through its `Filesystem` adapter. In 0.8 the compatibility
`exhume_filesystem::decmpfs` module is removed; direct decoder consumers should
use `exhume_apfs::decmpfs`. Unsupported compression is exposed by the filesystem
adapter as `std::io::ErrorKind::Unsupported`, retaining the decoder error as its
cause. Indexer consumers do not need an APFS-specific dependency to classify it.
The decoder supports LZBITMAP types 13 (inline) and 14
(resource fork) using a bounded Rust decoder, including stored chunks.
Type 5 identifies generation-store deduplication rather than compression.
Automatic backing-store resolution is not implemented; reads report this
explicitly instead of returning empty or zero-filled content.
