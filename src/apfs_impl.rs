use crate::filesystem::{DirectoryCommon, File, FileCommon, FileIdentity, FileKind, Filesystem};
use exhume_apfs::decmpfs::{self, Algorithm, DecodeLimits, Storage as DecmpfsStorage};
use exhume_apfs::{
    APFS, ApfsVolumeSuperblock, DirEntry, FileReader, FsTree, INODE_HAS_UNCOMPRESSED_SIZE,
    InodeVal, XattrRecord, XattrStorage, apfs_kind, is_dir_mode,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::error::Error;
use std::io::{Read, Seek};
use std::path::Path;

const PACKED_INODE_MASK: u64 = 0x00ff_ffff_ffff_ffff;

#[derive(Debug, Clone)]
pub struct ApfsFileRecord {
    pub fs_index: u32,
    pub inode_id: u64,
    pub inode: InodeVal,
    /// Extended attributes owned by this inode. Stream-backed values remain
    /// lazy and are resolved only when explicitly read.
    pub xattrs: Vec<XattrRecord>,
}

#[derive(Debug, Clone)]
pub struct ApfsDirectoryEntry {
    pub fs_index: u32,
    pub inode_id: u64,
    pub name: String,
    pub raw_id: u64,
    pub flags: u16,
    pub date_added: u64,
}

struct WalkCache {
    fs_index: u32,
    inodes: HashMap<u64, InodeVal>,
    directories: HashMap<u64, Vec<DirEntry>>,
    xattrs: HashMap<u64, Vec<XattrRecord>>,
}

/// APFS access over the bytes supplied by the acquisition reader.
///
/// Payload reads do not perform APFS decryption. They retain crypto metadata and
/// expose stored extent bytes, which acquisition tools may already have decrypted.
/// Native encrypted payloads remain ciphertext; AppleFSCompression reads still
/// require valid compression metadata and data.
pub struct ApfsFs<T: Read + Seek> {
    pub apfs: APFS<T>,
    pub volume: ApfsVolumeSuperblock,
    pub root_inode_id: u64,
    pub valid_volumes: Vec<(ApfsVolumeSuperblock, u64)>, // (volume, root_inode_id)
    cached_trees: std::collections::HashMap<u32, FsTree>,
    content_reader: Option<((u32, u64), FileReader)>,
    walk_cache: Option<WalkCache>,
}

impl<T: Read + Seek> ApfsFs<T> {
    fn walk_cached_record(&self, inode_id: u64) -> Option<ApfsFileRecord> {
        let cache = self.walk_cache.as_ref()?;
        let inode = cache.inodes.get(&inode_id)?.clone();
        let xattrs = cache
            .xattrs
            .get(&inode_id)
            .or_else(|| cache.xattrs.get(&inode.private_id))
            .cloned()
            .unwrap_or_default();
        Some(ApfsFileRecord {
            fs_index: cache.fs_index,
            inode_id,
            inode,
            xattrs,
        })
    }

    pub fn new(mut apfs: APFS<T>) -> Result<Self, Box<dyn Error>> {
        if apfs.volumes.is_empty() {
            return Err("No APFS volumes discovered".into());
        }

        let mut vols = apfs.volumes.clone();
        vols.sort_by_key(|v| v.fs_index);

        // Prefer fs_index 0 if valid, then fallback to first valid volume.
        let mut candidates = Vec::new();
        if let Some(v0) = vols.iter().find(|v| v.fs_index == 0) {
            candidates.push(v0.clone());
        }
        for v in vols {
            if !candidates
                .iter()
                .any(|c: &ApfsVolumeSuperblock| c.fs_index == v.fs_index)
            {
                candidates.push(v);
            }
        }

        let mut valid_volumes = Vec::<(ApfsVolumeSuperblock, u64)>::new();
        for vol in candidates {
            let fst = match apfs.open_fstree_for_volume(&vol) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let Some(root_inode_id) = fst.detect_root_inode_id(&mut apfs)? else {
                continue;
            };
            valid_volumes.push((vol, root_inode_id));
        }

        if valid_volumes.is_empty() {
            return Err("Could not open any APFS volume with a valid filesystem tree".into());
        }

        let selected = valid_volumes
            .iter()
            .find(|(v, _)| v.fs_index == 0)
            .cloned()
            .unwrap_or_else(|| valid_volumes[0].clone());

        Ok(Self {
            apfs,
            volume: selected.0,
            root_inode_id: selected.1,
            valid_volumes,
            cached_trees: std::collections::HashMap::new(),
            content_reader: None,
            walk_cache: None,
        })
    }

    fn ensure_fstree(&mut self, fs_index: u32) -> Result<(), Box<dyn Error>> {
        if self.cached_trees.contains_key(&fs_index) {
            return Ok(());
        }
        let vol = self
            .volume_by_index(fs_index)
            .ok_or_else(|| format!("Volume with fs_index {} not found", fs_index))?;
        let tree = self.apfs.open_fstree_for_volume(&vol)?;
        self.cached_trees.insert(fs_index, tree);
        Ok(())
    }

    fn volume_by_index(&self, fs_index: u32) -> Option<ApfsVolumeSuperblock> {
        self.valid_volumes
            .iter()
            .find(|(v, _)| v.fs_index == fs_index)
            .map(|(v, _)| v.clone())
    }

    fn load_xattrs(
        &mut self,
        fs_index: u32,
        inode_id: u64,
        private_id: u64,
    ) -> Result<Vec<XattrRecord>, Box<dyn Error>> {
        self.ensure_fstree(fs_index)?;
        let fst = self.cached_trees.get(&fs_index).unwrap();
        let mut records = fst.xattrs_for_inode(&mut self.apfs, inode_id)?;
        if records.is_empty() && private_id != 0 && private_id != inode_id {
            records = fst.xattrs_for_inode(&mut self.apfs, private_id)?;
        }
        Ok(records)
    }

    /// Returns the parsed APFS extended-attribute descriptors for a file.
    pub fn list_xattrs<'a>(&self, file: &'a ApfsFileRecord) -> &'a [XattrRecord] {
        &file.xattrs
    }

    /// Reads one APFS extended attribute, resolving stream-backed values.
    pub fn read_xattr(
        &mut self,
        file: &ApfsFileRecord,
        name: &str,
    ) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        let Some(record) = file.xattrs.iter().find(|record| record.name == name) else {
            return Ok(None);
        };
        self.ensure_fstree(file.fs_index)?;
        let fst = self.cached_trees.get(&file.fs_index).unwrap();
        Ok(Some(fst.read_xattr_record(&mut self.apfs, record)?))
    }
}

impl FileCommon for ApfsFileRecord {
    fn id(&self) -> u64 {
        self.inode_id
    }

    fn size(&self) -> u64 {
        if self.inode.internal_flags & INODE_HAS_UNCOMPRESSED_SIZE != 0 {
            self.inode.uncompressed_size
        } else {
            self.inode
                .dstream
                .as_ref()
                .map(|d| d.size)
                .unwrap_or(self.inode.uncompressed_size)
        }
    }

    fn is_dir(&self) -> bool {
        is_dir_mode(self.inode.mode)
    }

    fn entry_kind(&self) -> FileKind {
        match self.inode.mode & 0o170000 {
            0o040000 => FileKind::Directory,
            0o100000 => FileKind::Regular,
            0o120000 => FileKind::Symlink,
            _ => FileKind::Special,
        }
    }

    fn to_string(&self) -> String {
        self.inode.metadata_table(self.inode_id)
    }

    fn to_json(&self) -> Value {
        json!({
            "fs_index": self.fs_index,
            "inode_id": self.inode_id,
            "mode": self.inode.mode,
            "size": self.size(),
            "inode": self.inode,
            "xattrs": self.xattrs.iter().map(xattr_metadata_json).collect::<Vec<_>>(),
        })
    }
}

fn xattr_metadata_json(record: &XattrRecord) -> Value {
    let storage = match &record.storage {
        XattrStorage::Embedded { data } => json!({
            "kind": "embedded",
            "size": data.len(),
            "preview": xattr_preview(data),
        }),
        XattrStorage::DataStream {
            xattr_obj_id,
            dstream,
        } => json!({
            "kind": "data_stream",
            "object_id": xattr_obj_id,
            "size": dstream.size,
            "allocated_size": dstream.alloced_size,
            "crypto_id": dstream.default_crypto_id,
        }),
        XattrStorage::Unknown { data } => json!({
            "kind": "unknown",
            "size": data.len(),
            "preview": xattr_preview(data),
        }),
    };

    let decmpfs = if record.name == "com.apple.decmpfs" {
        record.embedded_data().and_then(|data| {
            decmpfs::parse_header(data, DecodeLimits::default())
                .ok()
                .map(|header| {
                    let algorithm = match header.compression.algorithm {
                        Algorithm::Uncompressed => "uncompressed",
                        Algorithm::Zlib => "zlib",
                        Algorithm::Lzvn => "lzvn",
                        Algorithm::Lzfse => "lzfse",
                        Algorithm::Lzbitmap => "lzbitmap",
                    };
                    let storage = match header.compression.storage {
                        DecmpfsStorage::Inline => "inline",
                        DecmpfsStorage::ResourceFork => "resource_fork",
                    };
                    json!({
                        "compression_type": header.compression.raw_type,
                        "algorithm": algorithm,
                        "storage": storage,
                        "uncompressed_size": header.uncompressed_size,
                    })
                })
        })
    } else {
        None
    };

    json!({
        "name": record.name,
        "flags": format!("0x{:04x}", record.flags),
        "declared_data_len": record.declared_data_len,
        "storage": storage,
        "decmpfs": decmpfs,
    })
}

fn xattr_preview(data: &[u8]) -> Value {
    const PREVIEW_BYTES: usize = 256;
    let preview = &data[..data.len().min(PREVIEW_BYTES)];
    match std::str::from_utf8(preview) {
        Ok(text)
            if text
                .chars()
                .all(|ch| !ch.is_control() || matches!(ch, '\n' | '\r' | '\t')) =>
        {
            json!({
                "encoding": "utf8",
                "value": text,
                "truncated": preview.len() < data.len(),
            })
        }
        _ => json!({
            "encoding": "hex",
            "value": hex::encode(preview),
            "truncated": preview.len() < data.len(),
        }),
    }
}

impl DirectoryCommon for ApfsDirectoryEntry {
    fn file_id(&self) -> u64 {
        self.inode_id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn to_string(&self) -> String {
        format!(
            "{}:{} - {} (raw_id={} flags=0x{:04x})",
            self.fs_index, self.inode_id, self.name, self.raw_id, self.flags
        )
    }

    fn to_json(&self) -> Value {
        json!({
            "fs_index": self.fs_index,
            "inode_id": self.inode_id,
            "name": self.name,
            "raw_id": self.raw_id,
            "flags": format!("0x{:04x}", self.flags),
            "date_added": self.date_added,
        })
    }
}

impl<T: Read + Seek> Filesystem for ApfsFs<T> {
    type FileType = ApfsFileRecord;
    type DirectoryType = ApfsDirectoryEntry;

    fn filesystem_type(&self) -> String {
        "Apple File System".to_string()
    }

    fn path_separator(&self) -> String {
        "/".to_string()
    }

    fn record_count(&mut self) -> u64 {
        0
    }

    fn block_size(&self) -> u64 {
        self.apfs.block_size_u64()
    }

    fn get_metadata(&self) -> Result<Value, Box<dyn Error>> {
        Ok(json!({
            "container": {
                "block_size": self.apfs.nx.block_size,
                "block_count": self.apfs.nx.block_count,
                "uuid": self.apfs.nx.uuid_string(),
                "next_xid": self.apfs.nx.next_xid,
                "xp_desc_base": self.apfs.nx.xp_desc_base,
                "xp_desc_blocks": self.apfs.nx.xp_desc_blocks,
                "xp_data_base": self.apfs.nx.xp_data_base,
                "xp_data_blocks": self.apfs.nx.xp_data_blocks,
            },
            "selected_volume": self.volume,
            "root_inode_id": self.root_inode_id,
            "volumes": self.apfs.volumes,
        }))
    }

    fn get_metadata_pretty(&self) -> Result<String, Box<dyn Error>> {
        Ok(format!(
            "APFS Container\nblock_size={} block_count={} uuid={}\nSelected volume: fs_index={} oid={} xid={} root_tree_oid={} root_inode={}",
            self.apfs.nx.block_size,
            self.apfs.nx.block_count,
            self.apfs.nx.uuid_string(),
            self.volume.fs_index,
            self.volume.o.oid,
            self.volume.o.xid,
            self.volume.root_tree_oid,
            self.root_inode_id
        ))
    }

    fn get_file(&mut self, file_id: u64) -> Result<Self::FileType, Box<dyn Error>> {
        let (fs_index, inode_query, _volume) =
            if let Some((fs_idx, inode_id)) = unpack_identifier(file_id) {
                if let Some(vol) = self.volume_by_index(fs_idx) {
                    (fs_idx, inode_id, vol)
                } else {
                    (self.volume.fs_index, file_id, self.volume.clone())
                }
            } else {
                (self.volume.fs_index, file_id, self.volume.clone())
            };

        self.ensure_fstree(fs_index)?;
        let inode = {
            let fst = self.cached_trees.get(&fs_index).unwrap();
            fst.inode_by_id(&mut self.apfs, inode_query)?
        };
        if let Some(inode) = inode {
            let xattrs = self.load_xattrs(fs_index, inode_query, inode.private_id)?;
            return Ok(ApfsFileRecord {
                fs_index,
                inode_id: inode_query,
                inode,
                xattrs,
            });
        }
        let resolved = {
            let fst = self.cached_trees.get(&fs_index).unwrap();
            if let Some(inode_id) = fst.inode_id_by_private_id(&mut self.apfs, inode_query)? {
                fst.inode_by_id(&mut self.apfs, inode_id)?
                    .map(|inode| (inode_id, inode))
            } else {
                None
            }
        };
        if let Some((inode_id, inode)) = resolved {
            let xattrs = self.load_xattrs(fs_index, inode_id, inode.private_id)?;
            return Ok(ApfsFileRecord {
                fs_index,
                inode_id,
                inode,
                xattrs,
            });
        }
        Err(format!(
            "inode not found for id={} (fs_index={})",
            inode_query, fs_index
        )
        .into())
    }

    fn resolve_child(
        &mut self,
        parent: &Self::FileType,
        entry: &Self::DirectoryType,
    ) -> Result<Self::FileType, Box<dyn Error>> {
        if entry.fs_index != parent.fs_index {
            return Err(format!(
                "APFS directory entry volume {} does not match parent volume {}",
                entry.fs_index, parent.fs_index
            )
            .into());
        }
        self.get_file(pack_identifier(entry.fs_index, entry.inode_id))
    }

    fn entry_identifier(&self, _parent: &Self::FileType, entry: &Self::DirectoryType) -> u64 {
        pack_identifier(entry.fs_index, entry.inode_id)
    }

    fn file_identity(&self, file: &Self::FileType) -> FileIdentity {
        FileIdentity::new(u64::from(file.fs_index), file.inode_id, 0)
    }

    fn file_identifier(&self, file: &Self::FileType) -> u64 {
        pack_identifier(file.fs_index, file.inode_id)
    }

    fn read_file_content(&mut self, file: &Self::FileType) -> Result<Vec<u8>, Box<dyn Error>> {
        self.ensure_content_reader(file)?;
        self.content_reader
            .as_mut()
            .ok_or("APFS content reader is unavailable")?
            .1
            .read_all(&mut self.apfs)
            .map_err(content_error)
    }

    fn read_file_prefix(
        &mut self,
        file: &Self::FileType,
        length: usize,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        self.read_file_slice(file, 0, length)
    }

    fn read_file_slice(
        &mut self,
        file: &Self::FileType,
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        self.ensure_content_reader(file)?;
        self.content_reader
            .as_mut()
            .ok_or("APFS content reader is unavailable")?
            .1
            .read_range(&mut self.apfs, offset, length)
            .map_err(content_error)
    }

    fn list_dir(
        &mut self,
        inode: &Self::FileType,
    ) -> Result<Vec<Self::DirectoryType>, Box<dyn Error>> {
        if !inode.is_dir() {
            return Err("not a directory".into());
        }
        self.ensure_fstree(inode.fs_index)?;
        let fst = self.cached_trees.get(&inode.fs_index).unwrap();
        let entries: Vec<DirEntry> = fst.dir_children(&mut self.apfs, inode.inode_id)?;
        Ok(entries
            .into_iter()
            .filter_map(|e| {
                e.inode_id.map(|inode_id| ApfsDirectoryEntry {
                    fs_index: inode.fs_index,
                    inode_id,
                    name: e.name,
                    raw_id: e.raw_id,
                    flags: e.flags,
                    date_added: e.date_added,
                })
            })
            .collect())
    }

    fn record_to_file(&self, file: &Self::FileType, file_id: u64, absolute_path: &str) -> File {
        File {
            id: None,
            identifier: file_id,
            absolute_path: absolute_path.to_string(),
            name: match Path::new(absolute_path).file_name() {
                Some(name) => name.to_string_lossy().to_string(),
                None => absolute_path.to_string(),
            },
            ftype: apfs_kind(file.inode.mode).to_string(),
            size: file.size(),
            created: Some(file.inode.create_time / 1_000_000_000),
            modified: Some(file.inode.mod_time / 1_000_000_000),
            accessed: Some(file.inode.access_time / 1_000_000_000),
            permissions: Some(apfs_mode_to_string(file.inode.mode)),
            owner: Some(format!("{}", file.inode.owner)),
            group: Some(format!("{}", file.inode.group)),
            display: Some(format!(
                "[{}] - {} {} {} {} {} {}",
                file_id,
                apfs_mode_to_string(file.inode.mode),
                exhume_apfs::fmt_apfs_ns_utc(file.inode.mod_time),
                file.inode.owner,
                file.inode.group,
                file.size(),
                absolute_path
            )),
            sig_name: None,
            sig_mime: None,
            sig_exts: None,
            metadata: file.to_json(),
        }
    }

    fn get_root_file_id(&self) -> u64 {
        self.root_inode_id
    }

    fn get_file_by_path(
        &mut self,
        path: &str,
        _file_id: u64,
    ) -> Result<Self::FileType, Box<dyn Error>> {
        let mut components: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        if components.is_empty() {
            return Err("empty path".into());
        }

        // First component is "volume_N" → extract fs_index
        let vol_component = components.remove(0);
        let fs_index: u32 = if let Some(n) = vol_component.strip_prefix("volume_") {
            n.parse()
                .map_err(|_| format!("invalid volume component: {}", vol_component))?
        } else {
            return Err(format!("expected volume_N prefix, got: {}", vol_component).into());
        };

        let root_inode_id = self
            .valid_volumes
            .iter()
            .find(|(v, _)| v.fs_index == fs_index)
            .map(|(_, id)| *id)
            .ok_or_else(|| format!("no valid volume with fs_index={}", fs_index))?;

        self.ensure_fstree(fs_index)?;

        let root_inode = {
            let fst = self.cached_trees.get(&fs_index).unwrap();
            fst.inode_by_id(&mut self.apfs, root_inode_id)?
                .ok_or_else(|| format!("root inode {} not found", root_inode_id))?
        };

        let root_xattrs = self.load_xattrs(fs_index, root_inode_id, root_inode.private_id)?;
        let mut current = ApfsFileRecord {
            fs_index,
            inode_id: root_inode_id,
            inode: root_inode,
            xattrs: root_xattrs,
        };

        for component in components {
            let entries = self.list_dir(&current)?;
            let entry = entries
                .into_iter()
                .find(|e| e.name() == component)
                .ok_or_else(|| format!("path component not found: {:?}", component))?;

            self.ensure_fstree(fs_index)?;
            let inode = {
                let fst = self.cached_trees.get(&fs_index).unwrap();
                fst.inode_by_id(&mut self.apfs, entry.inode_id)?
                    .ok_or_else(|| format!("inode {} not found", entry.inode_id))?
            };
            let xattrs = self.load_xattrs(fs_index, entry.inode_id, inode.private_id)?;
            current = ApfsFileRecord {
                fs_index,
                inode_id: entry.inode_id,
                inode,
                xattrs,
            };
        }

        Ok(current)
    }

    fn walk_roots(
        &mut self,
        context: &mut crate::walk::WalkContext<'_>,
    ) -> crate::walk::WalkResult<Vec<crate::walk::WalkRoot>> {
        if self.valid_volumes.is_empty() {
            return Err(context.source_error("APFS has no valid filesystem roots"));
        }
        Ok(self
            .valid_volumes
            .iter()
            .map(|(volume, id)| crate::walk::WalkRoot {
                identifier: pack_identifier(volume.fs_index, *id),
                path: format!("/volume_{}", volume.fs_index),
            })
            .collect())
    }

    fn walk_root(
        &mut self,
        identifier: u64,
        context: &mut crate::walk::WalkContext<'_>,
    ) -> crate::walk::WalkResult<Option<Self::FileType>> {
        // Walk roots are explicitly volume-qualified, including volume zero.
        // The legacy get_file decoder treats unqualified IDs as selected-volume
        // references, so resolve against the roots advertised by walk_roots.
        let (fs_index, inode_id) = self
            .valid_volumes
            .iter()
            .find(|(volume, id)| pack_identifier(volume.fs_index, *id) == identifier)
            .map(|(volume, id)| (volume.fs_index, *id))
            .ok_or_else(|| context.source_error("invalid APFS walk root reference"))?;
        self.ensure_fstree(fs_index)
            .map_err(|error| context.source_error(error))?;
        let fst = self
            .cached_trees
            .get(&fs_index)
            .ok_or_else(|| context.source_error("APFS filesystem tree is unavailable"))?;
        context.status(format!("Scanning APFS volume {fs_index} B-Tree..."))?;
        let mut callback_error = None;
        let mut last_progress = 0usize;
        let records = fst.scan_all_records_with_xattrs(
            &mut self.apfs,
            Some(&mut |count| {
                if context.is_cancelled() {
                    return Err("APFS scan cancelled".into());
                }
                if count.saturating_sub(last_progress) >= 10_000 {
                    last_progress = count;
                    if let Err(error) =
                        context.status(format!("Scanning APFS B-Tree... {count} items processed"))
                    {
                        callback_error = Some(error);
                        return Err("APFS progress delivery failed".into());
                    }
                }
                Ok(())
            }),
        );
        if let Some(error) = callback_error {
            return Err(error);
        }
        if context.is_cancelled() {
            return Ok(None);
        }
        let (inodes, directories, xattrs) = records.map_err(|error| context.source_error(error))?;
        self.walk_cache = Some(WalkCache {
            fs_index,
            inodes,
            directories,
            xattrs,
        });
        self.walk_cached_record(inode_id)
            .map(Some)
            .ok_or_else(|| context.source_error("APFS root inode is missing"))
    }

    fn walk_child(
        &mut self,
        parent: &Self::FileType,
        entry: &Self::DirectoryType,
        context: &mut crate::walk::WalkContext<'_>,
    ) -> crate::walk::WalkResult<Option<Self::FileType>> {
        use crate::walk::*;
        if parent.fs_index != entry.fs_index {
            context.read_failure(
                WalkStage::IdentityValidation,
                WalkIssueCode::InvalidParentReference,
                WalkAction::SkipEntry,
                "APFS directory key belongs to another volume",
            )?;
            return Ok(None);
        }
        if self
            .walk_cache
            .as_ref()
            .is_none_or(|cache| cache.fs_index != parent.fs_index)
        {
            return Err(context.source_error("APFS walk cache does not match its volume"));
        }
        match self.walk_cached_record(entry.inode_id) {
            Some(record) => Ok(Some(record)),
            None => {
                context.read_failure(
                    WalkStage::RecordRead,
                    WalkIssueCode::RecordReadFailed,
                    WalkAction::SkipEntry,
                    "APFS directory references a missing inode",
                )?;
                Ok(None)
            }
        }
    }

    fn walk_directory(
        &mut self,
        record: &Self::FileType,
        context: &mut crate::walk::WalkContext<'_>,
    ) -> crate::walk::WalkResult<Vec<Self::DirectoryType>> {
        let cache = self
            .walk_cache
            .as_ref()
            .filter(|cache| cache.fs_index == record.fs_index)
            .ok_or_else(|| context.source_error("APFS walk directory cache is unavailable"))?;
        let mut entries = Vec::new();
        if let Some(children) = cache.directories.get(&record.inode_id) {
            for child in children {
                if context.is_cancelled() {
                    break;
                }
                entries.push(ApfsDirectoryEntry {
                    fs_index: record.fs_index,
                    inode_id: child.inode_id.unwrap_or(child.raw_id),
                    name: child.name.clone(),
                    raw_id: child.raw_id,
                    flags: child.flags,
                    date_added: child.date_added,
                });
            }
        }
        Ok(entries)
    }

    fn finish_walk(&mut self) {
        self.walk_cache = None;
    }
}

impl<T: Read + Seek> ApfsFs<T> {
    fn ensure_content_reader(&mut self, file: &ApfsFileRecord) -> Result<(), Box<dyn Error>> {
        let key = (file.fs_index, file.inode_id);
        if self
            .content_reader
            .as_ref()
            .is_some_and(|(cached, _)| *cached == key)
        {
            return Ok(());
        }
        self.content_reader = None;
        self.ensure_fstree(file.fs_index)?;
        let tree = self
            .cached_trees
            .get(&file.fs_index)
            .ok_or("APFS filesystem tree is unavailable")?;
        let reader = FileReader::open_with_xattrs(
            &mut self.apfs,
            tree,
            file.inode_id,
            &file.inode,
            &file.xattrs,
        )
        .map_err(content_error)?;
        self.content_reader = Some((key, reader));
        Ok(())
    }
}

// The common filesystem boundary exposes unsupported content without making
// consumers depend on APFS decoder types. Retain the decoder error as the cause.
fn content_error(error: Box<dyn Error>) -> Box<dyn Error> {
    match error.downcast::<decmpfs::DecmpfsError>() {
        Ok(error) if matches!(*error, decmpfs::DecmpfsError::UnsupportedCompressionType(_)) => {
            Box::new(std::io::Error::new(std::io::ErrorKind::Unsupported, *error))
        }
        Ok(error) => error,
        Err(error) => error,
    }
}

fn apfs_mode_to_string(mode: u16) -> String {
    let mut out = String::with_capacity(10);
    out.push(match mode & 0o170000 {
        0o040000 => 'd',
        0o100000 => '-',
        0o120000 => 'l',
        0o060000 => 'b',
        0o020000 => 'c',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '?',
    });
    for &(bit, ch) in &[
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ] {
        out.push(if (mode & bit) != 0 { ch } else { '-' });
    }
    if (mode & 0o4000) != 0 {
        out.replace_range(3..4, if (mode & 0o100) != 0 { "s" } else { "S" });
    }
    if (mode & 0o2000) != 0 {
        out.replace_range(6..7, if (mode & 0o010) != 0 { "s" } else { "S" });
    }
    if (mode & 0o1000) != 0 {
        out.replace_range(9..10, if (mode & 0o001) != 0 { "t" } else { "T" });
    }
    out
}

fn pack_identifier(fs_index: u32, inode_id: u64) -> u64 {
    ((fs_index as u64) << 56) | (inode_id & PACKED_INODE_MASK)
}

fn unpack_identifier(file_id: u64) -> Option<(u32, u64)> {
    let fs_index = (file_id >> 56) as u32;
    let inode_id = file_id & PACKED_INODE_MASK;
    if fs_index > 0 && inode_id > 0 {
        Some((fs_index, inode_id))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_identifier_preserves_non_default_volume_namespace() {
        let packed = pack_identifier(3, 42);
        assert_ne!(packed, 42);
        assert_eq!(unpack_identifier(packed), Some((3, 42)));
    }

    /// Two volumes share inode numbers and a tiny tree, but have distinct namespaces.
    fn walk_fixture() -> ApfsFs<std::io::Cursor<Vec<u8>>> {
        const BLOCK_SIZE: usize = 4096;
        fn leaf(key: &[u8], value: &[u8]) -> Vec<u8> {
            let mut block = vec![0; BLOCK_SIZE];
            block[0x20..0x22].copy_from_slice(&3u16.to_le_bytes()); // root + leaf
            block[0x24..0x28].copy_from_slice(&1u32.to_le_bytes()); // one record
            block[0x2a..0x2c].copy_from_slice(&8u16.to_le_bytes()); // variable TOC
            block[0x3a..0x3c].copy_from_slice(&(key.len() as u16).to_le_bytes());
            block[0x3c..0x3e].copy_from_slice(&(value.len() as u16).to_le_bytes());
            block[0x3e..0x40].copy_from_slice(&(value.len() as u16).to_le_bytes());
            block[0x40..0x40 + key.len()].copy_from_slice(key);
            let footer = BLOCK_SIZE - 40;
            block[footer - value.len()..footer].copy_from_slice(value);
            block[footer..footer + 4].copy_from_slice(&2u32.to_le_bytes()); // physical
            block[footer + 4..footer + 8].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
            block
        }

        let mut blocks = vec![vec![0; BLOCK_SIZE]; 6];
        let nx = &mut blocks[0];
        nx[0x20..0x24].copy_from_slice(b"NXSB");
        nx[0x24..0x28].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        nx[0x28..0x30].copy_from_slice(&6u64.to_le_bytes());
        nx[0x60..0x68].copy_from_slice(&2u64.to_le_bytes()); // next xid
        nx[0x6c..0x70].copy_from_slice(&5u32.to_le_bytes()); // checkpoint data blocks
        nx[0x78..0x80].copy_from_slice(&1u64.to_le_bytes()); // checkpoint data base
        nx[0xa0..0xa8].copy_from_slice(&7u64.to_le_bytes()); // use checkpoint volumes
        nx[0xb4..0xb8].copy_from_slice(&1u32.to_le_bytes());
        nx[0xb8..0xc0].copy_from_slice(&1u64.to_le_bytes());
        for (block_index, fs_index) in [(1, 0u32), (5, 3u32)] {
            let volume = &mut blocks[block_index];
            volume[0x10..0x18].copy_from_slice(&1u64.to_le_bytes()); // xid
            volume[0x20..0x24].copy_from_slice(b"APSB");
            volume[0x24..0x28].copy_from_slice(&fs_index.to_le_bytes());
            volume[0x80..0x88].copy_from_slice(&2u64.to_le_bytes()); // OMAP
            volume[0x88..0x90].copy_from_slice(&10u64.to_le_bytes()); // tree oid
            volume[0xf0] = fs_index as u8; // volume UUID
        }
        blocks[2][0x30..0x38].copy_from_slice(&3u64.to_le_bytes()); // OMAP tree
        let mut key = 10u64.to_le_bytes().to_vec();
        key.extend_from_slice(&1u64.to_le_bytes());
        let mut mapping = vec![0; 16];
        mapping[4..8].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        mapping[8..16].copy_from_slice(&4u64.to_le_bytes());
        blocks[3] = leaf(&key, &mapping);
        let mut inode = vec![0; 92];
        inode[0..8].copy_from_slice(&1u64.to_le_bytes()); // root parent
        inode[8..16].copy_from_slice(&2u64.to_le_bytes()); // private id
        inode[80..82].copy_from_slice(&0o040755u16.to_le_bytes());
        blocks[4] = leaf(&exhume_apfs::JKey::to_bytes(2, 3), &inode);
        let apfs = APFS::new(std::io::Cursor::new(blocks.concat())).unwrap();
        ApfsFs::new(apfs).unwrap()
    }

    #[test]
    fn walk_includes_volume_zero_when_another_volume_is_selected() {
        let mut fs = walk_fixture();
        fs.volume = fs.volume_by_index(3).unwrap();
        // Bare IDs retain their legacy meaning: an inode in the selected volume.
        assert_eq!(fs.get_file(2).unwrap().fs_index, 3);
        let mut roots = Vec::new();
        let report = fs
            .walk_fs(&crate::walk::WalkOptions::default(), &mut |event| {
                if let crate::walk::WalkEvent::File(file) = event {
                    roots.push((
                        file.absolute_path,
                        file.identifier,
                        file.metadata["fs_index"].clone(),
                    ));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(report.status, crate::walk::WalkStatus::Complete);
        assert_eq!(report.directories, 2);
        assert_eq!(
            roots,
            vec![
                ("/volume_0".into(), 2, json!(0)),
                ("/volume_3".into(), pack_identifier(3, 2), json!(3)),
            ]
        );
        assert!(fs.walk_cache.is_none());
        assert_eq!(fs.get_file(2).unwrap().fs_index, 3);
    }

    #[test]
    fn walk_reports_unreadable_volume_zero_tree() {
        let mut fs = walk_fixture();
        fs.apfs.body.get_mut().truncate(4 * 4096);
        let error = fs
            .walk_fs(&crate::walk::WalkOptions::default(), &mut |_| Ok(()))
            .unwrap_err();
        assert_eq!(error.kind, crate::walk::WalkErrorKind::Source);
        assert_eq!(error.path, "/volume_0");
        assert_eq!(error.report.status, crate::walk::WalkStatus::Failed);
        assert_eq!(error.report.discovered(), 0);
        assert!(fs.walk_cache.is_none());
    }

    fn inode_with_sizes(uncompressed_size: u64, stream_size: u64) -> InodeVal {
        InodeVal {
            parent_id: 2,
            private_id: 3,
            create_time: 0,
            mod_time: 0,
            change_time: 0,
            access_time: 0,
            internal_flags: INODE_HAS_UNCOMPRESSED_SIZE,
            nchildren_or_nlink: 1,
            default_protection_class: 0,
            write_gen_counter: 0,
            bsd_flags: exhume_apfs::BSD_UF_COMPRESSED,
            owner: 0,
            group: 0,
            mode: 0o100644,
            uncompressed_size,
            dstream: Some(exhume_apfs::JDStream {
                size: stream_size,
                alloced_size: stream_size,
                default_crypto_id: 0,
                total_bytes_written: stream_size,
                total_bytes_read: 0,
            }),
            xfields: Vec::new(),
        }
    }

    #[test]
    fn compressed_record_reports_uncompressed_size() {
        let record = ApfsFileRecord {
            fs_index: 0,
            inode_id: 3,
            inode: inode_with_sizes(643, 445),
            xattrs: Vec::new(),
        };
        assert_eq!(record.size(), 643);
    }

    #[test]
    fn shared_content_reader_preserves_volume_scope_and_error_identity() {
        fn record(fs_index: u32, inode_id: u64, kind: u32, bytes: &[u8]) -> ApfsFileRecord {
            let mut data = decmpfs::MAGIC.to_le_bytes().to_vec();
            data.extend_from_slice(&kind.to_le_bytes());
            data.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            data.push(0xff);
            data.extend_from_slice(bytes);
            ApfsFileRecord {
                fs_index,
                inode_id,
                inode: inode_with_sizes(bytes.len() as u64, 0),
                xattrs: vec![XattrRecord {
                    owner_id: inode_id,
                    name: "com.apple.decmpfs".into(),
                    flags: exhume_apfs::XATTR_DATA_EMBEDDED,
                    declared_data_len: data.len() as u16,
                    storage: XattrStorage::Embedded { data },
                }],
            }
        }
        let mut fs = walk_fixture();
        let first = record(0, 42, 13, b"hello");
        let second = record(3, 42, 13, b"world");
        assert_eq!(fs.read_file_content(&first).unwrap(), b"hello");
        assert_eq!(fs.read_file_prefix(&second, 3).unwrap(), b"wor");
        assert_eq!(fs.read_file_slice(&first, 1, 3).unwrap(), b"ell");
        assert!(fs.read_file_slice(&first, 5, 1).unwrap().is_empty());
        let unsupported = record(0, 43, 5, b"unused");
        let error = fs.read_file_prefix(&unsupported, 8).unwrap_err();
        let error = error.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(matches!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<decmpfs::DecmpfsError>(),
            Some(decmpfs::DecmpfsError::UnsupportedCompressionType(5))
        ));
        let mut foreign = record(0, 44, 13, b"other");
        foreign.xattrs[0].owner_id = 999;
        assert!(
            fs.read_file_content(&foreign)
                .unwrap_err()
                .to_string()
                .contains("do not belong")
        );
    }

    #[test]
    fn xattr_metadata_identifies_decmpfs_header() {
        let mut data = Vec::new();
        data.extend_from_slice(&decmpfs::MAGIC.to_le_bytes());
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&643u64.to_le_bytes());
        let metadata = xattr_metadata_json(&XattrRecord {
            owner_id: 3,
            name: "com.apple.decmpfs".to_string(),
            flags: exhume_apfs::XATTR_DATA_EMBEDDED,
            declared_data_len: data.len() as u16,
            storage: XattrStorage::Embedded { data },
        });

        assert_eq!(metadata["decmpfs"]["compression_type"], 8);
        assert_eq!(metadata["decmpfs"]["algorithm"], "lzvn");
        assert_eq!(metadata["decmpfs"]["storage"], "resource_fork");
        assert_eq!(metadata["decmpfs"]["uncompressed_size"], 643);
    }
}
