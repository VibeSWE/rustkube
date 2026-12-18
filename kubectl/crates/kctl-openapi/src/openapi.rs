//! Live OpenAPI v3 JSON ingestion and compact binary cache encoding.

use kctl_dyndoc::{DynDoc, NodeId, ParseLimits, ScratchBuf, parse_json};

use crate::error::{OpenApiError, OpenApiErrorKind, err_cold};
use crate::gvk::Gvk;
use crate::registry::{NameRefEntry, SchemaEntry, SchemaRegistry};
use crate::schema::{FieldDescriptor, NameRefSpec, PatchStrategy, SchemaNode};

/// Magic header of the compact binary schema cache.
pub const CACHE_MAGIC: &[u8; 4] = b"KOPN";
/// Current binary schema cache format version.
pub const CACHE_VERSION: u8 = 2;

const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_CACHE_NODES: usize = 1_000_000;

fn field_str<'a>(doc: &'a DynDoc, object: NodeId, key: &str) -> Option<&'a str> {
    doc.get_field(object, key)
        .and_then(|value| doc.as_str(value))
}

fn normalize_ref(reference: &str) -> String {
    reference
        .strip_prefix("#/components/schemas/")
        .map_or_else(|| reference.to_owned(), str::to_owned)
}

fn extract_schema_ref(doc: &DynDoc, node: NodeId) -> Option<String> {
    if let Some(reference) = field_str(doc, node, "$ref") {
        return Some(normalize_ref(reference));
    }
    // Kubernetes OpenAPI v3 wraps `$ref` with a sibling description in
    // `allOf: [{"$ref": "..."}]`. Keep the outer node's description and patch
    // metadata while following the referenced schema.
    let all_of_entries = doc.array(doc.get_field(node, "allOf")?)?;
    for &entry in all_of_entries {
        if doc.object(entry).is_none() {
            continue;
        }
        if let Some(reference) = field_str(doc, entry, "$ref") {
            return Some(normalize_ref(reference));
        }
    }
    None
}

fn is_required(doc: &DynDoc, required_node: Option<NodeId>, field_name: &str) -> bool {
    let Some(required_id) = required_node else {
        return false;
    };
    let Some(items) = doc.array(required_id) else {
        return false;
    };
    items
        .iter()
        .any(|&item| doc.as_str(item) == Some(field_name))
}

fn infer_field_type(doc: &DynDoc, node: NodeId) -> String {
    if doc.get_field(node, "properties").is_some() {
        "object".to_owned()
    } else if doc.get_field(node, "items").is_some() {
        "array".to_owned()
    } else if doc.get_field(node, "$ref").is_some()
        || doc.get_field(node, "allOf").is_some()
        || doc.get_field(node, "additionalProperties").is_some()
    {
        "object".to_owned()
    } else {
        String::new()
    }
}

fn parse_schema_node(
    doc: &DynDoc,
    node: NodeId,
    name: &str,
    required: bool,
    depth: usize,
) -> Result<SchemaNode, OpenApiError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(err_cold(
            OpenApiErrorKind::InvalidSchema,
            "schema nesting exceeds maximum depth",
        ));
    }
    if doc.object(node).is_none() {
        return Err(err_cold(
            OpenApiErrorKind::InvalidSchema,
            format!("schema for `{name}` is not an object"),
        ));
    }
    let field_type =
        field_str(doc, node, "type").map_or_else(|| infer_field_type(doc, node), str::to_owned);
    let description = field_str(doc, node, "description").unwrap_or("").to_owned();
    let patch_strategy =
        field_str(doc, node, "x-kubernetes-patch-strategy").and_then(PatchStrategy::parse_wire);
    let patch_merge_key = field_str(doc, node, "x-kubernetes-patch-merge-key").map(str::to_owned);
    let target_schema = extract_schema_ref(doc, node);
    let descriptor = FieldDescriptor {
        name: name.to_owned(),
        field_type,
        description,
        required,
        patch_strategy,
        patch_merge_key,
        target_schema,
    };
    let mut schema = SchemaNode::new(descriptor);
    let required_node = doc.get_field(node, "required");
    if let Some(properties_id) = doc.get_field(node, "properties") {
        let Some(entries) = doc.object(properties_id) else {
            return Err(err_cold(
                OpenApiErrorKind::InvalidSchema,
                format!("`properties` of `{name}` is not an object"),
            ));
        };
        let mut fields = Vec::with_capacity(entries.len());
        for entry in entries {
            let property_name = doc.entry_key(entry);
            fields.push(parse_schema_node(
                doc,
                entry.val,
                property_name,
                is_required(doc, required_node, property_name),
                depth + 1,
            )?);
        }
        fields.sort_by(|left, right| left.descriptor.name.cmp(&right.descriptor.name));
        schema.fields = fields;
    }
    if let Some(items_id) = doc.get_field(node, "items") {
        if doc.object(items_id).is_some() {
            schema.item = Some(Box::new(parse_schema_node(
                doc,
                items_id,
                "",
                false,
                depth + 1,
            )?));
        }
    }
    if let Some(additional_id) = doc.get_field(node, "additionalProperties") {
        if doc.object(additional_id).is_some() {
            schema.additional_properties = Some(Box::new(parse_schema_node(
                doc,
                additional_id,
                "",
                false,
                depth + 1,
            )?));
        }
    }
    Ok(schema)
}

fn extract_gvks(doc: &DynDoc, node: NodeId) -> Result<Vec<Gvk>, OpenApiError> {
    let Some(gvk_id) = doc.get_field(node, "x-kubernetes-group-version-kind") else {
        return Ok(Vec::new());
    };
    let Some(items) = doc.array(gvk_id) else {
        return Err(err_cold(
            OpenApiErrorKind::InvalidSchema,
            "x-kubernetes-group-version-kind is not an array",
        ));
    };
    let mut gvks = Vec::with_capacity(items.len());
    for &item in items {
        if doc.object(item).is_none() {
            return Err(err_cold(
                OpenApiErrorKind::InvalidSchema,
                "x-kubernetes-group-version-kind entry is not an object",
            ));
        }
        let group = field_str(doc, item, "group").unwrap_or("");
        let version = field_str(doc, item, "version").unwrap_or("");
        let kind = field_str(doc, item, "kind").unwrap_or("");
        if version.is_empty() || kind.is_empty() {
            return Err(err_cold(
                OpenApiErrorKind::InvalidSchema,
                "x-kubernetes-group-version-kind requires version and kind",
            ));
        }
        gvks.push(Gvk::new(group, version, kind));
    }
    Ok(gvks)
}

impl SchemaRegistry {
    /// Loads OpenAPI v3 `components.schemas` from JSON into this registry.
    ///
    /// Returns the number of group/version/kind entries registered or replaced.
    ///
    /// # Errors
    /// Returns [`OpenApiErrorKind::InvalidJson`] for malformed JSON and
    /// [`OpenApiErrorKind::InvalidSchema`] when the OpenAPI shape is unusable.
    pub fn load_openapi_v3_json(&mut self, json: &[u8]) -> Result<usize, OpenApiError> {
        let doc = parse_json(json, ParseLimits::default()).map_err(|error| {
            err_cold(
                OpenApiErrorKind::InvalidJson,
                format!("OpenAPI JSON parse failed: {error}"),
            )
        })?;
        let root = doc.root;
        let Some(components) = doc.get_field(root, "components") else {
            return Err(err_cold(
                OpenApiErrorKind::InvalidSchema,
                "OpenAPI document is missing `components`",
            ));
        };
        let Some(schemas_id) = doc.get_field(components, "schemas") else {
            return Err(err_cold(
                OpenApiErrorKind::InvalidSchema,
                "OpenAPI document is missing `components.schemas`",
            ));
        };
        let Some(schema_entries) = doc.object(schemas_id) else {
            return Err(err_cold(
                OpenApiErrorKind::InvalidSchema,
                "OpenAPI `components.schemas` is not an object",
            ));
        };
        let mut parsed: Vec<(Gvk, SchemaNode)> = Vec::new();
        let mut parsed_schemas: Vec<(String, SchemaNode)> = Vec::new();
        for entry in schema_entries {
            let schema_name = doc.entry_key(entry);
            let schema_id = entry.val;
            if doc.object(schema_id).is_none() {
                continue;
            }
            let gvks = extract_gvks(&doc, schema_id)?;
            let root_node = parse_schema_node(&doc, schema_id, schema_name, false, 0)?;
            for gvk in gvks {
                let mut cloned = root_node.clone();
                cloned.descriptor.name.clone_from(&gvk.kind);
                if cloned.descriptor.field_type.is_empty() {
                    "object".clone_into(&mut cloned.descriptor.field_type);
                }
                parsed.push((gvk, cloned));
            }
            parsed_schemas.push((schema_name.to_owned(), root_node));
        }
        let count = parsed.len();
        for (gvk, root) in parsed {
            self.insert_schema(gvk, root);
        }
        for (name, root) in parsed_schemas {
            self.schemas.insert(name, root);
        }
        Ok(count)
    }

    /// Encodes this registry into a compact length-prefixed binary cache.
    pub fn encode_cache(&self, out: &mut ScratchBuf) {
        out.reset();
        out.push_bytes(CACHE_MAGIC);
        out.push_byte(CACHE_VERSION);
        write_varint(out, u64::try_from(self.entries.len()).unwrap_or(u64::MAX));
        for entry in &self.entries {
            encode_gvk(out, &entry.gvk);
            encode_node(out, &entry.root);
        }
        write_varint(out, u64::try_from(self.name_refs.len()).unwrap_or(u64::MAX));
        for entry in &self.name_refs {
            encode_gvk(out, &entry.gvk);
            write_str(out, &entry.spec.field_path);
            encode_gvk(out, &entry.spec.target);
        }
        write_varint(out, u64::try_from(self.schemas.len()).unwrap_or(u64::MAX));
        for (name, root) in &self.schemas {
            write_str(out, name);
            encode_node(out, root);
        }
    }

    /// Decodes a compact binary cache produced by [`Self::encode_cache`].
    ///
    /// # Errors
    /// Returns [`OpenApiErrorKind::InvalidCache`] when the header, structure,
    /// lengths, or payload bytes are corrupt, unsupported, or truncated.
    pub fn decode_cache(bytes: &[u8]) -> Result<Self, OpenApiError> {
        let mut reader = Reader::new(bytes);
        let magic = reader.read_exact(CACHE_MAGIC.len())?;
        if magic != CACHE_MAGIC {
            return Err(err_cold(
                OpenApiErrorKind::InvalidCache,
                "cache magic header mismatch",
            ));
        }
        let version = reader.read_byte()?;
        if version != CACHE_VERSION {
            return Err(err_cold(
                OpenApiErrorKind::InvalidCache,
                format!("unsupported cache version {version}"),
            ));
        }
        let entry_count = reader.read_len()?;
        let mut entries = Vec::new();
        for _ in 0..entry_count {
            let gvk = reader.read_gvk()?;
            let mut node_count = 0usize;
            let root = decode_node(&mut reader, 0, &mut node_count)?;
            entries.push(SchemaEntry { gvk, root });
        }
        let ref_count = reader.read_len()?;
        let mut name_refs = Vec::new();
        for _ in 0..ref_count {
            let source = reader.read_gvk()?;
            let field_path = reader.read_string()?;
            let target = reader.read_gvk()?;
            name_refs.push(NameRefEntry {
                gvk: source,
                spec: NameRefSpec { field_path, target },
            });
        }
        let schema_count = reader.read_len()?;
        let mut schemas = std::collections::BTreeMap::new();
        for _ in 0..schema_count {
            let name = reader.read_string()?;
            let mut node_count = 0usize;
            let root = decode_node(&mut reader, 0, &mut node_count)?;
            schemas.insert(name, root);
        }
        if !reader.is_empty() {
            return Err(err_cold(
                OpenApiErrorKind::InvalidCache,
                "trailing bytes after cache payload",
            ));
        }
        entries.sort_by(|left, right| left.gvk.cmp(&right.gvk));
        name_refs.sort_by(|left, right| {
            left.gvk
                .cmp(&right.gvk)
                .then_with(|| left.spec.field_path.cmp(&right.spec.field_path))
        });
        Ok(Self {
            entries,
            name_refs,
            schemas,
        })
    }
}

fn encode_gvk(out: &mut ScratchBuf, gvk: &Gvk) {
    write_str(out, &gvk.group);
    write_str(out, &gvk.version);
    write_str(out, &gvk.kind);
}

fn encode_node(out: &mut ScratchBuf, node: &SchemaNode) {
    let descriptor = &node.descriptor;
    let mut flags = 0u8;
    if descriptor.required {
        flags |= 1;
    }
    if let Some(strategy) = descriptor.patch_strategy {
        flags |= strategy.code() << 1;
    }
    if descriptor.patch_merge_key.is_some() {
        flags |= 8;
    }
    if descriptor.target_schema.is_some() {
        flags |= 16;
    }
    if node.item.is_some() {
        flags |= 32;
    }
    if node.additional_properties.is_some() {
        flags |= 64;
    }
    out.push_byte(flags);
    write_str(out, &descriptor.name);
    write_str(out, &descriptor.field_type);
    write_str(out, &descriptor.description);
    if let Some(merge_key) = descriptor.patch_merge_key.as_deref() {
        write_str(out, merge_key);
    }
    if let Some(target_schema) = descriptor.target_schema.as_deref() {
        write_str(out, target_schema);
    }
    if let Some(item) = node.item.as_deref() {
        encode_node(out, item);
    }
    if let Some(additional) = node.additional_properties.as_deref() {
        encode_node(out, additional);
    }
    write_varint(out, u64::try_from(node.fields.len()).unwrap_or(u64::MAX));
    for child in &node.fields {
        encode_node(out, child);
    }
}

fn decode_node(
    reader: &mut Reader<'_>,
    depth: usize,
    node_count: &mut usize,
) -> Result<SchemaNode, OpenApiError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(err_cold(
            OpenApiErrorKind::InvalidCache,
            "schema cache nesting exceeds maximum depth",
        ));
    }
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_CACHE_NODES {
        return Err(err_cold(
            OpenApiErrorKind::InvalidCache,
            "schema cache node count exceeds limit",
        ));
    }
    let flags = reader.read_byte()?;
    let required = flags & 1 != 0;
    let strategy_code = (flags >> 1) & 0b11;
    let patch_strategy = if strategy_code == 0 {
        None
    } else {
        Some(PatchStrategy::from_code(strategy_code).ok_or_else(|| {
            err_cold(
                OpenApiErrorKind::InvalidCache,
                "invalid patch strategy code in cache",
            )
        })?)
    };
    let name = reader.read_string()?;
    let field_type = reader.read_string()?;
    let description = reader.read_string()?;
    let patch_merge_key = if flags & 8 != 0 {
        Some(reader.read_string()?)
    } else {
        None
    };
    let target_schema = if flags & 16 != 0 {
        Some(reader.read_string()?)
    } else {
        None
    };
    let mut node = SchemaNode::new(FieldDescriptor {
        name,
        field_type,
        description,
        required,
        patch_strategy,
        patch_merge_key,
        target_schema,
    });
    if flags & 32 != 0 {
        node.item = Some(Box::new(decode_node(reader, depth + 1, node_count)?));
    }
    if flags & 64 != 0 {
        node.additional_properties = Some(Box::new(decode_node(reader, depth + 1, node_count)?));
    }
    let field_count = reader.read_len()?;
    let mut fields = Vec::with_capacity(field_count.min(1024));
    for _ in 0..field_count {
        fields.push(decode_node(reader, depth + 1, node_count)?);
    }
    node.fields = fields;
    node.sort_fields();
    Ok(node)
}

fn write_varint(out: &mut ScratchBuf, mut value: u64) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push_byte(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_str(out: &mut ScratchBuf, value: &str) {
    write_varint(out, u64::try_from(value.len()).unwrap_or(u64::MAX));
    out.push_str(value);
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_byte(&mut self) -> Result<u8, OpenApiError> {
        let byte = *self.bytes.get(self.pos).ok_or_else(|| {
            err_cold(
                OpenApiErrorKind::InvalidCache,
                "unexpected end of schema cache",
            )
        })?;
        self.pos = self.pos.saturating_add(1);
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], OpenApiError> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            err_cold(
                OpenApiErrorKind::InvalidCache,
                "schema cache length overflow",
            )
        })?;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| {
            err_cold(
                OpenApiErrorKind::InvalidCache,
                "unexpected end of schema cache",
            )
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_varint(&mut self) -> Result<u64, OpenApiError> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.read_byte()?;
            if shift > 63 || (shift == 63 && byte > 1) {
                return Err(err_cold(
                    OpenApiErrorKind::InvalidCache,
                    "varint overflows u64 in schema cache",
                ));
            }
            result |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_len(&mut self) -> Result<usize, OpenApiError> {
        let raw = self.read_varint()?;
        usize::try_from(raw).map_err(|_err| {
            err_cold(
                OpenApiErrorKind::InvalidCache,
                "cache length does not fit in usize",
            )
        })
    }

    fn read_string(&mut self) -> Result<String, OpenApiError> {
        let len = self.read_len()?;
        let bytes = self.read_exact(len)?;
        let text = std::str::from_utf8(bytes).map_err(|_err| {
            err_cold(
                OpenApiErrorKind::InvalidCache,
                "cache string is not valid UTF-8",
            )
        })?;
        Ok(text.to_owned())
    }

    fn read_gvk(&mut self) -> Result<Gvk, OpenApiError> {
        let group = self.read_string()?;
        let version = self.read_string()?;
        let kind = self.read_string()?;
        Ok(Gvk::new(group, version, kind))
    }
}
