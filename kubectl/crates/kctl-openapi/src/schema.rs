//! Schema node representation, SMP descriptors, and field-path normalization.

use crate::gvk::Gvk;

/// Kubernetes strategic merge patch strategy.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum PatchStrategy {
    /// Replace the field value wholesale.
    Replace,
    /// Merge lists or maps using `patch_merge_key` when present.
    Merge,
    /// Merge while retaining map keys absent from the patch.
    MergeRetainKeys,
}

impl PatchStrategy {
    /// Returns the upstream wire spelling for this strategy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Merge => "merge",
            Self::MergeRetainKeys => "merge,retainKeys",
        }
    }

    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Replace => 1,
            Self::Merge => 2,
            Self::MergeRetainKeys => 3,
        }
    }

    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Replace),
            2 => Some(Self::Merge),
            3 => Some(Self::MergeRetainKeys),
            _ => None,
        }
    }

    pub(crate) fn parse_wire(value: &str) -> Option<Self> {
        let mut merge = false;
        let mut retain_keys = false;
        let mut replace = false;
        for part in value.split(',') {
            match part.trim() {
                "merge" => merge = true,
                "retainKeys" => retain_keys = true,
                "replace" => replace = true,
                _ => {}
            }
        }
        if merge && retain_keys {
            Some(Self::MergeRetainKeys)
        } else if merge {
            Some(Self::Merge)
        } else if replace {
            Some(Self::Replace)
        } else {
            None
        }
    }
}

/// Public descriptor of a single schema field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FieldDescriptor {
    /// Field name relative to its parent object schema.
    pub name: String,
    /// OpenAPI type (`object`, `array`, `string`, `integer`, `number`, `boolean`).
    pub field_type: String,
    /// Human-readable field documentation.
    pub description: String,
    /// Whether the parent object requires this field.
    pub required: bool,
    /// Strategic merge patch strategy marker, when present.
    pub patch_strategy: Option<PatchStrategy>,
    /// Strategic merge patch merge key, when present.
    pub patch_merge_key: Option<String>,
    /// Referenced schema name (from `$ref`) or logical target schema, when present.
    pub target_schema: Option<String>,
}

/// Borrowed SMP descriptor returned by registry lookups.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SmpDescriptor<'a> {
    /// Strategic merge patch strategy for the field.
    pub patch_strategy: PatchStrategy,
    /// Strategic merge patch merge key for the field.
    pub patch_merge_key: Option<&'a str>,
}

/// Cross-resource name reference descriptor used by Kustomize rewriting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NameRefSpec {
    /// Canonical field path (array markers omitted) inside the source resource.
    pub field_path: String,
    /// Target resource GVK referenced by that field.
    pub target: Gvk,
}

impl NameRefSpec {
    /// Returns a borrowed view of the target GVK.
    #[must_use]
    pub fn target_gvk(&self) -> crate::gvk::GvkRef<'_> {
        self.target.as_ref()
    }
}

/// Internal recursive schema node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SchemaNode {
    pub(crate) descriptor: FieldDescriptor,
    pub(crate) fields: Vec<SchemaNode>,
    pub(crate) item: Option<Box<SchemaNode>>,
}

impl SchemaNode {
    pub(crate) fn new(descriptor: FieldDescriptor) -> Self {
        Self {
            descriptor,
            fields: Vec::new(),
            item: None,
        }
    }

    pub(crate) fn find_field(&self, name: &str) -> Option<&SchemaNode> {
        self.fields
            .binary_search_by(|node| node.descriptor.name.as_str().cmp(name))
            .ok()
            .and_then(|index| self.fields.get(index))
    }

    pub(crate) fn is_array(&self) -> bool {
        self.descriptor.field_type == "array"
    }

    pub(crate) fn lookup(&self, segments: &[String]) -> Option<&SchemaNode> {
        let mut current = self;
        for segment in segments {
            let mut object = current;
            while object.is_array() {
                object = object.item.as_deref()?;
            }
            current = object.find_field(segment)?;
        }
        Some(current)
    }

    pub(crate) fn child_fields_for_display(&self) -> &[SchemaNode] {
        let mut current = self;
        while current.is_array() {
            match current.item.as_deref() {
                Some(item) => current = item,
                None => return &[],
            }
        }
        &current.fields
    }

    pub(crate) fn sort_fields(&mut self) {
        self.fields
            .sort_by(|left, right| left.descriptor.name.cmp(&right.descriptor.name));
    }
}

/// Strips array markers such as `[]` or `[0]` from a single path segment.
pub(crate) fn segment_base(segment: &str) -> &str {
    segment
        .split_once('[')
        .map_or(segment, |(base, _tail)| base)
        .trim()
}

/// Splits a dotted path and normalizes array markers away.
pub(crate) fn normalize_path(path: &str) -> String {
    let mut out = String::new();
    for segment in path.split('.') {
        let base = segment_base(segment);
        if base.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(base);
    }
    out
}

/// Normalizes a path-segment slice into canonical segments.
pub(crate) fn normalize_segments(path: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for segment in path {
        for part in segment.split('.') {
            let base = segment_base(part);
            if !base.is_empty() {
                out.push(base.to_owned());
            }
        }
    }
    out
}

/// Normalizes a dotted path into owned segments.
pub(crate) fn path_segments(path: &str) -> Vec<String> {
    normalize_path(path)
        .split('.')
        .filter(|segment| !segment.is_empty())
        .map(str::to_owned)
        .collect()
}
