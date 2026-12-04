//! Descriptor/accessor consistency checks over every generated message.

use crate::generated::{self, MESSAGE_COUNT, new_message};
use crate::model::{FieldMut, FieldRef};
use crate::schema::{INLINE, Kind, NULLABLE};

fn ref_kind(r: &FieldRef<'_>) -> Option<Kind> {
    Some(match r {
        FieldRef::Str(_) => Kind::Str,
        FieldRef::OptStr(_) => Kind::OptStr,
        FieldRef::Bool(_) => Kind::Bool,
        FieldRef::OptBool(_) => Kind::OptBool,
        FieldRef::I32(_) => Kind::I32,
        FieldRef::OptI32(_) => Kind::OptI32,
        FieldRef::I64(_) => Kind::I64,
        FieldRef::OptI64(_) => Kind::OptI64,
        FieldRef::Time(_) => Kind::Time,
        FieldRef::OptTime(_) => Kind::OptTime,
        FieldRef::Qty(_) => Kind::Qty,
        FieldRef::OptQty(_) => Kind::OptQty,
        FieldRef::IntStr(_) => Kind::IntStr,
        FieldRef::OptIntStr(_) => Kind::OptIntStr,
        FieldRef::OptFields(_) => Kind::OptFields,
        FieldRef::Msg(_) => Kind::Msg,
        FieldRef::OptMsg(_) => Kind::OptMsg,
        FieldRef::StrList(_) => Kind::StrList,
        FieldRef::I32List(_) => Kind::I32List,
        FieldRef::I64List(_) => Kind::I64List,
        FieldRef::MsgList(_) => Kind::MsgList,
        FieldRef::StrMap(_) => Kind::StrMap,
        FieldRef::QtyMap(_) => Kind::QtyMap,
        FieldRef::Absent => return None,
    })
}

fn mut_kind(r: &FieldMut<'_>) -> Option<Kind> {
    Some(match r {
        FieldMut::Str(_) => Kind::Str,
        FieldMut::OptStr(_) => Kind::OptStr,
        FieldMut::Bool(_) => Kind::Bool,
        FieldMut::OptBool(_) => Kind::OptBool,
        FieldMut::I32(_) => Kind::I32,
        FieldMut::OptI32(_) => Kind::OptI32,
        FieldMut::I64(_) => Kind::I64,
        FieldMut::OptI64(_) => Kind::OptI64,
        FieldMut::Time(_) => Kind::Time,
        FieldMut::OptTime(_) => Kind::OptTime,
        FieldMut::Qty(_) => Kind::Qty,
        FieldMut::OptQty(_) => Kind::OptQty,
        FieldMut::IntStr(_) => Kind::IntStr,
        FieldMut::OptIntStr(_) => Kind::OptIntStr,
        FieldMut::OptFields(_) => Kind::OptFields,
        FieldMut::Msg(_) => Kind::Msg,
        FieldMut::OptMsg(_) => Kind::OptMsg,
        FieldMut::StrList(_) => Kind::StrList,
        FieldMut::I32List(_) => Kind::I32List,
        FieldMut::I64List(_) => Kind::I64List,
        FieldMut::MsgList(_) => Kind::MsgList,
        FieldMut::StrMap(_) => Kind::StrMap,
        FieldMut::QtyMap(_) => Kind::QtyMap,
        FieldMut::Absent => return None,
    })
}

#[test]
fn every_descriptor_matches_its_accessor() {
    let mut fields = 0;
    for id in 0..MESSAGE_COUNT {
        let mut m = new_message(id);
        let schema = generated::schema(id);
        assert_eq!(m.schema().fields.as_ptr(), schema.fields.as_ptr());
        for (i, fd) in schema.fields.iter().enumerate() {
            fields += 1;
            assert_eq!(
                ref_kind(&m.field(i)),
                Some(fd.kind),
                "{}.{i}",
                String::from_utf8_lossy(schema.name)
            );
            assert_eq!(mut_kind(&m.field_mut(i)), Some(fd.kind));
            if fd.has(INLINE) {
                assert_eq!(fd.kind, Kind::Msg);
                assert_eq!(fd.name_len, 0);
            } else {
                assert!(!schema.json_name(i).is_empty());
            }
            if fd.has(NULLABLE) {
                assert!(matches!(
                    fd.kind,
                    Kind::StrList
                        | Kind::I32List
                        | Kind::I64List
                        | Kind::MsgList
                        | Kind::StrMap
                        | Kind::QtyMap
                ));
            }
            if fd.tag != 0 {
                assert_eq!(schema.field_for_tag(u32::from(fd.tag)), Some(i));
            }
        }
        assert!(matches!(m.field(schema.fields.len()), FieldRef::Absent));
        // Proto order is strictly ascending by tag and covers every tagged field.
        let tags: Vec<u16> = schema
            .proto_order
            .iter()
            .map(|&i| schema.fields[i as usize].tag)
            .collect();
        assert!(tags.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(
            tags.len(),
            schema.fields.iter().filter(|f| f.tag != 0).count()
        );
    }
    assert_eq!(fields, generated::FIELDS.len());
}
