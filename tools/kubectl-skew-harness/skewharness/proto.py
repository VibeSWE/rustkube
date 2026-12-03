"""Minimal, schema-driven decoder for Kubernetes protobuf responses (stdlib only).

Kubernetes protobuf bodies are ``k8s\\0`` + ``runtime.Unknown{typeMeta, raw,
contentEncoding, contentType}``; ``raw`` is the object itself. Watch streams
(``;stream=watch``) are 4-byte big-endian length-prefixed frames, each a
``metav1.WatchEvent{type, object: RawExtension{raw}}``: bare (what
kube-apiserver sends) or inside an envelope whose kind must be ``WatchEvent``;
``raw`` is the object's own ``k8s\\0`` envelope.

Only the message types the harness asserts on are described (ConfigMap(List),
PartialObjectMetadata(List), Status, WatchEvent, ObjectMeta, ListMeta). Field
numbers come from k8s.io/api and k8s.io/apimachinery ``generated.proto``.
Decoded objects mirror their JSON form so the normaliser treats them alike.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import struct
from collections.abc import Callable
from typing import Any

MAGIC = b"k8s\x00"
WATCH_EVENT_TYPES = frozenset({"ADDED", "MODIFIED", "DELETED", "BOOKMARK", "ERROR"})


class ProtoError(ValueError):
    pass


# ---- wire format ------------------------------------------------------------------

def _varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = result = 0
    while True:
        if i >= len(buf):
            raise ProtoError("truncated varint")
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7
        if shift > 63:
            raise ProtoError("varint too long")


def fields(buf: bytes) -> list[tuple[int, int, Any]]:
    """[(field number, wire type, value)]; length-delimited values stay bytes."""
    out = []
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        num, wt = key >> 3, key & 7
        if num == 0:
            raise ProtoError("field number 0")
        if wt == 0:
            v, i = _varint(buf, i)
        elif wt == 1:
            if i + 8 > len(buf):
                raise ProtoError("truncated fixed64")
            v = struct.unpack("<Q", buf[i:i + 8])[0]
            i += 8
        elif wt == 2:
            n, i = _varint(buf, i)
            if i + n > len(buf):
                raise ProtoError("truncated length-delimited field")
            v = buf[i:i + n]
            i += n
        elif wt == 5:
            if i + 4 > len(buf):
                raise ProtoError("truncated fixed32")
            v = struct.unpack("<I", buf[i:i + 4])[0]
            i += 4
        else:
            raise ProtoError(f"unsupported wire type {wt}")
        out.append((num, wt, v))
    return out


def _signed(v: int) -> int:
    return v - (1 << 64) if v >= 1 << 63 else v


# ---- encoder (tests build fixtures with it) -----------------------------------------

def _enc_varint(n: int) -> bytes:
    if n < 0:
        n += 1 << 64
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def enc(num: int, value: Any) -> bytes:
    """Encode one field: int -> varint, bool -> varint, str/bytes -> length-delimited."""
    if isinstance(value, bool):
        return _enc_varint(num << 3) + _enc_varint(int(value))
    if isinstance(value, int):
        return _enc_varint(num << 3) + _enc_varint(value)
    if isinstance(value, str):
        value = value.encode()
    return _enc_varint(num << 3 | 2) + _enc_varint(len(value)) + value


def enc_map(num: int, d: dict) -> bytes:
    return b"".join(enc(num, enc(1, k) + enc(2, v)) for k, v in d.items())


def envelope(api_version: str, kind: str, raw: bytes, content_type: str = "") -> bytes:
    return MAGIC + enc(1, enc(1, api_version) + enc(2, kind)) + enc(2, raw) + (enc(4, content_type) if content_type else b"")


# ---- schema ---------------------------------------------------------------------------
#
# A schema maps field number -> (json name, decoder, repeated?).

Schema = dict[int, tuple[str, Callable[[Any], Any], bool]]


def _str(v: bytes) -> str:
    return v.decode("utf-8")


def _int(v: int) -> int:
    return _signed(v)


def _bool(v: int) -> bool:
    return bool(v)


def _b64(v: bytes) -> str:
    return base64.b64encode(v).decode()


def _msg(schema: Schema) -> Callable[[bytes], dict]:
    return lambda v: decode(v, schema)


def _time(v: bytes) -> str:
    f = {n: x for n, _, x in fields(v)}
    t = dt.datetime.fromtimestamp(_signed(f.get(1, 0)), dt.UTC)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _map_entry(val: Callable[[Any], Any]) -> Callable[[bytes], tuple[str, Any]]:
    def f(v: bytes) -> tuple[str, Any]:
        e = {n: x for n, _, x in fields(v)}
        return _str(e.get(1, b"")), val(e.get(2, b""))
    return f


def _fields_v1(v: bytes) -> Any:
    raw = {n: x for n, _, x in fields(v)}.get(1, b"")
    return json.loads(raw) if raw else {}


MAP = "map"  # marker: repeated map entries collapse into a dict

OWNER_REF: Schema = {1: ("kind", _str, False), 3: ("name", _str, False), 4: ("uid", _str, False), 5: ("apiVersion", _str, False),
                     6: ("controller", _bool, False), 7: ("blockOwnerDeletion", _bool, False)}
MANAGED_FIELDS: Schema = {1: ("manager", _str, False), 2: ("operation", _str, False), 3: ("apiVersion", _str, False),
                          4: ("time", _time, False), 6: ("fieldsType", _str, False), 7: ("fieldsV1", _fields_v1, False),
                          8: ("subresource", _str, False)}
OBJECT_META: Schema = {
    1: ("name", _str, False), 2: ("generateName", _str, False), 3: ("namespace", _str, False), 4: ("selfLink", _str, False),
    5: ("uid", _str, False), 6: ("resourceVersion", _str, False), 7: ("generation", _int, False),
    8: ("creationTimestamp", _time, False), 9: ("deletionTimestamp", _time, False), 10: ("deletionGracePeriodSeconds", _int, False),
    11: ("labels", _map_entry(_str), MAP), 12: ("annotations", _map_entry(_str), MAP),
    13: ("ownerReferences", _msg(OWNER_REF), True), 14: ("finalizers", _str, True), 17: ("managedFields", _msg(MANAGED_FIELDS), True),
}
LIST_META: Schema = {1: ("selfLink", _str, False), 2: ("resourceVersion", _str, False), 3: ("continue", _str, False),
                     4: ("remainingItemCount", _int, False)}
CONFIGMAP: Schema = {1: ("metadata", _msg(OBJECT_META), False), 2: ("data", _map_entry(_str), MAP),
                     3: ("binaryData", _map_entry(_b64), MAP), 4: ("immutable", _bool, False)}
CONFIGMAP_LIST: Schema = {1: ("metadata", _msg(LIST_META), False), 2: ("items", _msg(CONFIGMAP), True)}
POM: Schema = {1: ("metadata", _msg(OBJECT_META), False)}
POM_LIST: Schema = {1: ("metadata", _msg(LIST_META), False), 2: ("items", _msg(POM), True)}
STATUS_CAUSE: Schema = {1: ("reason", _str, False), 2: ("message", _str, False), 3: ("field", _str, False)}
STATUS_DETAILS: Schema = {1: ("name", _str, False), 2: ("group", _str, False), 3: ("kind", _str, False),
                          4: ("causes", _msg(STATUS_CAUSE), True), 5: ("retryAfterSeconds", _int, False), 6: ("uid", _str, False)}
STATUS: Schema = {1: ("metadata", _msg(LIST_META), False), 2: ("status", _str, False), 3: ("message", _str, False),
                  4: ("reason", _str, False), 5: ("details", _msg(STATUS_DETAILS), False), 6: ("code", _int, False)}

KINDS: dict[str, Schema] = {
    "ConfigMap": CONFIGMAP, "ConfigMapList": CONFIGMAP_LIST, "PartialObjectMetadata": POM,
    "PartialObjectMetadataList": POM_LIST, "Status": STATUS,
}


def decode(buf: bytes, schema: Schema) -> dict:
    out: dict[str, Any] = {}
    unknown: list[int] = []
    for num, _wt, v in fields(buf):
        spec = schema.get(num)
        if spec is None:
            unknown.append(num)
            continue
        name, fn, rep = spec
        if rep == MAP:
            k, val = fn(v)
            out.setdefault(name, {})[k] = val
        elif rep:
            out.setdefault(name, []).append(fn(v))
        else:
            out[name] = fn(v)
    if unknown:
        out["_unknownFields"] = sorted(set(unknown))
    return out


# ---- envelopes ---------------------------------------------------------------------------

def _envelope(body: bytes) -> tuple[dict, dict]:
    """Strictly split ``k8s\\0`` + runtime.Unknown into (typeMeta fields, envelope fields)."""
    if not body.startswith(MAGIC):
        raise ProtoError(f"missing k8s\\0 magic (got {body[:4].hex()})")
    if len(body) == len(MAGIC):
        raise ProtoError("k8s\\0 magic with an empty runtime.Unknown envelope")
    env = {n: v for n, _, v in fields(body[len(MAGIC):])}
    if 1 not in env:
        raise ProtoError("runtime.Unknown envelope without typeMeta")
    tm = {n: v for n, _, v in fields(env[1])}
    if not tm.get(2):
        raise ProtoError("runtime.Unknown envelope with an empty typeMeta.kind")
    return tm, env


def decode_unknown(body: bytes) -> dict:
    """Decode ``k8s\\0`` + runtime.Unknown. Returns typeMeta, content type/encoding
    and, for known kinds, the decoded object (``object``). A bare magic, a
    missing typeMeta or an empty kind is a ``ProtoError``."""
    tm, env = _envelope(body)
    out: dict[str, Any] = {
        "apiVersion": _str(tm.get(1, b"")),
        "kind": _str(tm.get(2, b"")),
        "contentEncoding": _str(env.get(3, b"")),
        "contentType": _str(env.get(4, b"")),
    }
    raw = env.get(2, b"")
    schema = KINDS.get(out["kind"])
    if schema is not None:
        out["object"] = {"apiVersion": out["apiVersion"], "kind": out["kind"], **decode(raw, schema)}
    else:
        out["rawBytes"] = len(raw)
    return out


def decode_watch_stream(body: bytes) -> list[dict]:
    """``application/vnd.kubernetes.protobuf;stream=watch``: length-prefixed frames."""
    events = []
    i = 0
    while i < len(body):
        if i + 4 > len(body):
            raise ProtoError("truncated frame length")
        n = struct.unpack(">I", body[i:i + 4])[0]
        frame = body[i + 4:i + 4 + n]
        if len(frame) != n:
            raise ProtoError("truncated frame")
        i += 4 + n
        if frame.startswith(MAGIC):
            # An enveloped frame must say it is a WatchEvent: a Secret / Status /
            # ConfigMap envelope in a watch stream is rejected, never decoded.
            tm, env = _envelope(frame)
            kind = _str(tm.get(2, b""))
            if kind != "WatchEvent":
                raise ProtoError(f"watch frame {len(events)}: outer typeMeta.kind is {kind!r}, not 'WatchEvent'")
            payload = env.get(2, b"")
        else:
            # kube-apiserver's stream serializer frames the bare metav1.WatchEvent
            # (no envelope, no TypeMeta): it must then look exactly like one.
            payload = frame
        ev_fields = fields(payload)
        extra = sorted({num for num, _, _ in ev_fields} - {1, 2})
        if extra or any(wt != 2 for _, wt, _ in ev_fields):
            raise ProtoError(f"watch frame {len(events)}: not a WatchEvent message (fields {sorted({n for n, _, _ in ev_fields})})")
        ev = {num: v for num, _, v in ev_fields}
        etype = _str(ev.get(1, b""))
        if etype not in WATCH_EVENT_TYPES:
            raise ProtoError(f"watch frame {len(events)}: event type {etype!r} is not a WatchEvent type")
        if 2 not in ev:
            raise ProtoError(f"watch frame {len(events)}: WatchEvent without an object")
        raw = {num: v for num, _, v in fields(ev[2])}.get(1, b"")
        inner = decode_unknown(raw)  # the event object is itself a k8s\0 envelope
        events.append({"type": etype, "object": inner.get("object", inner)})
    return events


def openapi_v2_summary(body: bytes) -> dict:
    """gnostic openapi_v2.Document: 1 swagger, 2 info{1 title, 2 version}, 9 definitions{1 NamedSchema{1 name}}."""
    top: dict[int, Any] = {}
    defs: list[str] = []
    for n, _, v in fields(body):
        top.setdefault(n, v)
        if n == 9:
            defs += [{k: x for k, _, x in fields(e)}.get(1, b"").decode() for k, _, e in fields(v) if k == 1]
    info = {n: v for n, _, v in fields(top.get(2, b""))}
    return {"swagger": _str(top.get(1, b"")), "title": _str(info.get(1, b"")), "definitions": defs}
