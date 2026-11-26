"""Thin wrapper around the official Permify Python SDK (REST API, port 3476).

Your Python services use this module instead of the raw SDK:

    az = Authz.from_env()
    az.check("invoice", invoice_id, "pay", user_id)        -> bool
    az.lookup("invoice", "view", user_id)                  -> list[str]
    az.write(relationships=[("invoice", "inv-1", "org", "organization", "acme")])

Copy it into each Python service, or publish it as an internal package.
"""

from __future__ import annotations

import logging
import os
from typing import Iterable

import permify
from permify.models.any import Any
from permify.models.attribute import Attribute
from permify.models.attribute_filter import AttributeFilter
from permify.models.check_body import CheckBody
from permify.models.check_result import CheckResult
from permify.models.data_delete_body import DataDeleteBody
from permify.models.data_write_body import DataWriteBody
from permify.models.data_write_request_metadata import DataWriteRequestMetadata
from permify.models.entity import Entity
from permify.models.entity_filter import EntityFilter
from permify.models.lookup_entity_body import LookupEntityBody
from permify.models.permission_check_request_metadata import PermissionCheckRequestMetadata
from permify.models.permission_lookup_entity_request_metadata import (
    PermissionLookupEntityRequestMetadata,
)
from permify.models.subject import Subject
from permify.models.tuple import Tuple
from permify.models.tuple_filter import TupleFilter

log = logging.getLogger("authz")

# (entity_type, entity_id, relation, subject_type, subject_id)
Relationship = tuple[str, str, str, str, str]

_TYPE_URLS = {
    bool: "type.googleapis.com/base.v1.BooleanValue",
    int: "type.googleapis.com/base.v1.IntegerValue",
    float: "type.googleapis.com/base.v1.DoubleValue",
    str: "type.googleapis.com/base.v1.StringValue",
}


class AuthzError(RuntimeError):
    """Permify could not be reached or rejected the request."""


class Authz:
    def __init__(self, host: str, api_key: str | None = None, tenant: str = "t1",
                 depth: int = 20, timeout: float = 3.0) -> None:
        cfg = permify.Configuration(host=host)
        self._client = permify.ApiClient(cfg)
        if api_key:
            self._client.set_default_header("Authorization", f"Bearer {api_key}")
        self._permissions = permify.PermissionApi(self._client)
        self._data = permify.DataApi(self._client)
        self._tenant = tenant
        self._depth = depth
        self._timeout = timeout

    @classmethod
    def from_env(cls) -> "Authz":
        return cls(
            host=os.getenv("PERMIFY_HTTP_ENDPOINT", "http://localhost:3476"),
            api_key=os.getenv("PERMIFY_API_KEY"),
            tenant=os.getenv("PERMIFY_TENANT", "t1"),
        )

    # ------------------------------------------------------------------ reads

    def check(self, entity_type: str, entity_id: str, permission: str, user_id: str) -> bool:
        """True when user_id has `permission` on entity_type:entity_id."""
        body = CheckBody(
            metadata=PermissionCheckRequestMetadata(depth=self._depth),
            entity=Entity(type=entity_type, id=entity_id),
            permission=permission,
            subject=Subject(type="user", id=user_id),
        )
        try:
            res = self._permissions.permissions_check(self._tenant, body, _request_timeout=self._timeout)
        except Exception as exc:  # network error or 4xx/5xx from Permify
            raise AuthzError(f"check {entity_type}:{entity_id}#{permission} user:{user_id}: {exc}") from exc
        return res.can == CheckResult.CHECK_RESULT_ALLOWED

    def lookup(self, entity_type: str, permission: str, user_id: str) -> list[str]:
        """IDs of every entity_type the user has `permission` on (for list endpoints)."""
        ids: list[str] = []
        token: str | None = None
        while True:
            body = LookupEntityBody(
                metadata=PermissionLookupEntityRequestMetadata(depth=self._depth),
                entity_type=entity_type,
                permission=permission,
                subject=Subject(type="user", id=user_id),
                page_size=100,
                continuous_token=token,
            )
            try:
                res = self._permissions.permissions_lookup_entity(self._tenant, body, _request_timeout=self._timeout)
            except Exception as exc:
                raise AuthzError(f"lookup {entity_type}#{permission} user:{user_id}: {exc}") from exc
            page = res.entity_ids or []
            ids.extend(page)
            token = res.continuous_token
            if not token or not page:
                return ids

    # ----------------------------------------------------------------- writes

    def write(self, relationships: Iterable[Relationship] = (),
              attributes: Iterable[tuple[str, str, str, bool | int | float | str]] = ()) -> str:
        """Write tuples and/or attributes. Returns Permify's snap token.

        attributes: (entity_type, entity_id, attribute_name, value)
        """
        tuples = [
            Tuple(entity=Entity(type=et, id=eid), relation=rel, subject=Subject(type=st, id=sid))
            for et, eid, rel, st, sid in relationships
        ]
        attrs = [
            Attribute(
                entity=Entity(type=et, id=eid),
                attribute=name,
                value=Any.from_dict({"@type": _TYPE_URLS[type(value)], "data": value}),
            )
            for et, eid, name, value in attributes
        ]
        body = DataWriteBody(metadata=DataWriteRequestMetadata(), tuples=tuples, attributes=attrs)
        try:
            res = self._data.data_write(self._tenant, body, _request_timeout=self._timeout)
        except Exception as exc:
            raise AuthzError(f"write data: {exc}") from exc
        return res.snap_token or ""

    def delete_entity(self, entity_type: str, entity_id: str) -> str:
        """Remove every tuple and attribute attached to an entity."""
        ef = EntityFilter(type=entity_type, ids=[entity_id])
        body = DataDeleteBody(tuple_filter=TupleFilter(entity=ef), attribute_filter=AttributeFilter(entity=ef))
        try:
            res = self._data.data_delete(self._tenant, body, _request_timeout=self._timeout)
        except Exception as exc:
            raise AuthzError(f"delete {entity_type}:{entity_id}: {exc}") from exc
        return res.snap_token or ""
