"""Validate an export and project the fields needed for local investigation."""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import zlib
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID


class CaseError(ValueError):
    """A dataset or local case cannot be processed."""


MAX_BYTES = 16 * 1024 * 1024
ACCOUNT = re.compile(r"[0-9]{12}")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
TARGET_FIELDS = {
    "AttachGroupPolicy": "groupName",
    "AttachRolePolicy": "roleName",
    "AttachUserPolicy": "userName",
}
POLICY = re.compile(r"arn:aws(?:-[a-z0-9-]+)?:iam::(?:aws|[0-9]{12}):policy/[!-~]+")
DENIALS = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise CaseError("JSON contains a repeated property")
        result[name] = value
    return result


def reject_constant(value):
    raise CaseError("non-finite JSON number")


def read_document(path: Path):
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    try:
        with opener(path, "rb") as stream:
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise CaseError("file exceeds the 16 MiB decompressed limit")
        return json.loads(
            content.decode("utf-8-sig"), object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (OSError, EOFError, ValueError, RecursionError, zlib.error) as exc:
        raise CaseError(f"{path.name}: {exc}") from exc


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def text_field(obj, name, *, required=False):
    value = obj.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise CaseError(f"{name} must be a nonempty string")
    # JSON-escaped control characters and isolated surrogates never enter SQLite.
    if not value.isprintable():
        raise CaseError(f"{name} contains non-printable text")
    return value


def mapping(obj, name):
    value = obj.get(name)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise CaseError(f"{name} must be an object or null")
    return value


def utc_time(value):
    if not TIMESTAMP.fullmatch(value):
        raise CaseError("eventTime needs an ISO timestamp with Z or a numeric UTC offset")
    try:
        instant = datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise CaseError("invalid eventTime") from exc
    return instant.isoformat(timespec="microseconds").replace("+00:00", "Z")


def event_uuid(value):
    if not isinstance(value, str):
        raise CaseError("event ID must be a UUID")
    try:
        parsed = str(UUID(value))
    except ValueError as exc:
        raise CaseError("event ID must be a UUID") from exc
    if parsed != value.lower():
        raise CaseError("event ID must use hyphenated UUID form")
    return parsed


def normalize(raw):
    if not isinstance(raw, dict):
        raise CaseError("record must be an object")
    category = text_field(raw, "eventCategory")
    management = raw.get("managementEvent")
    if management is not None and not isinstance(management, bool):
        raise CaseError("managementEvent must be true or false")
    if category is not None and management is not None and (category == "Management") != management:
        raise CaseError("eventCategory and managementEvent disagree")
    if category not in (None, "Management") or management is False:
        return None

    account = text_field(raw, "recipientAccountId", required=True)
    if not ACCOUNT.fullmatch(account):
        raise CaseError("recipientAccountId must contain 12 digits")
    event_id = event_uuid(raw.get("eventID"))
    time = utc_time(text_field(raw, "eventTime", required=True))
    source = text_field(raw, "eventSource", required=True)
    name = text_field(raw, "eventName", required=True)
    actor = mapping(raw, "userIdentity")
    actor_type = text_field(actor, "type")
    actor_account = text_field(actor, "accountId")
    actor_id = text_field(actor, "principalId")
    error = text_field(raw, "errorCode")
    # An errorMessage without an errorCode still prevents a success classification.
    if error is None and raw.get("errorMessage") is not None:
        error = "UnspecifiedError"
    region = text_field(raw, "awsRegion")
    address = text_field(raw, "sourceIPAddress")
    console_result = mfa = target = policy = policy_key = None
    if (source, name) == ("signin.amazonaws.com", "ConsoleLogin"):
        console_result = text_field(mapping(raw, "responseElements"), "ConsoleLogin")
        mfa = text_field(mapping(raw, "additionalEventData"), "MFAUsed")
    if source == "iam.amazonaws.com" and name in TARGET_FIELDS:
        params = mapping(raw, "requestParameters")
        target = text_field(params, TARGET_FIELDS[name])
        policy = text_field(params, "policyArn")
        key = text_field(actor, "accessKeyId")
        supported_actor = actor_type == "IAMUser" or (actor_type == "AssumedRole" and key)
        if (supported_actor and actor_id and ACCOUNT.fullmatch(actor_account or "")
                and target and policy and POLICY.fullmatch(policy)):
            # IAMUser evidence is principal-scoped. Temporary role sessions require
            # their access-key identifier to distinguish reused session names.
            session = hashlib.sha256(key.encode()).hexdigest() if actor_type == "AssumedRole" else None
            policy_key = canonical([account, actor_account, actor_type, actor_id, session, name, target, policy])
    digest = hashlib.sha256(canonical(raw).encode("ascii")).hexdigest()
    return {
        "account": account, "event_id": event_id, "time": time, "source": source,
        "name": name, "actor_type": actor_type, "actor_account": actor_account,
        "actor_id": actor_id, "error": error, "region": region, "source_address": address,
        "console_result": console_result, "mfa": mfa, "target": target, "policy": policy,
        "policy_key": policy_key, "digest": digest,
    }


def records(path: Path):
    document = read_document(path)
    if not isinstance(document, dict) or not isinstance(document.get("Records"), list):
        raise CaseError(f"{path.name}: expected an object containing a Records array")
    for index, raw in enumerate(document["Records"], 1):
        try:
            yield normalize(raw)
        except (ValueError, OverflowError, RecursionError) as exc:
            raise CaseError(f"{path.name}, record {index}: {exc}") from exc
