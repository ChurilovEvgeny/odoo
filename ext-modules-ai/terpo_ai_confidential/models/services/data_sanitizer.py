import copy
import secrets
import weakref
from datetime import date, datetime
from decimal import Decimal

from odoo import _, api, models, tools

from ..common import (
    MAX_DEPTH,
    MAX_ITEMS,
    MAX_PAYLOAD_SIZE,
    MAX_STRING_LENGTH,
    REASON_CODES,
    TerpoAiConfidentialityError,
    WRITE_OPERATIONS,
)

# Request-scoped pseudonym maps, shared by every Environment using the same
# database cursor (the Odoo request/transaction scope).  The mapping is
# released automatically with the cursor.
_PSEUDONYM_CACHE = weakref.WeakKeyDictionary()


def _pseudonym_map(env):
    scope = env.cr
    mapping = _PSEUDONYM_CACHE.get(scope)
    if mapping is None:
        mapping = {}
        _PSEUDONYM_CACHE[scope] = mapping
    return mapping


class _SanitizeState:
    __slots__ = ("items", "chars", "tool", "operation")

    def __init__(self, tool=None, operation="read"):
        self.items = 0
        self.chars = 0
        self.tool = tool
        self.operation = operation


class TerpoAiConfidentialDataSanitizer(models.AbstractModel):
    _name = "terpo.ai.confidential.data.sanitizer"
    _description = "TERPO AI Data Sanitizer"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @api.model
    def sanitize(
        self,
        payload,
        model_name=None,
        fields=None,
        operation="read",
        tool=None,
        depth=0,
        schema=None,
        strict=None,
    ):
        """Sanitize a payload before it is sent to an LLM.

        ``model_name``/``fields`` (or an explicit ``schema``) define the trusted
        structure. Model hints inside the payload (``_model``, ``model_name``,
        ``model``) are never trusted.
        """
        state = _SanitizeState(tool=tool, operation=operation)
        self._check_depth(depth)
        if schema:
            model_name = schema.get("model") or model_name
            if schema.get("fields") is not None:
                fields = schema.get("fields")
        model_obj, conf = self._load_model(model_name)
        if model_obj is None:
            if strict is False:
                return self._sanitize_generic(payload, state, depth, strict=False)
            raise TerpoAiConfidentialityError(
                _("The payload structure is unknown and cannot be safely sanitized."),
                reason_code=REASON_CODES["unknown_schema"],
            )
        if strict is None:
            strict = bool(conf["strict_relations"])
        if isinstance(fields, str):
            fields = [fields]
        if fields is not None and not isinstance(fields, (list, tuple, set)):
            raise TerpoAiConfidentialityError(
                _("'fields' must be a list of field names."),
                reason_code=REASON_CODES["invalid_tool_parameters"],
            )
        engine = self.env["terpo.ai.confidential.policy.engine"]
        model_policy = engine.resolve_policy(model_name, operation=operation, tool=tool)
        if model_policy["decision"] == "block":
            raise TerpoAiConfidentialityError(
                model_policy.get("reason") or _("Access to model '%s' is blocked.", model_name),
                reason_code=model_policy.get("reason_code") or REASON_CODES["model_blocked"],
            )
        allowed_fields = set(fields) if fields is not None else None
        if model_policy["decision"] == "mask" and not isinstance(payload, dict):
            return self._sanitize_masked_model_value(
                payload, conf, state, depth, strict
            )
        # A list of integer identifiers (e.g. method search results) must obey
        # the same ID policy as a row payload.
        if (
            isinstance(payload, (list, tuple))
            and payload
            and all(isinstance(item, int) and not isinstance(item, bool) for item in payload)
        ):
            preserve_id = bool(conf.get("preserve_record_ids", True))
            result = []
            for item in payload:
                self._check_item(state)
                result.append(
                    item
                    if preserve_id
                    else self._pseudonymize_id(model_name, item)
                )
            return result
        return self._sanitize_value(
            model_name,
            conf,
            payload,
            operation,
            tool,
            fields=allowed_fields,
            state=state,
            depth=depth,
            strict=strict,
        )

    @api.model
    def sanitize_rows(self, model_name, rows, fields=None, operation="read", tool=None):
        """Sanitize a search_read/read result."""
        if not isinstance(rows, list):
            raise TerpoAiConfidentialityError(
                _("Unexpected rows payload."),
                reason_code=REASON_CODES["unknown_schema"],
            )
        state = _SanitizeState(tool=tool, operation=operation)
        model_obj, conf = self._load_model(model_name)
        if model_obj is None:
            raise TerpoAiConfidentialityError(
                _("Unknown model '%s'.", model_name),
                reason_code=REASON_CODES["unknown_model"],
            )
        strict = bool(conf["strict_relations"])
        if isinstance(fields, str):
            fields = [fields]
        if fields is not None and not isinstance(fields, (list, tuple, set)):
            raise TerpoAiConfidentialityError(
                _("'fields' must be a list of field names."),
                reason_code=REASON_CODES["invalid_tool_parameters"],
            )
        allowed_fields = set(fields) if fields is not None else None
        sanitized = []
        for row in rows:
            if not isinstance(row, dict):
                if strict:
                    continue
                sanitized.append(self._sanitize_generic(row, state, 2, strict=False))
                continue
            sanitized.append(
                self._sanitize_dict(
                    model_name,
                    conf,
                    row,
                    operation,
                    tool,
                    allowed_fields,
                    state,
                    1,
                    strict,
                )
            )
        return sanitized

    @api.model
    def sanitize_display_name(self, model_name, value, tool=None, record=None):
        """Sanitize a display name using a dedicated display_name policy."""
        if value is None or value is False:
            return value
        if not model_name or model_name not in self.env:
            return "[restricted]"
        policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            model_name,
            field_name="display_name",
            operation="read",
            tool=tool,
        )
        decision = policy["decision"]
        if decision == "block":
            return "[restricted]"
        if decision == "mask":
            if isinstance(value, str):
                self._check_string(value)
            return self.env["terpo.ai.confidential.masking.engine"].mask_string(
                value,
                policy.get("masking_profile") or "generic",
                policy.get("masking_regex"),
                policy.get("masking_replacement"),
            )
        if isinstance(value, str):
            self._check_string(value)
        return value

    @api.model
    def sanitize_related_value(self, field, value, model_name=None, tool=None):
        """Sanitize a relational value using the field metadata."""
        if not field or not field.relational or value in (None, False):
            return value
        state = _SanitizeState(tool=tool, operation="read")
        if model_name:
            conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(model_name)
            policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
                model_name,
                field_name=field.name,
                operation="read",
                tool=tool,
            )
            return self._sanitize_field_value(
                model_name,
                conf,
                field,
                field.name,
                value,
                policy,
                "read",
                tool,
                state,
                0,
                bool(conf["strict_relations"]),
            )
        return "[restricted]"

    @api.model
    def sanitize_record_summaries(self, model_name, result, list_key=None, tool=None):
        """Sanitize display names and identifiers returned by write tools."""
        if not isinstance(result, dict):
            return result
        result = copy.deepcopy(result)
        conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(model_name)
        if "display_name" in result:
            result["display_name"] = self.sanitize_display_name(
                model_name, result["display_name"], tool=tool
            )
        if "id" in result:
            result["id"] = self._sanitize_model_id(model_name, conf, result["id"], tool)
        if "ids" in result and isinstance(result["ids"], list):
            result["ids"] = [
                self._sanitize_model_id(model_name, conf, item, tool)
                for item in result["ids"]
            ]
        keys = []
        if list_key:
            keys.append(list_key)
        keys.append("records")
        for key in keys:
            records = result.get(key)
            if isinstance(records, list):
                for record in records:
                    if not isinstance(record, dict):
                        continue
                    if "display_name" in record:
                        record["display_name"] = self.sanitize_display_name(
                            model_name, record["display_name"], tool=tool
                        )
                    if "id" in record:
                        record["id"] = self._sanitize_model_id(
                            model_name, conf, record["id"], tool
                        )
        return result

    @api.model
    def sanitize_model_metadata(self, model_name, result, tool=None):
        """Hide confidential fields/methods from model inspector output."""
        if not isinstance(result, dict):
            return {"error": _("Unexpected metadata payload.")}
        result = copy.deepcopy(result)
        engine = self.env["terpo.ai.confidential.policy.engine"]
        conf = engine.get_model_policy(model_name)
        fields = result.get("fields")
        had_methods = "methods" in result or "total_methods" in result
        if had_methods and (conf.get("has_config") or conf.get("field_map")):
            for key in ("methods", "method_count", "total_methods"):
                result.pop(key, None)
            if had_methods:
                result["methods_redacted"] = True
        if not isinstance(fields, dict):
            return result
        hidden = 0
        for field_name in list(fields):
            policy = engine.resolve_policy(model_name, field_name, "read", tool=tool)
            if policy["decision"] in ("block", "mask"):
                fields.pop(field_name, None)
                hidden += 1
        if "display_name" in fields:
            policy = engine.resolve_policy(model_name, "display_name", "read", tool=tool)
            if policy["decision"] in ("block", "mask"):
                fields.pop("display_name", None)
                hidden += 1
        if hidden:
            result["field_count"] = len(fields)
            result["total_fields"] = len(fields)
            result.pop("summary", None)
        return result

    @api.model
    def sanitize_untrusted_generic(self, payload, tool=None):
        """Generic fail-closed sanitization for explicitly trusted tools.

        Trusted contracts are the only way to execute arbitrary custom code;
        the result is still length/item/depth checked and string values are
        masked with the generic profile.
        """
        state = _SanitizeState(tool=tool, operation="read")
        return self._sanitize_generic(payload, state, 0, strict=False)

    # ------------------------------------------------------------------
    # Limits and identifiers
    # ------------------------------------------------------------------

    def _check_depth(self, depth):
        if depth > MAX_DEPTH:
            raise TerpoAiConfidentialityError(
                _("The payload nesting depth exceeds the allowed limit."),
                reason_code=REASON_CODES["limit_exceeded"],
            )

    def _check_item(self, state):
        state.items += 1
        if state.items > MAX_ITEMS:
            raise TerpoAiConfidentialityError(
                _("The payload contains too many items."),
                reason_code=REASON_CODES["limit_exceeded"],
            )

    def _check_string(self, value, state=None):
        if not isinstance(value, str):
            return value
        if len(value) > MAX_STRING_LENGTH:
            raise TerpoAiConfidentialityError(
                _("A string value exceeds the allowed length."),
                reason_code=REASON_CODES["limit_exceeded"],
            )
        if state is not None:
            state.chars += len(value)
            if state.chars > MAX_PAYLOAD_SIZE:
                raise TerpoAiConfidentialityError(
                    _("The payload size exceeds the allowed limit."),
                    reason_code=REASON_CODES["limit_exceeded"],
                )
        return value

    def _load_model(self, model_name):
        engine = self.env["terpo.ai.confidential.policy.engine"]
        if not model_name or not isinstance(model_name, str):
            return None, engine.get_model_policy(model_name)
        if model_name not in self.env:
            return None, engine.get_model_policy(model_name)
        conf = engine.get_model_policy(model_name)
        if not conf["exists"]:
            return None, conf
        return self.env[model_name], conf

    def _pseudonymize_id(self, model_name, record_id):
        key = (model_name, record_id)
        mapping = _pseudonym_map(self.env)
        if key not in mapping:
            mapping[key] = f"rec_{secrets.token_hex(6)}"
        return mapping[key]

    def _sanitize_model_id(self, model_name, conf, value, tool=None, field_policy=None):
        if value in (None, False) or not isinstance(value, int):
            return value
        preserve = conf.get("preserve_record_ids", True)
        if field_policy is not None:
            preserve = preserve and bool(field_policy.get("preserve_id", True))
        if preserve:
            return value
        return self._pseudonymize_id(model_name, value)

    # ------------------------------------------------------------------
    # Recursive sanitization
    # ------------------------------------------------------------------

    def _sanitize_value(self, model_name, conf, value, operation, tool, fields, state, depth, strict):
        self._check_depth(depth)
        if isinstance(value, dict):
            return self._sanitize_dict(
                model_name, conf, value, operation, tool, fields, state, depth, strict
            )
        if isinstance(value, (list, tuple, set)):
            result = []
            for item in value:
                self._check_item(state)
                result.append(
                    self._sanitize_value(
                        model_name,
                        conf,
                        item,
                        operation,
                        tool,
                        None,
                        state,
                        depth + 1,
                        strict,
                    )
                )
            return result
        if isinstance(value, str):
            self._check_string(value, state)
            if strict and fields is not None:
                return "[masked]"
            return value
        if isinstance(value, (date, datetime)):
            return value.isoformat()
        if isinstance(value, models.BaseModel):
            return self.sanitize_display_name(model_name, value.display_name, tool=tool)
        return value

    def _sanitize_dict(self, model_name, conf, data, operation, tool, fields, state, depth, strict):
        self._check_depth(depth)
        model_obj = self.env[model_name]
        clean = {}
        for key, value in data.items():
            self._check_item(state)
            if not isinstance(key, str):
                if strict:
                    continue
                key = str(key)
            self._check_string(key, state)
            if key == "id":
                clean[key] = self._sanitize_model_id(model_name, conf, value, tool)
                continue
            if key == "display_name":
                clean[key] = self.sanitize_display_name(model_name, value, tool=tool)
                continue
            field = model_obj._fields.get(key)
            if field is not None:
                if fields is not None and key not in fields:
                    continue
                policy = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
                    model_name,
                    field_name=key,
                    operation=operation,
                    tool=tool,
                )
                if policy["decision"] == "block":
                    if operation in WRITE_OPERATIONS:
                        raise TerpoAiConfidentialityError(
                            _("AI is not allowed to use confidential field '%(model)s.%(field)s'.", model=model_name, field=key),
                            reason_code=policy.get("reason_code") or REASON_CODES["field_blocked"],
                        )
                    continue
                if policy["decision"] == "mask":
                    clean[key] = self._mask_value_with_policy(field, value, policy)
                    continue
                clean[key] = self._sanitize_field_value(
                    model_name,
                    conf,
                    field,
                    key,
                    value,
                    policy,
                    operation,
                    tool,
                    state,
                    depth,
                    strict,
                )
                continue

            # Never trust model hints embedded in the payload.
            if key in ("_model", "model_name", "model"):
                if strict:
                    continue
                clean[key] = self._mask_unknown_scalar(value, state)
                continue

            has_restrictions = self._has_restrictions(conf)
            if isinstance(value, (dict, list, tuple, set)):
                if not isinstance(value, dict):
                    value = list(value)
                if strict:
                    # Unknown structure: remove the unverified branch.
                    continue
                clean[key] = self._sanitize_value(
                    model_name,
                    conf,
                    value,
                    operation,
                    tool,
                    None,
                    state,
                    depth + 1,
                    strict,
                )
                continue
            if strict or has_restrictions:
                clean[key] = self._mask_unknown_scalar(value, state)
            else:
                if isinstance(value, str):
                    self._check_string(value, state)
                clean[key] = value
        return clean

    def _sanitize_generic(self, payload, state, depth, strict):
        self._check_depth(depth)
        if isinstance(payload, dict):
            result = {}
            for key, value in payload.items():
                self._check_item(state)
                self._check_string(str(key), state)
                if strict and isinstance(value, (dict, list, tuple)):
                    continue
                result[str(key)] = self._sanitize_generic(value, state, depth + 1, strict)
            return result
        if isinstance(payload, (list, tuple, set)):
            result = []
            for item in payload:
                self._check_item(state)
                if strict and isinstance(item, (dict, list, tuple)):
                    continue
                result.append(self._sanitize_generic(item, state, depth + 1, strict))
            return result
        return self._mask_unknown_scalar(payload, state, strict=strict)

    def _mask_unknown_scalar(self, value, state, strict=True):
        if value is None:
            return None
        if isinstance(value, bool):
            return value if value is False else "***"
        if isinstance(value, str):
            self._check_string(value, state)
            return self.env["terpo.ai.confidential.masking.engine"].mask_string(value, "generic")
        if isinstance(value, (date, datetime)):
            return "***"
        return "***"

    def _has_restrictions(self, conf):
        if not conf.get("has_config"):
            # Unconfigured models remain open by design, but an explicit
            # non-allow global policy still makes unknown branches unsafe.
            engine = self.env["terpo.ai.confidential.policy.engine"]
            return engine._global_default_policy() != "allow"
        if conf.get("field_map"):
            return True
        for op_field in ("read_policy", "create_policy", "write_policy", "unlink_policy"):
            if conf.get(op_field) not in (None, "inherit", "allow"):
                return True
        if conf.get("default_policy") not in (None, "inherit", "allow"):
            return True
        return False

    def _sanitize_masked_model_value(self, payload, conf, state, depth, strict):
        """Mask a top-level scalar/list payload under a model ``mask`` policy."""
        self._check_depth(depth)
        if isinstance(payload, (list, tuple, set)):
            result = []
            for item in payload:
                self._check_item(state)
                result.append(
                    self._sanitize_masked_model_value(item, conf, state, depth + 1, strict)
                )
            return result
        if payload is None or payload is False:
            return payload
        engine = self.env["terpo.ai.confidential.masking.engine"]
        if isinstance(payload, (date, datetime)):
            payload = payload.isoformat()
        return engine.mask_string(
            str(payload),
            conf.get("profile") or "generic",
            conf.get("regex"),
            conf.get("replacement"),
        )

    def _mask_value_with_policy(self, field, value, policy):
        if isinstance(value, str):
            self._check_string(value)
        return self.env["terpo.ai.confidential.masking.engine"].mask_value(
            field,
            value,
            policy.get("masking_profile") or "generic",
            policy.get("masking_regex"),
            policy.get("masking_replacement"),
        )

    def _sanitize_field_value(
        self,
        model_name,
        conf,
        field,
        field_name,
        value,
        policy,
        operation,
        tool,
        state,
        depth,
        strict,
    ):
        if value in (None, False):
            return value
        if isinstance(value, str):
            self._check_string(value, state)

        field_type = field.type
        if field_type == "binary":
            return "[binary omitted]"
        if field_type in ("reference", "many2one_reference"):
            return "[restricted]"
        if field_type == "many2one":
            return self._sanitize_many2one(field, value, policy, tool, state, depth, strict, conf)
        if field_type in ("one2many", "many2many"):
            return self._sanitize_x2many(
                field, value, policy, tool, state, depth, strict, conf, model_name
            )
        if field_type == "html":
            self._check_string(str(value), state)
            return tools.html2plaintext(str(value))
        if isinstance(value, (date, datetime)):
            return value.isoformat()
        if isinstance(value, models.BaseModel):
            return self.sanitize_display_name(field.comodel_name, value.display_name, tool=tool)
        if isinstance(value, (dict, list, tuple, set)):
            return self._sanitize_value(
                field.comodel_name if field.relational and field.comodel_name in self.env else model_name,
                self.env["terpo.ai.confidential.policy.engine"].get_model_policy(
                    field.comodel_name if field.relational and field.comodel_name in self.env else model_name
                ),
                value,
                operation,
                tool,
                None,
                state,
                depth + 1,
                strict,
            )
        if field_type in ("integer", "float", "monetary", "boolean", "selection"):
            return value
        return value

    def _sanitize_many2one(self, field, value, policy, tool, state, depth, strict, conf):
        comodel = field.comodel_name
        relation_policy = policy.get("relation_policy") or "preserve"
        if relation_policy == "omit":
            return None
        related_conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(comodel)
        if related_conf.get("model") and related_conf.get("exists", True):
            related_read = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
                comodel, operation="read", tool=tool
            )
            if related_read["decision"] == "block":
                return None
        preserve_id = (
            bool(conf.get("preserve_record_ids", True))
            and bool(policy.get("preserve_id", True))
            and bool(related_conf.get("preserve_record_ids", True))
        )
        if relation_policy == "mask":
            if isinstance(value, (list, tuple)) and len(value) == 2:
                record_id, name = value
                if not preserve_id:
                    record_id = self._pseudonymize_id(comodel, record_id)
                return [
                    record_id,
                    self.env["terpo.ai.confidential.masking.engine"].mask_string(
                        name,
                        policy.get("masking_profile") or "generic",
                        policy.get("masking_regex"),
                        policy.get("masking_replacement"),
                    ),
                ]
            if isinstance(value, models.BaseModel):
                record_id = value.id
                if not preserve_id:
                    record_id = self._pseudonymize_id(comodel, record_id)
                return [
                    record_id,
                    self.env["terpo.ai.confidential.masking.engine"].mask_string(
                        value.display_name,
                        policy.get("masking_profile") or "generic",
                        policy.get("masking_regex"),
                        policy.get("masking_replacement"),
                    ),
                ]
            return self._mask_value_with_policy(field, value, policy)
        if isinstance(value, int):
            if preserve_id:
                return value
            return self._pseudonymize_id(comodel, value)
        if isinstance(value, (list, tuple)) and len(value) == 2:
            record_id, name = value
            sanitized_name = self.sanitize_display_name(comodel, name, tool=tool)
            if not preserve_id:
                record_id = self._pseudonymize_id(comodel, record_id)
            return [record_id, sanitized_name]
        if isinstance(value, dict):
            cleaned = self._sanitize_value(
                comodel,
                related_conf,
                value,
                "read",
                tool,
                None,
                state,
                depth + 1,
                strict,
            )
            if isinstance(cleaned, dict) and "id" in cleaned and not preserve_id:
                cleaned["id"] = self._pseudonymize_id(comodel, value.get("id"))
            return cleaned
        if isinstance(value, models.BaseModel):
            record_id = value.id
            sanitized_name = self.sanitize_display_name(comodel, value.display_name, tool=tool)
            if not preserve_id:
                record_id = self._pseudonymize_id(comodel, record_id)
            return [record_id, sanitized_name]
        return "[restricted]"

    def _sanitize_x2many(self, field, value, policy, tool, state, depth, strict, conf, model_name):
        comodel = field.comodel_name
        relation_policy = policy.get("relation_policy") or "preserve"
        if relation_policy == "omit":
            return []
        if relation_policy == "mask":
            return "[restricted]"
        related_conf = self.env["terpo.ai.confidential.policy.engine"].get_model_policy(comodel)
        related_read = self.env["terpo.ai.confidential.policy.engine"].resolve_policy(
            comodel, operation="read", tool=tool
        )
        if related_read["decision"] == "block":
            return []
        preserve_id = (
            bool(conf.get("preserve_record_ids", True))
            and bool(policy.get("preserve_id", True))
            and bool(related_conf.get("preserve_record_ids", True))
        )
        if not isinstance(value, (list, tuple, set)):
            if isinstance(value, models.BaseModel):
                value = value.ids
            else:
                return []
        result = []
        for item in value:
            self._check_item(state)
            if isinstance(item, int):
                if preserve_id:
                    result.append(item)
                else:
                    result.append(self._pseudonymize_id(comodel, item))
                continue
            if isinstance(item, (list, tuple)) and len(item) == 2:
                record_id, name = item
                if not preserve_id:
                    record_id = self._pseudonymize_id(comodel, record_id)
                result.append([record_id, self.sanitize_display_name(comodel, name, tool=tool)])
                continue
            if isinstance(item, dict):
                if strict and self._has_restrictions(related_conf):
                    continue
                result.append(
                    self._sanitize_dict(
                        comodel,
                        related_conf,
                        item,
                        "read",
                        tool,
                        None,
                        state,
                        depth + 1,
                        strict,
                    )
                )
                continue
            if isinstance(item, models.BaseModel):
                record_id = item.id
                if not preserve_id:
                    record_id = self._pseudonymize_id(comodel, record_id)
                result.append([record_id, self.sanitize_display_name(comodel, item.display_name, tool=tool)])
                continue
            result.append(self._mask_unknown_scalar(item, state))
        return result
