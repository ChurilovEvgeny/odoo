import json
import logging
import re
from datetime import date, datetime

from odoo import _, models, tools
from odoo.exceptions import UserError

_logger = logging.getLogger(__name__)


class TerpoAiDataGuard(models.AbstractModel):
    _name = "terpo.ai.data.guard"
    _description = "LLM Data Confidentiality Guard"

    # ------------------------------------------------------------------
    # Policy lookup
    # ------------------------------------------------------------------

    def get_model_confidentiality(self, model_name):
        """Return the effective confidentiality configuration for a model.

        The result is a plain dictionary so it can be computed once per tool
        call and reused for every field and record.
        """
        empty = {
            "model": model_name,
            "model_policy": False,
            "model_profile": "generic",
            "model_regex": False,
            "model_replacement": "***",
            "fields": {},
            "has_any": False,
        }
        if not model_name or not isinstance(model_name, str):
            return empty

        ir_model = (
            self.env["ir.model"].sudo().search([("model", "=", model_name)], limit=1)
        )
        if not ir_model:
            return empty

        config = (
            self.env["terpo.ai.confidential"]
            .sudo()
            .search([("model_id", "=", ir_model.id)], limit=1)
        )
        if not config:
            return empty

        model_policy = False
        if config.confidential:
            model_policy = config.policy or "block"
        fields = {
            line.field_id.name: {
                "policy": line.policy or "mask",
                "profile": line.profile or "generic",
                "regex": line.regex,
                "replacement": line.replacement or "***",
            }
            for line in config.field_ids
        }

        return {
            "model": model_name,
            "model_policy": model_policy,
            "model_profile": config.profile or "generic",
            "model_regex": config.regex,
            "model_replacement": config.replacement or "***",
            "fields": fields,
            "has_any": bool(model_policy or fields),
        }

    def get_field_policy(self, conf, field_name):
        """Return ``(policy, profile, regex, replacement)`` for a field."""
        if not conf or conf.get("model_policy") == "block":
            return (
                "block",
                conf.get("model_profile") if conf else "generic",
                None,
                "***",
            )

        field_conf = (conf.get("fields") or {}).get(field_name)
        if field_conf:
            policy = field_conf.get("policy") or "inherit"
            if policy == "inherit":
                policy = conf.get("model_policy") or False
            if policy:
                profile = field_conf.get("profile") or "inherit"
                if profile == "inherit":
                    profile = conf.get("model_profile") or "generic"
                return (
                    policy,
                    profile,
                    field_conf.get("regex") or conf.get("model_regex"),
                    field_conf.get("replacement") or conf.get("model_replacement"),
                )

        if conf.get("model_policy") == "mask":
            return (
                "mask",
                conf.get("model_profile") or "generic",
                conf.get("model_regex"),
                conf.get("model_replacement") or "***",
            )

        return (False, None, None, None)

    def get_path_policy(self, model_name, path, conf=None):
        """Return the first confidentiality policy found along a dotted path."""
        if not path or not isinstance(path, str):
            return (False, None, None, None)
        if conf is None:
            conf = self.get_model_confidentiality(model_name)

        current_model = model_name
        current_conf = conf
        for part in path.split("."):
            if not part:
                continue
            policy = self.get_field_policy(current_conf, part)
            if policy[0]:
                return policy

            field = self.env[current_model] if current_model in self.env else None
            field_obj = field._fields.get(part) if field is not None else None
            if not field_obj or not field_obj.relational:
                break
            current_model = field_obj.comodel_name
            current_conf = self.get_model_confidentiality(current_model)

        return (False, None, None, None)

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def validate_tool_call(self, tool, parameters):
        """Validate a tool call before its implementation is executed."""
        params = self._as_dict(parameters)
        if not params:
            return

        implementation = tool.implementation
        model_name = params.get("model") or params.get("model_name")
        if implementation != "function" and (
            not model_name or not isinstance(model_name, str)
        ):
            return

        if implementation == "odoo_record_retriever":
            self._validate_read(model_name, params)
        elif implementation == "odoo_record_creator":
            self._validate_create(model_name, params)
        elif implementation == "odoo_record_updater":
            self._validate_update(model_name, params)
        elif implementation == "odoo_record_unlinker":
            self._validate_unlink(model_name, params)
        elif implementation == "odoo_model_inspector":
            self._validate_inspector(model_name)
        elif implementation == "odoo_model_method_executor":
            self._validate_method_executor(model_name)
        elif implementation == "function":
            self._validate_function_tool(tool)

    def _validate_read(self, model_name, params):
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

        self.check_domain(model_name, params.get("domain"), conf=conf)
        for path in self._as_list(params.get("fields")):
            policy = self.get_path_policy(model_name, path, conf=conf)
            if policy[0] == "block":
                self._deny_field(model_name, path)

    def _validate_create(self, model_name, params):
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

        fields = self._as_dict(params.get("fields"))
        if fields:
            self._check_write_vals(model_name, fields, conf=conf)

        for record_vals in self._as_list(params.get("records")):
            if isinstance(record_vals, dict):
                self._check_write_vals(model_name, record_vals, conf=conf)

    def _validate_update(self, model_name, params):
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

        self.check_domain(model_name, params.get("domain"), conf=conf)
        values = self._as_dict(params.get("values"))
        if values:
            self._check_write_vals(model_name, values, conf=conf)

    def _validate_unlink(self, model_name, params):
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)
        self.check_domain(model_name, params.get("domain"), conf=conf)

    def _validate_inspector(self, model_name):
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

    def _validate_method_executor(self, model_name):
        conf = self.get_model_confidentiality(model_name)
        if conf["has_any"]:
            _logger.warning(
                "LLM confidentiality policy blocked method executor on model %s",
                model_name,
            )
            raise UserError(
                _(
                    "The method executor is not allowed for model '%s' because it "
                    "has confidentiality restrictions."
                )
                % model_name
            )

    def _validate_function_tool(self, tool):
        model_name = tool.decorator_model
        if not model_name:
            return
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

        icp = self.env["ir.config_parameter"].sudo()
        strict = icp.get_param(
            "terpo_ai_confidential.strict_custom_tools",
            icp.get_param(
                "terpo_llm_assistant_confidential.strict_custom_tools", "False"
            ),
        )
        if str(strict).lower() in ("1", "true", "yes") and conf["has_any"]:
            _logger.warning(
                "LLM confidentiality strict mode blocked custom tool %s on model %s",
                tool.name,
                model_name,
            )
            raise UserError(
                _(
                    "Custom tool '%(tool)s' is not allowed on model '%(model)s' "
                    "because it has confidentiality restrictions."
                )
                % {"tool": tool.name, "model": model_name}
            )

    def check_domain(self, model_name, domain, conf=None):
        """Deny domains that reference confidential fields."""
        if not domain:
            return
        domain = self._as_list(domain)
        if not domain:
            return
        if conf is None:
            conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

        for field_path in self._iter_domain_fields(domain):
            policy = self.get_path_policy(model_name, field_path, conf=conf)
            if policy[0] in ("block", "mask"):
                _logger.warning(
                    "LLM confidentiality policy blocked domain on %s.%s",
                    model_name,
                    field_path,
                )
                raise UserError(
                    _(
                        "Filtering by confidential field '%(model)s.%(field)s' is "
                        "not allowed for AI access."
                    )
                    % {"model": model_name, "field": field_path}
                )

    def check_order(self, model_name, order):
        """Deny ordering by confidential fields (side-channel protection)."""
        if not order:
            return
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

        for token in str(order).split(","):
            field_name = token.strip().split(" ")[0]
            if not field_name:
                continue
            policy = self.get_path_policy(model_name, field_name, conf=conf)
            if policy[0] in ("block", "mask"):
                raise UserError(
                    _(
                        "Sorting by confidential field '%(model)s.%(field)s' is "
                        "not allowed for AI access."
                    )
                    % {"model": model_name, "field": field_name}
                )

    def _check_write_vals(self, model_name, values, conf=None, depth=0):
        if depth > 5:
            return
        if conf is None:
            conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            self._deny_model(model_name)

        model = self.env[model_name] if model_name in self.env else None
        for field_name, value in values.items():
            field = model._fields.get(field_name) if model is not None else None
            policy = self.get_field_policy(conf, field_name)
            if policy[0] in ("block", "mask"):
                _logger.warning(
                    "LLM confidentiality policy blocked write on %s.%s",
                    model_name,
                    field_name,
                )
                raise UserError(
                    _(
                        "AI is not allowed to write confidential field "
                        "'%(model)s.%(field)s'."
                    )
                    % {"model": model_name, "field": field_name}
                )

            if (
                field
                and field.relational
                and field.type
                in (
                    "one2many",
                    "many2many",
                )
            ):
                child_conf = self.get_model_confidentiality(field.comodel_name)
                if child_conf["model_policy"] == "block":
                    self._deny_model(field.comodel_name)
                for command in value or []:
                    if (
                        isinstance(command, (list, tuple))
                        and len(command) >= 3
                        and command[0] in (0, 1)
                        and isinstance(command[2], dict)
                    ):
                        self._check_write_vals(
                            field.comodel_name,
                            command[2],
                            conf=child_conf,
                            depth=depth + 1,
                        )

    # ------------------------------------------------------------------
    # Result sanitization
    # ------------------------------------------------------------------

    def sanitize_tool_result(self, tool, parameters, result):
        """Sanitize a tool result before it is stored and sent to the LLM."""
        params = self._as_dict(parameters)
        implementation = tool.implementation
        model_name = params.get("model") or params.get("model_name")

        if implementation == "odoo_record_retriever":
            return self.sanitize_rows(model_name, result)
        if implementation == "odoo_record_creator":
            return self.sanitize_record_summaries(model_name, result)
        if implementation == "odoo_record_unlinker":
            return self.sanitize_record_summaries(
                model_name, result, list_key="deleted_records"
            )
        if implementation == "odoo_model_inspector":
            return self.sanitize_model_metadata(model_name, result)
        if implementation == "function" and tool.decorator_model:
            return self.sanitize_payload(tool.decorator_model, result)
        return result

    def sanitize_rows(self, model_name, rows):
        """Sanitize a ``search_read``/``read`` result."""
        if not isinstance(rows, list):
            return rows
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            return []

        model = self.env[model_name] if model_name in self.env else None
        sanitized = []
        for row in rows:
            if not isinstance(row, dict):
                sanitized.append(row)
                continue

            clean = {}
            for key, value in row.items():
                if key == "id":
                    clean[key] = value
                    continue

                policy = self.get_path_policy(model_name, key, conf=conf)
                if policy[0] == "block":
                    continue
                if policy[0] == "mask":
                    field = self._get_path_field(model, key)
                    clean[key] = self.mask_value(
                        field,
                        value,
                        policy[1],
                        policy[2],
                        policy[3],
                    )
                    continue

                if key == "display_name":
                    clean[key] = self.sanitize_display_name(conf, value)
                    continue

                field = model._fields.get(key) if model is not None else None
                clean[key] = self.sanitize_related_value(field, value)
            sanitized.append(clean)
        return sanitized

    def sanitize_record_summaries(self, model_name, result, list_key=None):
        """Sanitize display names returned by create/update/unlink tools."""
        if not isinstance(result, dict):
            return result
        conf = self.get_model_confidentiality(model_name)

        if "display_name" in result:
            result["display_name"] = self.sanitize_display_name(
                conf, result["display_name"]
            )

        keys = []
        if list_key:
            keys.append(list_key)
        keys.append("records")
        for key in keys:
            records = result.get(key)
            if isinstance(records, list):
                for record in records:
                    if isinstance(record, dict) and "display_name" in record:
                        record["display_name"] = self.sanitize_display_name(
                            conf, record["display_name"]
                        )
        return result

    def sanitize_model_metadata(self, model_name, result):
        """Hide confidential fields from the model inspector result."""
        if not isinstance(result, dict):
            return result
        conf = self.get_model_confidentiality(model_name)
        fields = result.get("fields")
        if not isinstance(fields, dict):
            return result

        hidden = 0
        for field_name in list(fields):
            policy = self.get_field_policy(conf, field_name)
            if policy[0] in ("block", "mask"):
                fields.pop(field_name, None)
                hidden += 1
                continue
            if field_name == "display_name" and self.get_field_policy(conf, "name")[
                0
            ] in ("block", "mask"):
                fields.pop(field_name, None)
                hidden += 1

        if hidden:
            result["field_count"] = len(fields)
            result["total_fields"] = len(fields)
            result.pop("summary", None)
        return result

    def sanitize_payload(self, model_name, payload, depth=0):
        """Best-effort recursive sanitization for custom function tool results."""
        if depth > 6:
            return payload

        if isinstance(payload, list):
            return [
                self.sanitize_payload(model_name, item, depth + 1) for item in payload
            ]
        if not isinstance(payload, dict):
            return payload

        conf = self.get_model_confidentiality(model_name)
        model = self.env[model_name] if model_name in self.env else None
        clean = {}

        nested_model = None
        for hint_key in ("_model", "model_name", "model"):
            hint_value = payload.get(hint_key)
            if (
                isinstance(hint_value, str)
                and hint_value in self.env
                and (
                    hint_key != "model"
                    or "model" not in (model._fields if model is not None else {})
                )
            ):
                nested_model = hint_value
                break
        if nested_model:
            model_name = nested_model
            conf = self.get_model_confidentiality(model_name)
            model = self.env[model_name] if model_name in self.env else None

        for key, value in payload.items():
            if key in ("_model", "model_name") or (
                key == "model"
                and isinstance(value, str)
                and value in self.env
                and "model" not in (model._fields if model is not None else {})
            ):
                clean[key] = value
                continue

            field = model._fields.get(key) if model is not None else None
            if field:
                policy = self.get_field_policy(conf, key)
                if policy[0] == "block":
                    continue
                if policy[0] == "mask":
                    clean[key] = self.mask_value(
                        field,
                        value,
                        policy[1],
                        policy[2],
                        policy[3],
                    )
                    continue
                clean[key] = self.sanitize_related_value(field, value)
                continue

            if key == "display_name":
                clean[key] = self.sanitize_display_name(conf, value)
                continue

            clean[key] = self.sanitize_payload(model_name, value, depth + 1)

        return clean

    def sanitize_display_name(self, conf, value):
        if value is None or value is False:
            return value
        policy = self.get_field_policy(conf, "name")
        if policy[0] == "block":
            return "[restricted]"
        if policy[0] == "mask":
            return self._mask_string(value, policy[1], policy[2], policy[3])
        return value

    def sanitize_related_value(self, field, value):
        if not field or not field.relational or value in (None, False):
            return value

        if field.type == "many2one":
            if isinstance(value, (list, tuple)) and len(value) == 2:
                return (
                    value[0],
                    self.sanitize_related_name(field.comodel_name, value[1]),
                )
            return value

        if field.type in ("one2many", "many2many"):
            if isinstance(value, list):
                sanitized = []
                for item in value:
                    if isinstance(item, (list, tuple)) and len(item) == 2:
                        sanitized.append(
                            (
                                item[0],
                                self.sanitize_related_name(field.comodel_name, item[1]),
                            )
                        )
                    else:
                        sanitized.append(item)
                return sanitized
            return value

        return value

    def sanitize_related_name(self, model_name, value):
        if value in (None, False):
            return value
        conf = self.get_model_confidentiality(model_name)
        if conf["model_policy"] == "block":
            return "[restricted]"
        policy = self.get_field_policy(conf, "name")
        if policy[0] == "block":
            return "[restricted]"
        if policy[0] == "mask":
            return self._mask_string(value, policy[1], policy[2], policy[3])
        return value

    # ------------------------------------------------------------------
    # Masking
    # ------------------------------------------------------------------

    def mask_value(self, field, value, profile, regex=None, replacement=None):
        """Mask a value according to its field type and the configured profile."""
        if value is None:
            return None
        if profile == "binary_omit":
            return "[binary omitted]"

        field_type = field.type if field else "char"

        if field_type == "binary":
            return "[binary omitted]"
        if field_type in ("one2many", "many2many"):
            return "[restricted]"
        if field_type == "many2one":
            if isinstance(value, (list, tuple)) and len(value) == 2:
                target_conf = self.get_model_confidentiality(field.comodel_name)
                if target_conf["model_policy"] == "block":
                    return (value[0], "[restricted]")
                return (
                    value[0],
                    self._mask_string(value[1], profile, regex, replacement),
                )
            return value
        if field_type == "reference":
            return "[restricted]"
        if field_type in ("date", "datetime"):
            return self._mask_date(value, profile, regex, replacement)
        if field_type in ("integer", "float", "monetary"):
            return self._mask_number(value, profile, regex, replacement)
        if field_type == "boolean":
            return "***"
        if field_type == "selection":
            return "***"
        if field_type == "html":
            value = tools.html2plaintext(str(value))

        return self._mask_string(value, profile, regex, replacement)

    def _mask_string(self, value, profile, regex=None, replacement=None):
        if value is None or value is False:
            return value
        text = str(value)

        if profile == "email_full":
            return self._generic_mask(text)
        if profile == "email_domain":
            if "@" in text:
                local, domain = text.rsplit("@", 1)
                local_mask = (local[0] + "***") if local else "***"
                return f"{local_mask}@{domain}"
            return self._generic_mask(text)
        if profile == "phone_last4":
            return re.sub(r"\d(?=(?:\D*\d){4})", "*", text)
        if profile == "name_initial":
            return " ".join(
                (part[0] + "***") if part else part for part in text.split(" ")
            )
        if profile == "number_range":
            return self._mask_number(text, profile, regex, replacement)
        if profile == "date_year":
            return self._mask_date(text, profile, regex, replacement)
        if profile == "custom_regex":
            return self._mask_custom_regex(text, regex, replacement)
        return self._generic_mask(text)

    def _mask_custom_regex(self, text, regex, replacement):
        if not regex:
            return self._generic_mask(text)
        try:
            return re.sub(regex, replacement or "***", text)
        except re.error:
            _logger.warning(
                "Invalid LLM confidentiality regex %s, falling back to generic mask",
                regex,
            )
            return self._generic_mask(text)

    def _generic_mask(self, text):
        if len(text) <= 2:
            return "*" * len(text)
        return f"{text[0]}{'*' * (len(text) - 2)}{text[-1]}"

    def _mask_date(self, value, profile, regex=None, replacement=None):
        if profile == "custom_regex":
            return self._mask_custom_regex(str(value), regex, replacement)
        if isinstance(value, (date, datetime)):
            return value.strftime("%Y-**-**")
        text = str(value)
        if len(text) >= 4 and text[:4].isdigit():
            return f"{text[:4]}-**-**"
        return self._generic_mask(text)

    def _mask_number(self, value, profile, regex=None, replacement=None):
        if profile == "custom_regex":
            return self._mask_custom_regex(str(value), regex, replacement)
        if profile != "number_range":
            return "***"
        try:
            number = float(value)
        except (TypeError, ValueError):
            return self._generic_mask(str(value))
        magnitude = 10 ** max(len(str(int(abs(number)))) - 1, 0)
        return f"{int(magnitude)}-{int(magnitude * 10)}"

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _get_path_field(self, model, path):
        if model is None or not path:
            return None
        current_model = model
        field = None
        for part in path.split("."):
            if current_model is None:
                return None
            field = current_model._fields.get(part)
            if not field:
                return None
            if not field.relational:
                return field
            current_model = (
                self.env[field.comodel_name] if field.comodel_name in self.env else None
            )
        return field

    def _iter_domain_fields(self, domain):
        if not isinstance(domain, (list, tuple)):
            return
        if (
            len(domain) == 3
            and isinstance(domain[0], str)
            and domain[0] not in ("&", "|", "!")
        ):
            yield domain[0]
            return
        for item in domain:
            if isinstance(item, (list, tuple)):
                yield from self._iter_domain_fields(item)

    def _as_dict(self, value):
        if value is None:
            return {}
        if isinstance(value, dict):
            return value
        if hasattr(value, "model_dump"):
            return value.model_dump()
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, dict) else {}
            except (TypeError, ValueError):
                return {}
        return {}

    def _as_list(self, value):
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return list(value)
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, (list, tuple)) else []
            except (TypeError, ValueError):
                return []
        return []

    def _deny_model(self, model_name):
        _logger.warning(
            "LLM confidentiality policy blocked model %s for user %s",
            model_name,
            self.env.user.id,
        )
        raise UserError(
            _("AI access to model '%s' is restricted by the confidentiality policy.")
            % model_name
        )

    def _deny_field(self, model_name, field_name):
        _logger.warning(
            "LLM confidentiality policy blocked field %s.%s for user %s",
            model_name,
            field_name,
            self.env.user.id,
        )
        raise UserError(
            _("AI access to confidential field '%(model)s.%(field)s' is restricted.")
            % {"model": model_name, "field": field_name}
        )
