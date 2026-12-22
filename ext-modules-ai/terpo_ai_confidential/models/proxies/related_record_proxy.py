from datetime import date, datetime

from odoo import models, tools
from odoo.exceptions import UserError

from odoo.addons.terpo_ai_thread.models.terpo_ai_thread import RelatedRecordProxy


class ConfidentialRelatedRecordProxy(RelatedRecordProxy):
    """Policy/masking adapter on top of the generic RelatedRecordProxy.

    The proxy no longer implements its own masking rules: it delegates policy
    resolution and value transformation to the Policy Engine and Data Sanitizer
    so CRUD tools, prompt context and MCP see the same result for the same
    field policy.
    """

    def __init__(self, record, tool=None):
        super().__init__(record)
        env = record.env if record else self.env if hasattr(self, "env") else None
        self._tool = tool
        if record:
            self._engine = env["terpo.ai.confidential.policy.engine"]
            self._sanitizer = env["terpo.ai.confidential.data.sanitizer"]

    def with_tool(self, tool):
        return ConfidentialRelatedRecordProxy(self._record, tool=tool)

    def _model_name(self):
        return self._record._name if self._record else None

    def _get_field_policy(self, field, field_name):
        if not self._record:
            return {"decision": "block"}
        return self._engine.resolve_policy(
            self._record._name,
            field_name=field_name,
            operation="read",
            tool=self._tool,
        )

    def _masked_display(self, field, value, policy):
        if isinstance(value, models.BaseModel) and value:
            value = (value.id, value.display_name)
        elif isinstance(value, (list, tuple)) and len(value) == 2:
            value = [value[0], value[1]]
        masked = self._sanitizer._mask_value_with_policy(field, value, policy)
        if isinstance(masked, (list, tuple)) and len(masked) == 2:
            return masked[1]
        return masked

    def _format_masked_value(self, field, field_name, value, default, policy):
        if field.type == "many2one":
            if (policy.get("relation_policy") or "preserve") == "omit":
                return None
            return self._masked_display(field, value, policy)
        if field.type in ("one2many", "many2many"):
            if (policy.get("relation_policy") or "preserve") == "omit":
                return []
            return "[restricted]"
        return self._sanitizer._mask_value_with_policy(field, value, policy)

    def _format_field_value(self, field, field_name, value, default, policy=None):
        policy = policy or {}
        if field.type == "boolean":
            return bool(value)
        if value is None or value is False:
            return default
        relation_policy = policy.get("relation_policy") or "preserve"
        if field.type == "many2one":
            if relation_policy == "omit":
                return None
            if relation_policy == "mask":
                return self._masked_display(field, value, policy)
            if isinstance(value, models.BaseModel) and value:
                return self._sanitizer.sanitize_display_name(
                    field.comodel_name,
                    value.display_name,
                    tool=self._tool,
                )
            return value
        if field.type in ("one2many", "many2many"):
            if relation_policy == "omit":
                return []
            if relation_policy == "mask":
                return "[restricted]"
            if not value:
                return []
            if isinstance(value, models.BaseModel):
                return [
                    self._sanitizer.sanitize_display_name(
                        field.comodel_name,
                        item.display_name,
                        tool=self._tool,
                    )
                    for item in value
                ]
            names = []
            for item in value:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    names.append(
                        self._sanitizer.sanitize_display_name(
                            field.comodel_name, item[1], tool=self._tool
                        )
                    )
                elif isinstance(item, str):
                    names.append(item)
                else:
                    names.append(str(item))
            return names
        if field.type == "binary":
            return "[binary omitted]"
        if field.type in ("reference", "many2one_reference"):
            return "[restricted]"
        if field.type == "html":
            return tools.html2plaintext(str(value))
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, models.BaseModel):
            return self._sanitizer.sanitize_display_name(
                self._model_name(), value.display_name, tool=self._tool
            )
        if isinstance(value, str):
            try:
                self._sanitizer._check_string(value)
            except UserError:
                return default
        return value

    def get_display_name(self):
        if not self._record:
            return None
        try:
            display_name = self._record.display_name
        except Exception:
            display_name = None
        return self._sanitizer.sanitize_display_name(
            self._model_name(), display_name, tool=self._tool
        )

    def get_record_id(self):
        if not self._record:
            return None
        engine = self._engine
        policy = engine.resolve_policy(
            self._model_name(), operation="read", tool=self._tool
        )
        if policy.get("decision") == "block":
            return None
        conf = engine.get_model_policy(self._model_name())
        record_id = self._record.id
        if not conf.get("preserve_record_ids", True):
            return self._sanitizer._pseudonymize_id(self._model_name(), record_id)
        return record_id

    def _proxy_record_data(self):
        if not self._record:
            return super()._proxy_record_data()
        if self._engine.resolve_policy(
            self._model_name(), operation="read", tool=self._tool
        )["decision"] == "block":
            return {"model": None, "id": None, "display_name": "[restricted]"}
        return {
            "model": self._record._name,
            "id": self.get_record_id(),
            "display_name": self.get_display_name(),
        }
