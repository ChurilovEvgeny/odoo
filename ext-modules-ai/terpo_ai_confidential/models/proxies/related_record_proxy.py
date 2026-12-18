from datetime import date, datetime

from odoo import models
from odoo.exceptions import UserError

from odoo.addons.terpo_ai_thread.models.terpo_ai_thread import RelatedRecordProxy


class ConfidentialRelatedRecordProxy(RelatedRecordProxy):
    """Policy/masking adapter on top of the generic RelatedRecordProxy."""

    def __init__(self, record):
        super().__init__(record)
        env = record.env
        self._engine = env["terpo.ai.confidential.policy.engine"]
        self._masking = env["terpo.ai.confidential.masking.engine"]
        self._sanitizer = env["terpo.ai.confidential.data.sanitizer"]
        self._conf = self._engine.get_model_policy(record._name)

    def _get_field_policy(self, field, field_name):
        if not self._conf or not self._conf.get("exists"):
            return {"decision": "block"}
        return self._engine.resolve_policy(self._record._name, field_name, "read")

    def _format_masked_value(self, field, field_name, value, default, policy):
        profile = policy.get("masking_profile") or "generic"
        regex = policy.get("masking_regex")
        replacement = policy.get("masking_replacement")
        if field.type == "many2one" and isinstance(value, models.BaseModel) and value:
            return self._masking.mask_string(value.display_name, profile, regex, replacement)
        return self._masking.mask_value(field, value, profile, regex, replacement)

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
                if isinstance(value, models.BaseModel) and value:
                    return self._masking.mask_string(value.display_name)
                return "[restricted]"
            if not isinstance(value, models.BaseModel) or not value:
                return default
            return self._sanitizer.sanitize_display_name(field.comodel_name, value.display_name)
        if field.type in ("one2many", "many2many"):
            if relation_policy == "omit":
                return []
            if relation_policy == "mask":
                return "[restricted]"
            if not value:
                return []
            return [
                self._sanitizer.sanitize_display_name(field.comodel_name, item.display_name)
                for item in value
            ]
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, models.BaseModel):
            return self._sanitizer.sanitize_display_name(self._record._name, value.display_name)
        if isinstance(value, str):
            try:
                self._sanitizer._check_string(value)
            except UserError:
                return default
        return value

    def get_display_name(self):
        if not self._record:
            return None
        return self._sanitizer.sanitize_display_name(
            self._record._name, self._record.display_name
        )

    def get_record_id(self):
        if not self._record:
            return None
        record_id = self._record.id
        if not (self._conf or {}).get("preserve_record_ids", True):
            return self._sanitizer._pseudonymize_id(self._record._name, record_id)
        return record_id

    def _proxy_record_data(self):
        if not self._record:
            return super()._proxy_record_data()
        if self._engine.resolve_policy(self._record._name, operation="read")["decision"] == "block":
            return {"model": None, "id": None, "display_name": "[restricted]"}
        return {
            "model": self._record._name,
            "id": self.get_record_id(),
            "display_name": self.get_display_name(),
        }
