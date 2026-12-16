import json
import logging
from datetime import date, datetime

from odoo import api, models
from odoo.exceptions import AccessError, UserError

from odoo.addons.terpo_ai_thread.models.terpo_ai_thread import RelatedRecordProxy

_logger = logging.getLogger(__name__)


class ConfidentialRelatedRecordProxy(RelatedRecordProxy):
    """Related record proxy enforcing TERPO AI confidentiality policies."""

    def __init__(self, record):
        super().__init__(record)
        self._guard = record.env["terpo.ai.data.guard"] if record else None

    def get_field(self, field_name, default=""):
        record = self._record
        if not record or not field_name or not isinstance(field_name, str):
            return default
        if field_name.startswith("_") or field_name not in record._fields:
            return default

        guard = self._guard
        conf = guard.get_model_confidentiality(record._name)
        if conf["model_policy"] == "block":
            return default
        policy = guard.get_field_policy(conf, field_name)
        if policy[0] == "block":
            return default

        field = record._fields[field_name]
        try:
            value = record[field_name]
        except (AccessError, UserError) as error:
            _logger.debug(
                "Access denied to field %s.%s: %s",
                record._name,
                field_name,
                error,
            )
            return default
        except Exception as error:
            _logger.debug(
                "Error accessing field %s.%s: %s",
                record._name,
                field_name,
                error,
            )
            return default

        if field.type == "many2one":
            if not value:
                return default
            name = guard.sanitize_related_name(field.comodel_name, value.display_name)
            if policy[0] == "mask":
                masked = guard.mask_value(
                    field,
                    (value.id, name),
                    policy[1],
                    policy[2],
                    policy[3],
                )
                return masked[1] if isinstance(masked, (list, tuple)) else masked
            return name

        if field.type in ("one2many", "many2many"):
            if not value:
                return []
            if policy[0] == "mask":
                return guard.mask_value(
                    field,
                    value.ids,
                    policy[1],
                    policy[2],
                    policy[3],
                )
            return [
                guard.sanitize_related_name(field.comodel_name, item.display_name)
                for item in value
            ]

        if field.type == "boolean":
            if policy[0] == "mask":
                return guard.mask_value(
                    field, value, policy[1], policy[2], policy[3]
                )
            return bool(value)

        if value is None or value is False:
            return default
        if policy[0] == "mask":
            return guard.mask_value(
                field,
                value,
                policy[1],
                policy[2],
                policy[3],
            )
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, models.BaseModel):
            return value.display_name if value else default
        return value

    def __str__(self):
        if not self._record:
            return super().__str__()
        conf = self._guard.get_model_confidentiality(self._record._name)
        if conf["model_policy"] == "block":
            return json.dumps(
                {"model": None, "id": None, "display_name": "[restricted]"},
                ensure_ascii=False,
            )
        return json.dumps(
            {
                "model": self._record._name,
                "id": self._record.id,
                "display_name": self._guard.sanitize_display_name(
                    conf,
                    self._record.display_name,
                ),
            },
            ensure_ascii=False,
        )


class TerpoAiThread(models.Model):
    _inherit = "terpo.ai.thread"

    @api.model
    def _get_related_record_proxy(self, record):
        if record:
            return ConfidentialRelatedRecordProxy(record)
        return super()._get_related_record_proxy(record)

    def get_context(self, base_context=None):
        context = super().get_context(base_context or {})
        proxy = context.get("related_record")
        record = getattr(proxy, "_record", None)
        if record:
            guard = self.env["terpo.ai.data.guard"]
            conf = guard.get_model_confidentiality(record._name)
            display_name = context.get("related_display_name")
            if conf["model_policy"] == "block":
                context["related_display_name"] = (
                    "[restricted]" if display_name else None
                )
            elif display_name is not None:
                context["related_display_name"] = guard.sanitize_display_name(
                    conf, display_name
                )
        return context
