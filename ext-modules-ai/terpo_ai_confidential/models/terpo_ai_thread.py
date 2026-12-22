from odoo import api, models

from .proxies.related_record_proxy import ConfidentialRelatedRecordProxy


class TerpoAiThread(models.Model):
    _inherit = "terpo.ai.thread"

    @api.model
    def _get_related_record_proxy(self, record, tool=None):
        if record:
            return ConfidentialRelatedRecordProxy(record, tool=tool)
        return super()._get_related_record_proxy(record)

    def _prepare_llm_context(self, context):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_context(
            context, thread=self
        )

    def _prepare_provider_messages(self, messages):
        model_name = self.model if self.model and self.model in self.env else None
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_provider_messages(
            messages, model_name=model_name
        )
