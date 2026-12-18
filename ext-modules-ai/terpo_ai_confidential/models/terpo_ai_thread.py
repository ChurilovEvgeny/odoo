from odoo import api, models

from .proxies.related_record_proxy import ConfidentialRelatedRecordProxy


class TerpoAiThread(models.Model):
    _inherit = "terpo.ai.thread"

    @api.model
    def _get_related_record_proxy(self, record):
        if record:
            return ConfidentialRelatedRecordProxy(record)
        return super()._get_related_record_proxy(record)

    def _prepare_llm_context(self, context):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_context(
            context, thread=self
        )

    def _prepare_provider_messages(self, messages):
        return self.env["terpo.ai.confidentiality.gateway"].sanitize_prompt_values(
            messages
        )
