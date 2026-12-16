from odoo import models


class TerpoAiPromptTest(models.TransientModel):
    _inherit = "terpo.ai.prompt.test"

    def _generate_sample_context_direct(self, record):
        context = super()._generate_sample_context_direct(record)
        if not record or not context:
            return context
        guard = self.env["terpo.ai.data.guard"]
        conf = guard.get_model_confidentiality(record._name)
        if conf["model_policy"] == "block":
            return {}
        for key in list(context):
            if not key.startswith("record_"):
                continue
            field_name = key[len("record_") :]
            if field_name == "display_name":
                context[key] = guard.sanitize_display_name(conf, context[key])
                continue
            field = record._fields.get(field_name)
            if not field:
                continue
            policy = guard.get_field_policy(conf, field_name)
            if policy[0] == "block":
                context.pop(key, None)
            elif policy[0] == "mask":
                value = context[key]
                if field.relational:
                    value = str(value)
                    context[key] = guard._mask_string(
                        value, policy[1], policy[2], policy[3]
                    )
                else:
                    context[key] = guard.mask_value(
                        field, value, policy[1], policy[2], policy[3]
                    )
        return context
