from odoo import _, api, fields, models


class TerpoAiConfidentialAudit(models.Model):
    _name = "terpo.ai.confidential.audit"
    _description = "TERPO AI Confidentiality Audit Event"
    _order = "create_date desc, id desc"
    _rec_name = "operation"

    user_id = fields.Many2one(
        "res.users",
        string="User",
        required=True,
        index=True,
        ondelete="restrict",
    )
    tool_id = fields.Many2one(
        "terpo.ai.tool",
        string="Tool",
        index=True,
        ondelete="set null",
    )
    tool_name = fields.Char(string="Tool Name", index=True)
    thread_id = fields.Many2one(
        "terpo.ai.thread",
        string="Thread",
        index=True,
        ondelete="set null",
    )
    model_name = fields.Char(string="Model", index=True)
    operation = fields.Char(string="Operation", index=True)
    event_type = fields.Selection(
        [
            ("tool_call", "Tool Call"),
            ("context", "Context Sanitization"),
            ("prompt", "Prompt Sanitization"),
            ("sanitizer", "Sanitizer"),
            ("config", "Configuration Change"),
            ("contract", "Tool Contract"),
            ("retention", "Retention"),
        ],
        string="Event Type",
        default="tool_call",
        required=True,
        index=True,
    )
    decision = fields.Selection(
        [
            ("allowed", "Allowed"),
            ("blocked", "Blocked"),
            ("masked", "Masked"),
        ],
        string="Decision",
        required=True,
        index=True,
    )
    reason_code = fields.Char(string="Reason Code", index=True)
    field_names = fields.Json(string="Field Names")
    request_uid = fields.Char(string="Request UID", index=True)
    source = fields.Char(string="Source", index=True)
    duration_ms = fields.Integer(string="Duration (ms)")
    policy_version = fields.Char(string="Policy Version")
    archived = fields.Boolean(string="Archived", default=False, index=True)
    archived_date = fields.Datetime(string="Archived On")

    @api.model
    def _cron_archive_and_purge(self):
        return self.env["terpo.ai.confidential.audit.service"].archive_and_purge()
