from odoo import _, api, fields, models

from odoo.addons.terpo_ai.services.request_context import get_request_uid as _get_request_uid

from ..common import REASON_CODES



class TerpoAiConfidentialAuditService(models.AbstractModel):
    _name = "terpo.ai.confidential.audit.service"
    _description = "TERPO AI Confidentiality Audit Service"

    @api.model
    def get_request_uid(self):
        return _get_request_uid(self.env)

    @api.model
    def log(
        self,
        decision,
        model_name=None,
        operation=None,
        tool=None,
        thread=None,
        reason_code=False,
        field_names=None,
        source=None,
        request_uid=None,
        duration_ms=0,
        policy_version=None,
        event_type="tool_call",
        user=None,
    ):
        """Append an audit event without storing raw values or payloads."""
        if decision not in ("allowed", "blocked", "masked"):
            decision = "blocked"
        tool_record = self._resolve_tool(tool)
        thread_record = self._resolve_thread(thread)
        safe_fields = self._safe_field_names(field_names)
        vals = {
            "user_id": (user or self.env.user).id,
            "tool_id": tool_record.id if tool_record else False,
            "tool_name": tool_record.name if tool_record else (tool.name if isinstance(tool, str) else False),
            "thread_id": thread_record.id if thread_record else False,
            "model_name": str(model_name)[:128] if model_name else False,
            "operation": str(operation)[:64] if operation else False,
            "event_type": event_type or "tool_call",
            "decision": decision,
            "reason_code": str(reason_code)[:128] if reason_code else False,
            "field_names": safe_fields,
            "request_uid": request_uid or self.get_request_uid(),
            "source": str(source)[:64] if source else False,
            "duration_ms": max(0, int(duration_ms or 0)),
            "policy_version": str(policy_version)[:128] if policy_version else False,
        }
        # Technical audit storage intentionally uses sudo; no business data is
        # read or written here, and the model is append-only for managers.
        return self.env["terpo.ai.confidential.audit"].sudo().create(vals)

    @api.model
    def log_policy_decision(self, policy, **kwargs):
        decision = policy.get("decision") if isinstance(policy, dict) else "blocked"
        if decision == "allow":
            decision = "allowed"
        elif decision == "mask":
            decision = "masked"
        return self.log(
            decision,
            model_name=policy.get("model") if isinstance(policy, dict) else kwargs.pop("model_name", None),
            operation=policy.get("operation") if isinstance(policy, dict) else kwargs.pop("operation", None),
            reason_code=policy.get("reason_code") if isinstance(policy, dict) else kwargs.pop("reason_code", False),
            policy_version=policy.get("policy_version") if isinstance(policy, dict) else kwargs.pop("policy_version", None),
            **kwargs,
        )

    @api.model
    def log_sanitizer_error(self, error, model_name=None, operation="read", tool=None, **kwargs):
        reason_code = getattr(error, "reason_code", None) or REASON_CODES["sanitization_failed"]
        kwargs.setdefault("event_type", "sanitizer")
        return self.log(
            "blocked",
            model_name=model_name,
            operation=operation,
            tool=tool,
            reason_code=reason_code,
            **kwargs,
        )

    @api.model
    def archive_and_purge(self):
        """Apply retention policy. Returns a summary dictionary."""
        icp = self.env["ir.config_parameter"].sudo()
        archive_days = self._as_days(
            icp.get_param("terpo_ai_confidential.audit_archive_days", "90"), 90
        )
        retention_days = self._as_days(
            icp.get_param("terpo_ai_confidential.audit_retention_days", "365"), 365
        )
        now = fields.Datetime.now()
        archive_cutoff = fields.Datetime.subtract(now, days=archive_days)
        purge_cutoff = fields.Datetime.subtract(now, days=retention_days)
        Audit = self.env["terpo.ai.confidential.audit"].sudo()
        to_archive = Audit.search(
            [("archived", "=", False), ("create_date", "<", archive_cutoff)]
        )
        archived_count = len(to_archive)
        if to_archive:
            to_archive.write({"archived": True, "archived_date": now})
        to_purge = Audit.search(
            [("archived", "=", True), ("create_date", "<", purge_cutoff)]
        )
        purged_count = len(to_purge)
        if to_purge:
            to_purge.unlink()
        if archived_count or purged_count:
            self.log(
                "allowed",
                operation="retention",
                reason_code="retention_applied",
                event_type="retention",
                source="cron",
                user=self.env.ref("base.user_root"),
            )
        return {"archived": archived_count, "purged": purged_count}

    def _as_days(self, value, default):
        try:
            days = int(value)
        except (TypeError, ValueError):
            return default
        return max(0, days)

    def _resolve_tool(self, tool):
        if not tool:
            return False
        if hasattr(tool, "_name") and tool._name == "terpo.ai.tool":
            return tool.exists()
        return False

    def _resolve_thread(self, thread):
        if not thread:
            return False
        if hasattr(thread, "_name") and thread._name == "terpo.ai.thread":
            return thread.exists()
        return False

    def _safe_field_names(self, field_names):
        if not field_names:
            return []
        if isinstance(field_names, str):
            field_names = [item.strip() for item in field_names.split(",")]
        if not isinstance(field_names, (list, tuple, set)):
            return []
        safe = []
        for name in list(field_names)[:100]:
            if isinstance(name, str):
                safe.append(name[:128])
            elif isinstance(name, (list, tuple)) and name:
                safe.append(str(name[0])[:128])
        return safe
