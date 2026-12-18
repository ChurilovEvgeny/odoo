from unittest.mock import patch

from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged

from ..models.common import TerpoAiConfidentialityError


@tagged("post_install", "-at_install")
class TestGateway(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.gateway = cls.env["terpo.ai.confidentiality.gateway"]
        cls.sanitizer = cls.env["terpo.ai.confidential.data.sanitizer"]
        cls.retriever = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.name_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "name")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.partner = cls.env["res.partner"].create(
            {"name": "Gateway Partner", "email": "gateway@example.com"}
        )

    def setUp(self):
        super().setUp()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        self.config.write(
            {
                "read_policy": "allow",
                "create_policy": "allow",
                "write_policy": "allow",
                "unlink_policy": "allow",
                "strict_relations": False,
                "preserve_record_ids": True,
            }
        )
        self.config.field_ids.unlink()

    def _flag(self, field, **vals):
        line = self.config.field_ids.filtered(lambda item: item.field_id == field)
        if line:
            line.write(vals)
            return line
        return self.env["terpo.ai.confidential.field"].create(
            {"config_id": self.config.id, "field_id": field.id, **vals}
        )

    def test_execute_tool_separates_display_and_llm_payloads(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        response = self.gateway.execute_tool(
            self.retriever,
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["name", "email"],
            },
            channel="test",
        )
        self.assertEqual(response["display_result"][0]["email"], "gateway@example.com")
        self.assertTrue(response["llm_redacted"])
        self.assertEqual(response["security_status"], "masked")
        audit = self.env["terpo.ai.confidential.audit"].search(
            [
                ("tool_id", "=", self.retriever.id),
                ("model_name", "=", "res.partner"),
                ("operation", "=", "read"),
            ],
            limit=1,
        )
        self.assertTrue(audit)
        self.assertEqual(audit.decision, "masked")
        self.assertIn("email", audit.field_names)

    def test_execute_returns_only_sanitized_llm_result(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        result = self.retriever.execute(
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["name", "email"],
            }
        )
        self.assertEqual(result[0]["email"], "g***@example.com")

    def test_blocked_tool_is_not_executed_and_audited(self):
        self.config.write({"read_policy": "block"})
        raised = False
        try:
            self.gateway.execute_tool(
                self.retriever,
                {
                    "model": "res.partner",
                    "domain": [("id", "=", self.partner.id)],
                    "fields": ["name"],
                },
                channel="test",
            )
        except UserError:
            raised = True
        self.assertTrue(raised)
        self.partner.invalidate_recordset()
        self.assertEqual(self.partner.name, "Gateway Partner")
        audit = self.env["terpo.ai.confidential.audit"].search(
            [
                ("tool_id", "=", self.retriever.id),
                ("decision", "=", "blocked"),
                ("model_name", "=", "res.partner"),
            ],
            limit=1,
        )
        self.assertTrue(audit)
        self.assertEqual(audit.reason_code, "operation_blocked")

    def test_sanitizer_error_never_returns_raw_result(self):
        error = TerpoAiConfidentialityError("limit exceeded", reason_code="limit_exceeded")
        raised = False
        with patch.object(
            type(self.env["terpo.ai.confidentiality.gateway"]),
            "_sanitize_tool_result",
            side_effect=error,
        ):
            try:
                self.gateway.execute_tool(
                    self.retriever,
                    {"model": "res.partner", "domain": [], "fields": ["name"]},
                    channel="test",
                )
            except TerpoAiConfidentialityError:
                raised = True
        self.assertTrue(raised)
        audit = self.env["terpo.ai.confidential.audit"].search(
            [("decision", "=", "blocked"), ("reason_code", "=", "limit_exceeded")],
            limit=1,
        )
        self.assertTrue(audit)

    def test_external_payload_requires_schema_and_sanitizes(self):
        with self.assertRaises(UserError):
            self.gateway.sanitize_external_payload({"email": "gateway@example.com"})
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        sanitized = self.gateway.sanitize_external_payload(
            {"email": "gateway@example.com"},
            schema={"model": "res.partner", "fields": ["email"]},
        )
        self.assertEqual(sanitized["email"], "g***@example.com")

    def test_context_and_prompt_values_are_sanitized(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        self._flag(self.name_field, read_policy="mask", profile="generic")
        self.config.write({"preserve_record_ids": False})
        context = self.gateway.sanitize_context(
            {
                "related_record": self.partner,
                "related_display_name": "Gateway Partner",
                "related_res_id": self.partner.id,
                "record_email": "gateway@example.com",
            }
        )
        self.assertEqual(context["related_display_name"], self.env["terpo.ai.confidential.masking.engine"].mask_string("Gateway Partner", "generic"))
        self.assertEqual(context["record_email"], "g***@example.com")
        self.assertNotEqual(context["related_res_id"], self.partner.id)
        self.assertTrue(hasattr(context["related_record"], "get_field"))
        values = self.gateway.sanitize_prompt_values(
            {"email": "gateway@example.com", "record_name": "Gateway Partner"},
            model_name="res.partner",
        )
        self.assertEqual(values["email"], "g***@example.com")
        self.assertEqual(values["record_name"], self.env["terpo.ai.confidential.masking.engine"].mask_string("Gateway Partner", "generic"))

    def test_audit_does_not_store_raw_values(self):
        self._flag(self.email_field, read_policy="mask", profile="email_domain")
        self.gateway.execute_tool(
            self.retriever,
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["email"],
            },
            channel="test",
        )
        audit = self.env["terpo.ai.confidential.audit"].search(
            [("tool_id", "=", self.retriever.id)], order="id desc", limit=1
        )
        serialized = str(audit.read())
        self.assertNotIn("gateway@example.com", serialized)
