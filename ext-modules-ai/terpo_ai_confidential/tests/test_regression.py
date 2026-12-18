from odoo.tests import TransactionCase, tagged


@tagged("post_install", "-at_install")
class TestRegression(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.partner = cls.env["res.partner"].create(
            {"name": "Regression Partner", "email": "regression@example.com"}
        )
        cls.retriever = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")

    def setUp(self):
        super().setUp()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        self.config.write(
            {
                "default_policy": "inherit",
                "read_policy": "inherit",
                "create_policy": "inherit",
                "write_policy": "inherit",
                "unlink_policy": "inherit",
                "profile": "generic",
                "regex": False,
                "strict_relations": False,
                "preserve_record_ids": True,
            }
        )
        self.config.field_ids.unlink()

    def test_profile_and_field_policy_work(self):
        self.config.write({"read_policy": "mask", "profile": "generic"})
        self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "inherit",
                "write_policy": "block",
                "profile": "email_domain",
            }
        )
        rows = self.retriever.execute(
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["email"],
            }
        )
        self.assertEqual(rows[0]["email"], "r***@example.com")

    def test_standard_tool_contracts_are_present(self):
        for xmlid in (
            "terpo_ai_tool.terpo_ai_tool_odoo_record_retriever",
            "terpo_ai_tool.terpo_ai_tool_odoo_record_creator",
            "terpo_ai_tool.terpo_ai_tool_odoo_record_updater",
            "terpo_ai_tool.terpo_ai_tool_odoo_record_unlinker",
            "terpo_ai_tool.terpo_ai_tool_odoo_model_inspector",
            "terpo_ai_tool.terpo_ai_tool_odoo_model_method_executor",
        ):
            tool = self.env.ref(xmlid)
            self.assertEqual(tool.confidential_mode, "declarative", tool.name)
            self.assertTrue(tool._is_confidential_contract_configured(), tool.name)
            self.assertEqual(tool.security_contract_state, "configured", tool.name)

    def test_audit_retention_archives_and_purges(self):
        service = self.env["terpo.ai.confidential.audit.service"]
        old_audit = self.env["terpo.ai.confidential.audit"].sudo().create(
            {
                "user_id": self.env.user.id,
                "decision": "allowed",
                "event_type": "tool_call",
            }
        )
        self.env.cr.execute(
            "UPDATE terpo_ai_confidential_audit SET create_date = now() - interval '500 days' WHERE id = %s",
            (old_audit.id,),
        )
        old_audit.invalidate_recordset()
        service.archive_and_purge()
        self.assertFalse(old_audit.exists())
