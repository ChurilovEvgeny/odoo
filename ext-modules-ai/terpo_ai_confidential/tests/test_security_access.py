import json
from unittest.mock import patch

from odoo.exceptions import AccessError, UserError
from odoo.tests import TransactionCase, tagged


@tagged("post_install", "-at_install")
class TestSecurityAccess(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.retriever = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")
        cls.regular_user = cls.env["res.users"].create(
            {
                "name": "Regular Confidential User",
                "login": "regular_confidential_user",
                "groups_id": [(6, 0, [cls.env.ref("base.group_user").id])],
            }
        )
        cls.audit_viewer = cls.env["res.users"].create(
            {
                "name": "Audit Viewer User",
                "login": "audit_viewer_user",
                "groups_id": [
                    (
                        6,
                        0,
                        [
                            cls.env.ref("base.group_user").id,
                            cls.env.ref(
                                "terpo_ai_confidential.group_terpo_ai_confidential_audit_viewer"
                            ).id,
                        ],
                    )
                ],
            }
        )
        cls.manager = cls.env["res.users"].create(
            {
                "name": "Confidential Manager User",
                "login": "confidential_manager_user",
                "groups_id": [
                    (
                        6,
                        0,
                        [
                            cls.env.ref("base.group_user").id,
                            cls.env.ref(
                                "terpo_ai_confidential.group_terpo_ai_confidential_manager"
                            ).id,
                        ],
                    )
                ],
            }
        )
        cls.partner = cls.env["res.partner"].create(
            {"name": "Secure Partner", "email": "secure@example.com"}
        )

    def setUp(self):
        super().setUp()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        self.config.write(
            {
                "read_policy": "allow",
                "write_policy": "allow",
                "create_policy": "allow",
                "unlink_policy": "allow",
            }
        )
        self.config.field_ids.unlink()

    def test_regular_user_cannot_read_or_modify_configuration(self):
        for model_name, values in (
            ("terpo.ai.confidential", {"model_id": self.partner_model.id}),
            (
                "terpo.ai.confidential.field",
                {"config_id": self.config.id, "field_id": self.email_field.id},
            ),
        ):
            with self.assertRaises(AccessError):
                self.env[model_name].with_user(self.regular_user).create(values)
        with self.assertRaises(AccessError):
            self.retriever.with_user(self.regular_user).write(
                {"confidential_allowed_operations": "read"}
            )
        with self.assertRaises(AccessError):
            self.config.with_user(self.regular_user).write({"read_policy": "block"})
        with self.assertRaises(AccessError):
            self.env["terpo.ai.confidential"].with_user(self.regular_user).search([])
        with self.assertRaises(AccessError):
            self.env["terpo.ai.confidential.audit"].with_user(self.regular_user).search([])

    def test_manager_can_manage_configuration_but_not_modify_audit(self):
        self.config.with_user(self.manager).write({"read_policy": "mask"})
        audit = self.env["terpo.ai.confidential.audit"].with_user(self.manager).search([], limit=1)
        self.assertTrue(audit)
        with self.assertRaises(AccessError):
            self.env["terpo.ai.confidential.audit"].with_user(self.manager).create(
                {
                    "user_id": self.manager.id,
                    "decision": "allowed",
                    "event_type": "tool_call",
                }
            )
        with self.assertRaises(AccessError):
            audit.with_user(self.manager).write({"decision": "masked"})
        with self.assertRaises(AccessError):
            audit.with_user(self.manager).unlink()
        with self.assertRaises(AccessError):
            self.env["terpo.ai.confidential"].with_user(self.audit_viewer).search([])

    def test_audit_viewer_can_read_audit_only(self):
        self.assertTrue(
            self.env["terpo.ai.confidential.audit"].with_user(self.audit_viewer).search([])
        )
        with self.assertRaises(AccessError):
            self.env["terpo.ai.confidential"].with_user(self.audit_viewer).search([])

    def test_tool_call_uses_current_user_without_sudo(self):
        thread = self.env["terpo.ai.thread"].create(
            {
                "name": "Regular User Thread",
                "user_id": self.regular_user.id,
                "provider_id": self.provider_id(),
                "model_id": self.chat_model_id(),
                "tool_ids": [(6, 0, self.retriever.ids)],
            }
        )
        seen = []

        def fake_retriever(self, model, domain=None, fields=None, limit=100):
            seen.append({"su": self.env.su, "uid": self.env.uid})
            return []

        with patch.object(
            type(self.retriever), "odoo_record_retriever_execute", new=fake_retriever
        ):
            self.retriever.with_user(self.regular_user).execute(
                {"model": "res.partner", "domain": [], "fields": ["name"]},
                execution_context={"source": "thread", "thread": thread},
            )
        self.assertEqual(seen, [{"su": False, "uid": self.regular_user.id}])

    def test_blocked_tool_has_no_side_effect(self):
        config = self.env["terpo.ai.confidential"].search(
            [("model_id.model", "=", "res.partner")], limit=1
        )
        config.write({"read_policy": "block"})
        partner = self.env["res.partner"].create({"name": "Untouched"})
        with self.assertRaises(UserError):
            self.retriever.execute(
                {
                    "model": "res.partner",
                    "domain": [("id", "=", partner.id)],
                    "fields": ["name"],
                }
            )
        partner.invalidate_recordset()
        self.assertEqual(partner.name, "Untouched")
        self.assertTrue(partner.exists())

    def test_payload_model_metadata_spoof_cannot_switch_model(self):
        self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "mask",
                "profile": "email_domain",
            }
        )
        result = self.env["terpo.ai.confidential.data.sanitizer"].sanitize(
            {"email": "secure@example.com", "_model": "res.users", "model": "res.users"},
            model_name="res.partner",
        )
        self.assertEqual(result["email"], "s***@example.com")
        self.assertNotEqual(result.get("_model"), "res.users")

    def test_limits_block_payload(self):
        with self.assertRaises(UserError):
            self.env["terpo.ai.confidentiality.gateway"].sanitize_external_payload(
                {"name": "x" * 100001},
                schema={"model": "res.partner"},
            )

    def test_audit_log_has_no_raw_payload(self):
        self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "mask",
                "profile": "email_domain",
            }
        )
        self.retriever.execute(
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["email"],
            }
        )
        audit = self.env["terpo.ai.confidential.audit"].search(
            [("tool_id", "=", self.retriever.id)], order="id desc", limit=1
        )
        self.assertNotIn("secure@example.com", json.dumps(audit.read(), default=str))

    def provider_id(self):
        provider = self.env["terpo.ai.provider"].search([], limit=1)
        return provider.id if provider else False

    def chat_model_id(self):
        provider = self.env["terpo.ai.provider"].search([], limit=1)
        model = self.env["terpo.ai.model"].search([("provider_id", "=", provider.id)], limit=1)
        return model.id if model else False
