from odoo.exceptions import ValidationError
from odoo.tests import TransactionCase, tagged


@tagged("post_install", "-at_install")
class TestPolicyEngine(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.engine = cls.env["terpo.ai.confidential.policy.engine"]
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.name_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "name")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})

    def setUp(self):
        super().setUp()
        self.engine.invalidate_cache()
        self.config.write(
            {
                "default_policy": "inherit",
                "read_policy": "inherit",
                "create_policy": "inherit",
                "write_policy": "inherit",
                "unlink_policy": "inherit",
                "allow_group_ids": [(5, 0, 0)],
            }
        )
        self.config.field_ids.unlink()

    def test_global_default_policy(self):
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="read")["decision"], "allow")
        self.env["ir.config_parameter"].sudo().set_param("terpo_ai_confidential.default_model_policy", "block")
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="read")["decision"], "block")
        self.env["ir.config_parameter"].sudo().set_param("terpo_ai_confidential.default_model_policy", "allow")

    def test_operation_policies_are_independent(self):
        self.config.write({"read_policy": "mask", "write_policy": "block"})
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="read")["decision"], "mask")
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="write")["decision"], "block")
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="create")["decision"], "allow")

    def test_model_block_cannot_be_overridden_by_field_allow(self):
        self.config.write({"read_policy": "block"})
        self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "allow",
            }
        )
        policy = self.engine.resolve_policy("res.partner", "email", "read")
        self.assertEqual(policy["decision"], "block")
        self.assertIn(policy["reason_code"], ("model_blocked", "operation_blocked"))

    def test_field_allow_overrides_model_mask(self):
        self.config.write({"read_policy": "mask"})
        self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "allow",
            }
        )
        self.assertEqual(self.engine.resolve_policy("res.partner", "email", "read")["decision"], "allow")
        self.assertEqual(
            self.engine.resolve_policy("res.partner", "phone", "read")["decision"],
            "mask",
        )

    def test_group_restriction_blocks(self):
        group = self.env["res.groups"].create({"name": "Confidential Test Group"})
        self.config.write({"allow_group_ids": [(6, 0, group.ids)]})
        policy = self.engine.resolve_policy("res.partner", operation="read")
        self.assertEqual(policy["decision"], "block")
        self.assertEqual(policy["reason_code"], "group_restricted")

    def test_cache_invalidation(self):
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="read")["decision"], "allow")
        self.config.write({"read_policy": "block"})
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="read")["decision"], "block")
        self.config.write({"read_policy": "allow"})
        self.assertEqual(self.engine.resolve_policy("res.partner", operation="read")["decision"], "allow")

    def test_write_mask_is_forbidden(self):
        with self.assertRaises(ValidationError):
            self.config.write({"write_policy": "mask"})
        with self.assertRaises(ValidationError):
            self.config.write({"create_policy": "mask"})
        with self.assertRaises(ValidationError):
            self.config.write({"unlink_policy": "mask"})
        line = self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "mask",
            }
        )
        with self.assertRaises(ValidationError):
            line.write({"write_policy": "mask"})

    def test_unknown_policy_value_is_rejected(self):
        with self.assertRaises(ValueError):
            self.config.write({"read_policy": "unknown"})

    def test_tool_contract_blocks_by_default(self):
        tool = self.env["terpo.ai.tool"].create(
            {
                "name": "policy_probe_tool",
                "description": "probe",
                "implementation": "function",
                "function_operation": "read",
            }
        )
        policy = self.engine.get_tool_policy(tool)
        self.assertFalse(policy["configured"])
        self.assertEqual(policy["reason_code"], "tool_not_declared")
        result = self.engine.resolve_policy("res.partner", operation="read", tool=tool)
        self.assertEqual(result["decision"], "block")
        self.assertEqual(result["reason_code"], "tool_not_declared")

    def test_tool_absolute_block_wins(self):
        tool = self.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")
        self.assertTrue(tool._is_confidential_contract_configured())
        tool.write({"confidential_blocked": True})
        policy = self.engine.resolve_policy("res.partner", operation="read", tool=tool)
        self.assertEqual(policy["decision"], "block")
        self.assertEqual(policy["reason_code"], "tool_blocked")
        self.assertEqual(policy["source"], "tool_contract")

    def test_computed_field_unrelated_to_field_policies_is_allowed(self):
        self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "mask",
                "write_policy": "block",
            }
        )
        policy = self.engine.resolve_policy("res.partner", "country_code", "read")
        self.assertEqual(policy["decision"], "allow")

    def test_computed_field_inherits_confidential_dependency_policy(self):
        self.env["terpo.ai.confidential.field"].create(
            [
                {
                    "config_id": self.config.id,
                    "field_id": self.name_field.id,
                    "read_policy": "mask",
                    "write_policy": "block",
                },
                {
                    "config_id": self.config.id,
                    "field_id": self.email_field.id,
                    "read_policy": "mask",
                    "write_policy": "block",
                },
            ]
        )
        policy = self.engine.resolve_policy("res.partner", "email_formatted", "read")
        self.assertEqual(policy["decision"], "mask")

    def test_policy_version_is_reported(self):
        policy = self.engine.resolve_policy("res.partner", operation="read")
        self.assertIn("policy_version", policy)
        self.assertTrue(policy["policy_version"])
