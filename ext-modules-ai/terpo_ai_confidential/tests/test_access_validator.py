from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged


@tagged("post_install", "-at_install")
class TestAccessValidator(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.validator = cls.env["terpo.ai.confidential.access.validator"]
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.retriever = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")

    def setUp(self):
        super().setUp()
        self.env["terpo.ai.confidential.policy.engine"].invalidate_cache()
        self.config.write(
            {
                "read_policy": "allow",
                "create_policy": "allow",
                "write_policy": "allow",
                "unlink_policy": "allow",
                "allow_inspection": True,
                "allow_method_execution": False,
            }
        )
        self.config.field_ids.unlink()

    def _flag_email(self, **vals):
        return self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                **vals,
            }
        )

    def test_read_allows_masked_field(self):
        self._flag_email(read_policy="mask")
        self.validator.validate_read("res.partner", ["name", "email"], [("id", "=", 1)])
        self.assertTrue(True)

    def test_read_denies_blocked_field(self):
        self._flag_email(read_policy="block")
        with self.assertRaises(UserError):
            self.validator.validate_read("res.partner", ["email"], [])

    def test_unknown_model_is_blocked(self):
        with self.assertRaises(UserError):
            self.validator.validate_read("missing.model", ["name"], [])

    def test_dotted_path_is_checked(self):
        self._flag_email(read_policy="block")
        with self.assertRaises(UserError):
            self.validator.validate_read("res.partner", ["parent_id.email"], [])

    def test_invalid_domain_is_blocked(self):
        with self.assertRaises(UserError):
            self.validator.validate_domain("res.partner", [("email", "invalid", "x")])
        with self.assertRaises(UserError):
            self.validator.validate_domain("res.partner", "not-a-domain")

    def test_domain_any_subdomain_is_checked(self):
        self._flag_email(read_policy="mask")
        with self.assertRaises(UserError):
            self.validator.validate_domain("res.partner", [("parent_id.any", "=", [("email", "=", "x")])])

    def test_order_and_group_by_protected(self):
        self._flag_email(read_policy="mask")
        with self.assertRaises(UserError):
            self.validator.validate_order("res.partner", "email desc")
        with self.assertRaises(UserError):
            self.validator.validate_group_by("res.partner", "email")
        with self.assertRaises(UserError):
            self.validator.validate_aggregation("res.partner", ["email:count"])

    def test_create_write_unlink_validate_before_execution(self):
        self._flag_email(write_policy="block")
        partner = self.env["res.partner"].create({"name": "Validator Partner"})
        with self.assertRaises(UserError):
            self.validator.validate_create("res.partner", {"name": "X", "email": "x@example.com"})
        with self.assertRaises(UserError):
            self.validator.validate_write("res.partner", {"email": "x@example.com"}, [("id", "=", partner.id)])
        self.assertEqual(partner.email, False)
        self.assertFalse(partner.exists() and partner.email)

    def test_unlink_policy_blocks_domain_and_operation(self):
        config = self.env["terpo.ai.confidential"].create(
            {
                "model_id": self.env["ir.model"].search([("model", "=", "res.partner.category")], limit=1).id,
                "unlink_policy": "block",
            }
        )
        with self.assertRaises(UserError):
            self.validator.validate_unlink("res.partner.category", [])
        config.unlink()

    def test_relational_commands_are_checked_recursively(self):
        category_model = self.env["ir.model"].search([("model", "=", "res.partner.category")], limit=1)
        self.env["terpo.ai.confidential"].create(
            {"model_id": category_model.id, "write_policy": "block", "create_policy": "block"}
        )
        with self.assertRaises(UserError):
            self.validator.validate_write(
                "res.partner",
                {"category_id": [(0, 0, {"name": "Blocked Child"})]},
                [("id", "=", 1)],
            )
        with self.assertRaises(UserError):
            self.validator.validate_write(
                "res.partner",
                {"category_id": [(6, 0, [1])]},
                [("id", "=", 1)],
            )

    def test_relational_depth_limit(self):
        value = [("name", "Leaf")]
        for _ in range(10):
            value = {"name": "Level", "child_ids": [(0, 0, value)]}
        with self.assertRaises(UserError):
            self.validator.validate_write("res.partner", value, [("id", "=", 1)])

    def test_method_execution_allowlist(self):
        with self.assertRaises(UserError):
            self.validator.validate_method_execution("res.partner", "unlink")
        with self.assertRaises(UserError):
            self.validator.validate_method_execution("res.partner", "_compute_display_name")
        self.config.write({"allow_method_execution": True})
        self.validator.validate_method_execution("res.partner", "search_count")
        with self.assertRaises(UserError):
            self.validator.validate_method_execution("res.partner", "action_archive")

    def test_inspection_can_be_disabled(self):
        self.config.write({"allow_inspection": False})
        with self.assertRaises(UserError):
            self.validator.validate_inspection("res.partner")

    def test_tool_without_contract_is_blocked(self):
        tool = self.env["terpo.ai.tool"].create(
            {
                "name": "validator_unconfigured_tool",
                "description": "probe",
                "implementation": "function",
                "function_operation": "read",
            }
        )
        with self.assertRaises(UserError):
            self.validator.validate_tool_call(tool, {})

    def test_blocked_model_tool_call_does_not_execute(self):
        self.config.write({"read_policy": "block"})
        partner = self.env["res.partner"].create({"name": "No Side Effect"})
        with self.assertRaises(UserError):
            self.retriever.execute(
                {
                    "model": "res.partner",
                    "domain": [("id", "=", partner.id)],
                    "fields": ["name"],
                }
            )
        self.assertTrue(partner.exists())
