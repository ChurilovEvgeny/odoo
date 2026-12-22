from odoo.exceptions import UserError
from odoo.tests import TransactionCase, tagged

from ..models.proxies.related_record_proxy import ConfidentialRelatedRecordProxy


@tagged("post_install", "-at_install")
class TestTerpoAiConfidential(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.env = cls.env(context=dict(cls.env.context, tracking_disable=True))
        cls.partner = cls.env["res.partner"].create(
            {
                "name": "John Doe",
                "email": "john@example.com",
            }
        )
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [
                ("model_id", "=", cls.partner_model.id),
                ("name", "=", "email"),
            ],
            limit=1,
        )
        cls.name_field = cls.env["ir.model.fields"].search(
            [
                ("model_id", "=", cls.partner_model.id),
                ("name", "=", "name"),
            ],
            limit=1,
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.retriever = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_retriever")
        cls.creator = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_record_creator")
        cls.inspector = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_model_inspector")
        cls.executor = cls.env.ref("terpo_ai_tool.terpo_ai_tool_odoo_model_method_executor")
        cls.sanitizer = cls.env["terpo.ai.confidential.data.sanitizer"]
        cls.masking = cls.env["terpo.ai.confidential.masking.engine"]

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
                "replacement": "***",
            }
        )
        self.config.field_ids.unlink()

    def _flag_field(self, field, policy="mask", profile="generic"):
        vals = {
            "read_policy": policy,
            "write_policy": "block" if policy in ("mask", "block") else "allow",
            "profile": profile,
        }
        policy_record = self.config.field_ids.filtered(lambda line: line.field_id == field)
        if policy_record:
            policy_record.write(vals)
        else:
            self.env["terpo.ai.confidential.field"].create(
                {
                    "config_id": self.config.id,
                    "field_id": field.id,
                    **vals,
                }
            )

    def _flag_model(self, policy="block"):
        self.config.write(
            {
                "default_policy": policy,
                "profile": "generic",
            }
        )

    def _read_partner(self, **kwargs):
        params = {
            "model": "res.partner",
            "domain": [("id", "=", self.partner.id)],
            "fields": ["name", "email", "display_name"],
        }
        params.update(kwargs)
        return self.retriever.execute(params)

    def test_configuration_creates_field_line(self):
        line = self.env["terpo.ai.confidential.field"].create(
            {
                "config_id": self.config.id,
                "field_id": self.email_field.id,
                "read_policy": "mask",
                "write_policy": "block",
                "profile": "email_full",
            }
        )

        self.assertEqual(line.model_id, self.partner_model)
        self.assertEqual(line.field_name, "email")
        self.assertEqual(self.config.field_count, 1)
        self.assertEqual(self.config.field_ids, line)

    def test_masked_field_value(self):
        self._flag_field(self.email_field, profile="email_full")

        result = self._read_partner()

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "John Doe")
        self.assertEqual(result[0]["email"], "j" + "*" * 14 + "m")

    def test_blocked_field_is_omitted_from_all_fields(self):
        self._flag_field(self.email_field, policy="block")

        result = self.sanitizer.sanitize_rows(
            "res.partner",
            [
                {
                    "id": self.partner.id,
                    "name": self.partner.name,
                    "email": self.partner.email,
                }
            ],
        )

        self.assertEqual(len(result), 1)
        self.assertNotIn("email", result[0])
        self.assertEqual(result[0]["name"], "John Doe")

    def test_explicitly_requested_blocked_field_is_denied(self):
        self._flag_field(self.email_field, policy="block")

        with self.assertRaises(UserError):
            self._read_partner(fields=["email"])

    def test_domain_on_confidential_field_is_denied(self):
        self._flag_field(self.email_field, profile="email_full")

        with self.assertRaises(UserError):
            self._read_partner(domain=[("email", "=", "john@example.com")])

    def test_blocked_model_is_denied(self):
        self._flag_model(policy="block")

        with self.assertRaises(UserError):
            self._read_partner()

    def test_confidential_field_cannot_be_written(self):
        self._flag_field(self.email_field, profile="email_full")

        with self.assertRaises(UserError):
            self.creator.execute(
                {
                    "model": "res.partner",
                    "fields": {
                        "name": "Jane Doe",
                        "email": "jane@example.com",
                    },
                }
            )

    def test_display_name_is_masked_when_name_is_confidential(self):
        self._flag_field(self.name_field, profile="generic")

        result = self._read_partner(fields=["display_name"])

        self.assertEqual(result[0]["display_name"], "J******e")

    def test_related_display_name_is_masked(self):
        parent = self.env["res.partner"].create({"name": "Parent Company"})
        self.partner.write({"parent_id": parent.id})
        self._flag_field(self.name_field, profile="generic")

        result = self._read_partner(fields=["parent_id"])

        relation = result[0]["parent_id"]
        self.assertEqual(relation[0], parent.id)
        self.assertEqual(relation[1], "P************y")

    def test_inspector_hides_confidential_fields(self):
        self._flag_field(self.email_field, policy="block")

        result = self.inspector.execute(
            {
                "model": "res.partner",
                "include_fields": True,
                "include_methods": False,
                "field_limit": 0,
            }
        )

        self.assertNotIn("email", result["fields"])
        self.assertEqual(result["field_count"], len(result["fields"]))
        self.assertNotIn("summary", result)

    def test_method_executor_is_blocked_for_guarded_model(self):
        self._flag_field(self.email_field, profile="email_full")

        with self.assertRaises(UserError):
            self.executor.execute(
                {
                    "model": "res.partner",
                    "method": "search_read",
                    "args": [[["id", "=", self.partner.id]], ["email"]],
                }
            )

    def test_related_record_proxy_uses_policy_engine(self):
        self._flag_field(self.email_field, profile="email_full")
        proxy = ConfidentialRelatedRecordProxy(self.partner)

        self.assertEqual(proxy.get_field("email"), "j" + "*" * 14 + "m")
        self.assertEqual(proxy.get_field("name"), "John Doe")

    def test_related_record_proxy_hides_blocked_model(self):
        self._flag_model(policy="block")
        proxy = ConfidentialRelatedRecordProxy(self.partner)

        self.assertEqual(proxy.get_field("email"), "")
        self.assertIn("[restricted]", str(proxy))

    def test_custom_payload_is_sanitized(self):
        self._flag_field(self.email_field, profile="email_full")

        payload = self.sanitizer.sanitize(
            {
                "name": "John Doe",
                "email": "john@example.com",
                "nested": {"email": "john@example.com"},
            },
            model_name="res.partner",
        )

        self.assertEqual(payload["name"], "John Doe")
        self.assertEqual(payload["email"], "j" + "*" * 14 + "m")

    def test_mask_profiles(self):
        email_field = self.env["res.partner"]._fields["email"]
        phone_field = self.env["res.partner"]._fields["phone"]

        self.assertEqual(
            self.masking.mask_value(email_field, "john@example.com", "email_domain"),
            "j***@example.com",
        )
        self.assertEqual(
            self.masking.mask_value(phone_field, "+7 999 123-45-67", "phone_last4"),
            "+* *** ***-45-67",
        )

    def test_thread_context_is_sanitized(self):
        self._flag_field(self.name_field, profile="generic")
        self.partner.write({"name": "John Doe"})
        thread = self.env["terpo.ai.thread"].create(
            {
                "name": "Confidential Thread",
                "model": "res.partner",
                "res_id": self.partner.id,
            }
        )
        context = thread.get_context()
        self.assertIsInstance(context["related_record"], ConfidentialRelatedRecordProxy)
        self.assertEqual(context["related_record"].get_field("name"), "J******e")
        self.assertEqual(context["related_display_name"], "J******e")
        self.assertFalse(context["related_record_missing"])

    def test_chat_execute_masks_only_llm_payload(self):
        self._flag_field(self.email_field, profile="email_full")

        response = self.retriever.execute_for_chat(
            {
                "model": "res.partner",
                "domain": [("id", "=", self.partner.id)],
                "fields": ["name", "email"],
            }
        )

        self.assertEqual(response["display_result"][0]["email"], "j" + "*" * 14 + "m")
        self.assertEqual(response["llm_result"][0]["email"], "j" + "*" * 14 + "m")
        self.assertTrue(response["llm_redacted"])

    def test_chat_execute_block_model_does_not_execute_for_ui(self):
        self._flag_model(policy="block")

        with self.assertRaises(UserError):
            self.retriever.execute_for_chat(
                {
                    "model": "res.partner",
                    "domain": [("id", "=", self.partner.id)],
                    "fields": ["name", "email"],
                }
            )
        self.partner.invalidate_recordset()
        self.assertEqual(self.partner.email, "john@example.com")

    def test_chat_execute_blocks_write_tools(self):
        self._flag_model(policy="block")

        with self.assertRaises(UserError):
            self.creator.execute_for_chat(
                {
                    "model": "res.partner",
                    "fields": {"name": "Blocked Partner"},
                }
            )
