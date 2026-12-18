from odoo.tests import TransactionCase, tagged


@tagged("post_install", "-at_install")
class TestThreadContext(TransactionCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.partner_model = cls.env["ir.model"].search([("model", "=", "res.partner")], limit=1)
        cls.email_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "email")], limit=1
        )
        cls.name_field = cls.env["ir.model.fields"].search(
            [("model_id", "=", cls.partner_model.id), ("name", "=", "name")], limit=1
        )
        cls.config = cls.env["terpo.ai.confidential"].create({"model_id": cls.partner_model.id})
        cls.partner = cls.env["res.partner"].create(
            {"name": "Context Partner", "email": "context@example.com"}
        )
        cls.provider = cls.env["terpo.ai.provider"].search([], limit=1)
        cls.chat_model = cls.env["terpo.ai.model"].search(
            [("provider_id", "=", cls.provider.id)], limit=1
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
                "preserve_record_ids": False,
            }
        )
        self.config.field_ids.unlink()
        self.env["terpo.ai.confidential.field"].create(
            [
                {
                    "config_id": self.config.id,
                    "field_id": self.email_field.id,
                    "read_policy": "mask",
                    "profile": "email_domain",
                },
                {
                    "config_id": self.config.id,
                    "field_id": self.name_field.id,
                    "read_policy": "mask",
                    "profile": "generic",
                },
            ]
        )

    def test_thread_get_context_sanitizes_related_record(self):
        thread = self.env["terpo.ai.thread"].create(
            {
                "name": "Sanitized Context Thread",
                "model": "res.partner",
                "res_id": self.partner.id,
                "provider_id": self.provider.id,
                "model_id": self.chat_model.id,
            }
        )
        context = thread.get_context()
        self.assertEqual(context["related_display_name"], self.env["terpo.ai.confidential.masking.engine"].mask_string("Context Partner", "generic"))
        self.assertNotEqual(context["related_res_id"], self.partner.id)
        self.assertEqual(
            context["related_record"].get_field("email"), "c***@example.com"
        )

    def test_prompt_get_messages_sanitizes_arguments(self):
        prompt = self.env["terpo.ai.prompt"].create(
            {
                "name": "Sanitized Prompt",
                "template": "Email={{ email }}; Name={{ related_record.get_field('name') }}",
                "format": "text",
                "arguments_json": "{}",
            }
        )
        messages = prompt.get_messages(
            {
                "email": "context@example.com",
                "related_model": "res.partner",
                "related_record": self.partner,
            }
        )
        content = messages[0]["content"]
        if isinstance(content, list):
            content = content[0].get("text", "")
        self.assertNotIn("context@example.com", content)
        self.assertIn("c***@example.com", content)
        self.assertNotIn("Context Partner", content)

    def test_prompt_test_wizard_sanitizes_context_and_messages(self):
        prompt = self.env["terpo.ai.prompt"].create(
            {
                "name": "Wizard Prompt",
                "template": "Email={{ record_email }}; Name={{ record_name }}",
                "format": "text",
                "arguments_json": "{}",
            }
        )
        wizard = self.env["terpo.ai.prompt.test"].create(
            {
                "prompt_id": prompt.id,
                "related_record_ref": f"res.partner,{self.partner.id}",
            }
        )
        result = wizard.test_prompt_with_context(
            {"email": "context@example.com", "record_email": "context@example.com"}
        )
        self.assertTrue(result["success"])
        self.assertEqual(result["context_used"]["related_display_name"], self.env["terpo.ai.confidential.masking.engine"].mask_string("Context Partner", "generic"))
        self.assertNotEqual(result["context_used"]["related_res_id"], self.partner.id)
        self.assertNotIn("context@example.com", result["rendered_template"])
        self.assertNotIn("Context Partner", result["rendered_template"])

    def test_sample_context_is_sanitized(self):
        wizard = self.env["terpo.ai.prompt.test"].create(
            {
                "prompt_id": self.env["terpo.ai.prompt"]
                .create({"name": "Sample Prompt", "template": "x", "format": "text"})
                .id,
                "related_record_ref": f"res.partner,{self.partner.id}",
            }
        )
        sample = wizard._generate_sample_context_direct(self.partner)
        self.assertEqual(sample.get("record_email"), "c***@example.com")
        self.assertEqual(sample.get("record_name"), self.env["terpo.ai.confidential.masking.engine"].mask_string("Context Partner", "generic"))
        self.assertNotEqual(sample.get("related_res_id"), self.partner.id)

    def test_assistant_evaluated_defaults_are_sanitized(self):
        prompt = self.env["terpo.ai.prompt"].create(
            {"name": "Assistant Prompt", "template": "{{ email }}", "format": "text"}
        )
        assistant = self.env["terpo.ai.assistant"].create(
            {
                "name": "Sanitized Assistant",
                "prompt_id": prompt.id,
                "model_id": self.chat_model.id,
                "has_dynamic_defaults": True,
                "default_values": '{"email": "{{ record_email }}", "name": "{{ record_name }}"}',
            }
        )
        context = {
            "related_model": "res.partner",
            "record_email": "context@example.com",
            "record_name": "Context Partner",
        }
        values = assistant.get_evaluated_default_values(context)
        self.assertEqual(values["email"], "c***@example.com")
        self.assertEqual(values["name"], self.env["terpo.ai.confidential.masking.engine"].mask_string("Context Partner", "generic"))
