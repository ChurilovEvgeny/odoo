import json

STANDARD_TOOL_CONTRACTS = {
    "terpo_ai_tool.terpo_ai_tool_odoo_record_retriever": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "read",
        "confidential_allowed_fields": "{}",
        "confidential_allowed_methods": "{}",
        "confidential_note": "Standard generic read tool. Model/field policies are enforced by the confidentiality engine.",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_record_creator": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "create,write",
        "confidential_allowed_fields": "{}",
        "confidential_allowed_methods": "{}",
        "confidential_note": "Standard generic create tool. Nested relational values are validated recursively.",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_record_updater": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "write",
        "confidential_allowed_fields": "{}",
        "confidential_allowed_methods": "{}",
        "confidential_note": "Standard generic update tool. Values and domain are validated before execution.",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_record_unlinker": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "unlink",
        "confidential_allowed_fields": "{}",
        "confidential_allowed_methods": "{}",
        "confidential_note": "Standard generic unlink tool. Selection domain is validated before execution.",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_model_inspector": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "inspection,read",
        "confidential_allowed_fields": "{}",
        "confidential_allowed_methods": "{}",
        "confidential_note": "Standard metadata inspection tool. Respects allow_inspection and field policies.",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_model_method_executor": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "method_execution,read",
        "confidential_allowed_fields": "{}",
        "confidential_allowed_methods": json.dumps(
            {
                "*": [
                    "search",
                    "search_count",
                    "search_read",
                    "search_fetch",
                    "read",
                    "fetch",
                    "fields_get",
                    "name_search",
                    "read_group",
                    "formatted_read_group",
                    "default_get",
                    "exists",
                ]
            }
        ),
        "confidential_note": "Standard method executor restricted to an explicit allowlist of safe read methods.",
    },
}


def ensure_standard_tool_contracts(env):
    tools = env["terpo.ai.tool"].sudo().with_context(active_test=False)
    created = []
    for xmlid, values in STANDARD_TOOL_CONTRACTS.items():
        try:
            tool = env.ref(xmlid)
        except ValueError:
            continue
        if not tool._has_confidential_contract_declaration():
            tool.write(values)
            created.append(tool.name)
    return created


def post_init_hook(env):
    ensure_standard_tool_contracts(env)
