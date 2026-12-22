from odoo.addons.terpo_ai_tool.models.terpo_ai_tool_security import SAFE_METHOD_ALLOWLIST

STANDARD_TOOL_CONTRACTS = {
    "terpo_ai_tool.terpo_ai_tool_odoo_record_retriever": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "read",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_record_creator": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "create,write",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_record_updater": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "write",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_record_unlinker": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "unlink",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_model_inspector": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "inspection,read",
    },
    "terpo_ai_tool.terpo_ai_tool_odoo_model_method_executor": {
        "confidential_mode": "declarative",
        "confidential_contract_active": True,
        "confidential_blocked": False,
        "confidential_allow_all_models": True,
        "confidential_allowed_operations": "method_execution,read",
        "confidential_allowed_methods": [
            (5, 0, 0),
            *[
                (0, 0, {"wildcard": True, "name": method_name})
                for method_name in sorted(SAFE_METHOD_ALLOWLIST)
            ],
        ],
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
