{
    "name": "TERPO AI Confidential",
    "version": "18.0.4.0.0",
    "category": "Technical",
    "summary": "Confidentiality policies for Odoo data exposed to LLM chats and MCP",
    "description": (
        "Confidentiality policies for Odoo data exposed to LLM chats and MCP clients.\n"
        "\n"
        "Features:\n"
        "- Mark an Odoo model or an individual field as confidential.\n"
        "- Block access completely or mask values before they reach the LLM.\n"
        "- Apply policies in terpo.ai.tool hooks, so both chat and MCP are covered.\n"
        "- Protect related_record context used by prompt templates.\n"
        "- Support field-type aware masking (email, phone, numbers, dates, relations, binary fields, "
        "custom regular expressions).\n"
        "\n"
        "Adapted during development from the LLM modules:\n"
        "- terpo_llm_assistant_confidential: original confidential module renamed and adapted to "
        "terpo_ai*.\n"
        "- llm_assistant: assistant/thread integration context.\n"
        "- llm_tool: tool execution guarding and result sanitization.\n"
        "- llm_thread: thread context and related-record proxy behavior.\n"
    ),
    "author": "Terpo",
    "website": "https://github.com/apexive/odoo-llm",
    "license": "LGPL-3",
    "depends": ["terpo_ai_tool", "terpo_ai_thread", "terpo_ai_assistant"],
    "llm_source_modules": ["terpo_llm_assistant_confidential", "llm_assistant", "llm_tool", "llm_thread"],
    "post_init_hook": "post_init_hook",
    "data": [
        "security/security.xml",
        "security/ir.model.access.csv",
        "data/terpo_ai_confidential_cron.xml",
        "views/terpo_ai_confidential_views.xml",
        "views/terpo_ai_confidential_tool_views.xml",
        "views/terpo_ai_confidential_audit_views.xml",
    ],
    "installable": True,
    "application": False,
    "auto_install": False,
}
