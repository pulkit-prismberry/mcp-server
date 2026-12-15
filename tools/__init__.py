"""Tools package initialization and tool registration router (Contract v4.1)."""
from typing import Any
from tools.billing import get_invoice_details, list_invoices, register_billing_tools
from tools.customers import get_customer_profile, register_customer_tools, search_customers
from tools.tickets import (
    add_internal_note,
    add_ticket_message,
    check_health,
    check_liveness,
    check_readiness,
    create_ticket,
    get_assigned_tickets,
    get_internal_notes,
    get_ticket_details,
    get_ticket_messages,
    get_ticket_summary,
    issue_refund,
    register_ticket_tools,
    search_tickets,
    update_ticket_status,
)


def register_tools(mcp: Any) -> None:
    """Register all canonical tools and health probes with the FastMCP server instance."""
    register_ticket_tools(mcp)
    register_billing_tools(mcp)
    register_customer_tools(mcp)


__all__ = [
    "register_tools",
    "get_ticket_details",
    "search_tickets",
    "get_assigned_tickets",
    "get_ticket_summary",
    "create_ticket",
    "update_ticket_status",
    "get_internal_notes",
    "get_ticket_messages",
    "add_internal_note",
    "add_ticket_message",
    "issue_refund",
    "list_invoices",
    "get_invoice_details",
    "search_customers",
    "get_customer_profile",
    "check_health",
    "check_liveness",
    "check_readiness",
    "register_ticket_tools",
    "register_billing_tools",
    "register_customer_tools",
]

