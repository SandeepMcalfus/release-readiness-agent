"""The `messaging` check: topics/queues used in code vs. what is declared for the broker."""

from __future__ import annotations

from ..base import Check, register_check


@register_check
class MessagingCheck(Check):
    name = "messaging"
    title = "Topic drift"
    description = "Topics/queues referenced in code but not declared (and vice versa)."
    default_adapter = "kafka"
