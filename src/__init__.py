"""Shell package: see passwordless_domain_dependency for the audit logic."""

from .passwordless_domain_dependency import assess_dependency, summarize

__all__ = ["assess_dependency", "summarize"]
