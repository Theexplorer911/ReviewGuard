"""PolicyBundle model — versioned container of Rules.

Kept in a separate module to allow policy/loader.py to import it
without creating a circular dependency with policy/rule.py.
"""

from reviewguard.policy.rule import PolicyBundle  # re-export for convenience

__all__ = ["PolicyBundle"]
