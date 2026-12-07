"""Atom 35: fail-closed role-matrix access controller."""
from __future__ import annotations

from typing import Any

from gateway.atoms.referees.atom_34_policy_enforcer import PolicyEnforcer


class AccessController:
    """Check principal/role/permission/resource/action scope and audit each result.

    Role matrix v1 input shape::
        {"version": "1.0", "principals": {"id": {"role": "name"}},
         "roles": {"name": {"permissions": [{"permission": "...",
          "resource": "...", "action_scope": "..."}]}}}

    Request fields are supplied in ``task``. Every component is mandatory.
    Decision output retains the v1.0 ``decision``, ``reason`` and
    ``role_matrix_version`` fields while adding detailed audit context.
    """

    def __init__(self, policy_enforcer: PolicyEnforcer | None = None):
        self.policy_enforcer = policy_enforcer or PolicyEnforcer()

    @staticmethod
    def _nonempty(value: Any) -> bool:
        return isinstance(value, str) and bool(value.strip())

    def verify_identity(self, owner: object, principals: object = None) -> bool:
        return (self._nonempty(owner) and isinstance(principals, dict)
                and owner in principals and isinstance(principals[owner], dict))

    def validate_permission(self, scope: object, permissions: object = None) -> bool:
        if not isinstance(scope, dict) or not isinstance(permissions, list):
            return False
        keys = ("permission", "resource", "action_scope")
        if not all(self._nonempty(scope.get(k)) for k in keys):
            return False
        return any(isinstance(entry, dict) and all(entry.get(k) == scope[k] for k in keys)
                   for entry in permissions)

    def check_access(self, task: dict, context: dict) -> dict:
        task = task if isinstance(task, dict) else {}
        context = context if isinstance(context, dict) else {}
        matrix = context.get("role_matrix")
        matrix = matrix if isinstance(matrix, dict) else {}
        version = matrix.get("version") if self._nonempty(matrix.get("version")) else "unknown"
        principal = task.get("principal")
        role_name = task.get("role")
        scope = {key: task.get(key) for key in ("permission", "resource", "action_scope")}
        principals, roles = matrix.get("principals"), matrix.get("roles")
        reason = "authorized"
        allow = True
        principal_record = principals.get(principal) if isinstance(principals, dict) else None
        if not all(self._nonempty(v) for v in (principal, role_name, *scope.values())):
            allow, reason = False, "missing_or_invalid_request_component"
        elif not self.verify_identity(principal, principals):
            allow, reason = False, "principal_not_found"
        elif not isinstance(principal_record, dict) or principal_record.get("role") != role_name:
            allow, reason = False, "principal_role_mismatch"
        else:
            role_record = roles.get(role_name) if isinstance(roles, dict) else None
            permissions = role_record.get("permissions") if isinstance(role_record, dict) else None
            if not self.validate_permission(scope, permissions):
                allow, reason = False, "permission_or_action_scope_denied"

        # Invoke Atom 34 for every access outcome, including preliminary DENYs.
        audit_input = {"principal": principal, "role": role_name, **scope,
                       "decision": "allow" if allow else "deny", "reason": reason,
                       "role_matrix_version": version}
        try:
            policy = self.policy_enforcer.enforce_policy(
                task_data=audit_input, policy_rules=context.get("policy_rules", []))
            if not isinstance(policy, dict) or policy.get("decision") not in {"allow", "deny", "flag"}:
                raise ValueError("invalid Atom 34 decision")
            if policy["decision"] != "allow":
                allow = False
                reason = "policy_" + policy["decision"]
        except Exception as exc:
            policy = {"decision": "deny", "error": str(exc)}
            allow = False
            reason = "policy_check_failed"

        return {"decision": "allow" if allow else "deny", "reason": reason,
                "role_matrix_version": version, "schema_version": "1.0",
                "principal": principal, "role": role_name, **scope,
                "policy_decision": policy.get("decision", "deny"),
                "policy_audit": policy}
