"""Privilege escalation protection with RBAC, permission enforcement, and audit logging."""

from __future__ import annotations

import logging
import time
from typing import Optional, List, Dict, Any, Set
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime

logger = logging.getLogger("nsfw_engine.core.privilege_escalation_protection")


class Role(Enum):
    """User roles."""
    ADMIN = "admin"
    USER = "user"
    SERVICE = "service"
    GUEST = "guest"


class Permission(Enum):
    """Permissions."""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    ADMIN = "admin"
    CLASSIFY = "classify"
    CONFIGURE = "configure"
    MONITOR = "monitor"


@dataclass
class User:
    """User information."""
    user_id: str
    username: str
    role: Role
    permissions: Set[Permission] = field(default_factory=set)
    tenant_id: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.now)
    last_login: Optional[datetime] = None


@dataclass
class AuditLog:
    """Audit log entry."""
    timestamp: datetime
    user_id: str
    action: str
    resource: str
    result: str  # success, failure, denied
    details: Dict[str, Any] = field(default_factory=dict)
    ip_address: Optional[str] = None


@dataclass
class PrivilegeCheckResult:
    """Result of privilege check."""
    is_allowed: bool
    reason: str
    required_permission: Optional[Permission] = None
    user_role: Optional[Role] = None


class PrivilegeEscalationProtector:
    """Protects against privilege escalation attacks."""
    
    def __init__(self):
        # Role hierarchy (higher number = more privileges)
        self.role_hierarchy = {
            Role.GUEST: 0,
            Role.USER: 1,
            Role.SERVICE: 2,
            Role.ADMIN: 3,
        }
        
        # Role-based permissions
        self.role_permissions = {
            Role.GUEST: {Permission.READ},
            Role.USER: {Permission.READ, Permission.CLASSIFY},
            Role.SERVICE: {Permission.READ, Permission.CLASSIFY, Permission.MONITOR},
            Role.ADMIN: {Permission.READ, Permission.WRITE, Permission.DELETE, Permission.ADMIN, Permission.CLASSIFY, Permission.CONFIGURE, Permission.MONITOR},
        }
        
        # Audit log storage
        self.audit_logs: List[AuditLog] = []
        self.max_audit_logs = 10000
        
        # Privilege escalation detection
        self.suspicious_patterns = {
            'rapid_role_changes': 5,  # Max role changes per hour
            'unusual_permission_requests': 10,  # Max permission requests per hour
            'failed_auth_attempts': 5,  # Max failed attempts before lockout
        }
        
        # Track user activity
        self.user_activity: Dict[str, List[datetime]] = {}
        self.failed_attempts: Dict[str, int] = {}
    
    def _get_role_level(self, role: Role) -> int:
        """Get numeric level for role."""
        return self.role_hierarchy.get(role, 0)
    
    def _has_permission(self, user: User, permission: Permission) -> bool:
        """Check if user has specific permission."""
        # Check explicit permissions
        if permission in user.permissions:
            return True
        
        # Check role-based permissions
        role_perms = self.role_permissions.get(user.role, set())
        return permission in role_perms
    
    def _can_perform_action(self, user: User, action: str) -> bool:
        """Check if user can perform action based on role."""
        # Map actions to permissions
        action_permission_map = {
            'read': Permission.READ,
            'write': Permission.WRITE,
            'delete': Permission.DELETE,
            'classify': Permission.CLASSIFY,
            'configure': Permission.CONFIGURE,
            'monitor': Permission.MONITOR,
            'admin': Permission.ADMIN,
        }
        
        required_permission = action_permission_map.get(action.lower())
        if not required_permission:
            return False
        
        return self._has_permission(user, required_permission)
    
    def check_permission(self, user: User, resource: str, action: str, ip_address: Optional[str] = None) -> PrivilegeCheckResult:
        """Check if user has permission for action."""
        # Check for privilege escalation attempts
        if self._detect_escalation_attempt(user, action):
            self._log_audit(user, action, resource, "denied", {"reason": "escalation_attempt"}, ip_address)
            return PrivilegeCheckResult(
                is_allowed=False,
                reason="Privilege escalation attempt detected",
                user_role=user.role
            )
        
        # Check if user can perform action
        if not self._can_perform_action(user, action):
            self._log_audit(user, action, resource, "denied", {"reason": "insufficient_permissions"}, ip_address)
            return PrivilegeCheckResult(
                is_allowed=False,
                reason=f"Insufficient permissions for {action}",
                required_permission=Permission.READ,  # Default
                user_role=user.role
            )
        
        # Check resource-specific permissions (tenant isolation)
        if user.tenant_id and resource.startswith(f"tenant_{user.tenant_id}_"):
            # User can access their tenant resources
            pass
        elif user.tenant_id and resource.startswith("tenant_"):
            # User trying to access other tenant
            self._log_audit(user, action, resource, "denied", {"reason": "cross_tenant_access"}, ip_address)
            return PrivilegeCheckResult(
                is_allowed=False,
                reason="Cross-tenant access denied",
                user_role=user.role
            )
        
        # Permission granted
        self._log_audit(user, action, resource, "success", {}, ip_address)
        return PrivilegeCheckResult(
            is_allowed=True,
            reason="Permission granted",
            user_role=user.role
        )
    
    def _detect_escalation_attempt(self, user: User, action: str) -> bool:
        """Detect privilege escalation attempts."""
        # Track user activity
        current_time = datetime.now()
        if user.user_id not in self.user_activity:
            self.user_activity[user.user_id] = []
        
        self.user_activity[user.user_id].append(current_time)
        
        # Clean old activity (keep last hour)
        one_hour_ago = datetime.now().timestamp() - 3600
        self.user_activity[user.user_id] = [
            t for t in self.user_activity[user.user_id]
            if t.timestamp() > one_hour_ago
        ]
        
        # Check for rapid role changes (simplified)
        # In practice, track actual role changes
        activity_count = len(self.user_activity[user.user_id])
        if activity_count > self.suspicious_patterns['rapid_role_changes']:
            return True
        
        # Check for unusual permission requests
        if action in ['admin', 'configure', 'delete'] and user.role not in [Role.ADMIN]:
            # Non-admin trying admin actions
            return True
        
        return False
    
    def _log_audit(self, user: User, action: str, resource: str, result: str, details: Dict[str, Any], ip_address: Optional[str] = None):
        """Log audit entry."""
        audit_entry = AuditLog(
            timestamp=datetime.now(),
            user_id=user.user_id,
            action=action,
            resource=resource,
            result=result,
            details=details,
            ip_address=ip_address
        )
        
        self.audit_logs.append(audit_entry)
        
        # Limit audit log size
        if len(self.audit_logs) > self.max_audit_logs:
            self.audit_logs = self.audit_logs[-self.max_audit_logs:]
        
        # Log to logger
        log_level = logging.WARNING if result == "denied" else logging.INFO
        logger.log(log_level, f"Audit: {user.user_id} {action} {resource} -> {result}")
    
    def get_audit_logs(self, user_id: Optional[str] = None, limit: int = 100) -> List[AuditLog]:
        """Get audit logs."""
        logs = self.audit_logs
        
        if user_id:
            logs = [log for log in logs if log.user_id == user_id]
        
        return logs[-limit:]
    
    def check_failed_attempts(self, user_id: str, ip_address: Optional[str] = None) -> bool:
        """Check if user should be locked out due to failed attempts."""
        key = f"{user_id}:{ip_address}" if ip_address else user_id
        
        if key not in self.failed_attempts:
            self.failed_attempts[key] = 0
        
        self.failed_attempts[key] += 1
        
        if self.failed_attempts[key] >= self.suspicious_patterns['failed_auth_attempts']:
            logger.warning(f"User {user_id} locked out due to failed attempts")
            return True
        
        return False
    
    def reset_failed_attempts(self, user_id: str, ip_address: Optional[str] = None):
        """Reset failed attempts counter."""
        key = f"{user_id}:{ip_address}" if ip_address else user_id
        if key in self.failed_attempts:
            del self.failed_attempts[key]
    
    def create_user(self, user_id: str, username: str, role: Role, tenant_id: Optional[str] = None) -> User:
        """Create a new user."""
        user = User(
            user_id=user_id,
            username=username,
            role=role,
            tenant_id=tenant_id,
            permissions=self.role_permissions.get(role, set())
        )
        
        self._log_audit(user, "create_user", f"user_{user_id}", "success", {"role": role.value})
        return user
    
    def update_user_role(self, user_id: str, new_role: Role, admin_user: User) -> bool:
        """Update user role (admin only)."""
        # Check if admin has permission
        check = self.check_permission(admin_user, "user_management", "admin")
        if not check.is_allowed:
            return False
        
        # In practice, this would update the user in database
        # For now, just log the action
        self._log_audit(admin_user, "update_role", f"user_{user_id}", "success", {"new_role": new_role.value})
        return True


# Global protector instance
_privilege_protector = PrivilegeEscalationProtector()


def get_privilege_protector() -> PrivilegeEscalationProtector:
    """Get the global privilege escalation protector."""
    return _privilege_protector


def check_permission(user: User, resource: str, action: str, ip_address: Optional[str] = None) -> PrivilegeCheckResult:
    """Check if user has permission."""
    return _privilege_protector.check_permission(user, resource, action, ip_address)


def get_audit_logs(user_id: Optional[str] = None, limit: int = 100) -> List[AuditLog]:
    """Get audit logs."""
    return _privilege_protector.get_audit_logs(user_id, limit)
