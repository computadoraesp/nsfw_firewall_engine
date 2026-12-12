"""Security tests: authentication, RBAC, tenant scoping and the audit trail.

Covers `pront.md` §16, §18 and §35, and retires residual risk #1 from
`docs/THREAT_MODEL.md` (no auth on the API surface).
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.core.config import SecurityConfig, load_config  # noqa: E402
from app.core.security import (  # noqa: E402
    ROLE_PERMISSIONS,
    ApiKeyStore,
    AuditLog,
    AuthenticationError,
    AuthorizationError,
    Permission,
    Principal,
    Role,
    SecurityContext,
    hash_secret,
)


def config(**kwargs) -> SecurityConfig:
    base = dict(
        enabled=True,
        hash_api_keys=True,
        api_keys={},
        key_roles={},
        audit_enabled=True,
    )
    base.update(kwargs)
    return SecurityConfig(**base)


class RoleTests(unittest.TestCase):
    def test_every_role_is_mapped(self):
        for role in Role:
            self.assertIn(role, ROLE_PERMISSIONS)

    def test_service_account_cannot_manage_policy(self):
        roles = ROLE_PERMISSIONS[Role.SERVICE_ACCOUNT]
        self.assertIn(Permission.CLASSIFY, roles)
        self.assertNotIn(Permission.MANAGE_POLICY, roles)

    def test_read_only_cannot_classify(self):
        roles = ROLE_PERMISSIONS[Role.READ_ONLY]
        self.assertIn(Permission.READ_CONFIG, roles)
        self.assertNotIn(Permission.CLASSIFY, roles)

    def test_super_admin_has_every_permission(self):
        self.assertEqual(ROLE_PERMISSIONS[Role.SUPER_ADMIN], frozenset(Permission))

    def test_principal_unions_permissions_across_roles(self):
        principal = Principal(key_id="k", roles=frozenset({Role.READ_ONLY, Role.AUDITOR}))
        self.assertTrue(principal.has(Permission.READ_AUDIT))
        self.assertFalse(principal.has(Permission.ENFORCE))

    def test_require_raises_authorization_error(self):
        principal = Principal(key_id="k", roles=frozenset({Role.READ_ONLY}))
        with self.assertRaises(AuthorizationError):
            principal.require(Permission.CLASSIFY)

    def test_principal_serialises(self):
        payload = Principal(key_id="k", roles=frozenset({Role.READ_ONLY})).as_dict()
        self.assertEqual(payload["key_id"], "k")
        self.assertIn("read_only", payload["roles"])


class ApiKeyStoreTests(unittest.TestCase):
    def test_resolves_hashed_key(self):
        store = ApiKeyStore(config(api_keys={"k1": hash_secret("s3cret")}))
        store.add("k1", "s3cret", ["service_account"])
        principal = store.resolve("s3cret")
        self.assertEqual(principal.key_id, "k1")
        self.assertTrue(principal.has(Permission.CLASSIFY))

    def test_rejects_wrong_key(self):
        store = ApiKeyStore(config(api_keys={"k1": hash_secret("s3cret")}))
        store.add("k1", "s3cret", ["service_account"])
        with self.assertRaises(AuthenticationError):
            store.resolve("wrong")

    def test_rejects_missing_key(self):
        store = ApiKeyStore(config(api_keys={"k1": hash_secret("s")}))
        with self.assertRaises(AuthenticationError):
            store.resolve(None)

    def test_plaintext_mode(self):
        store = ApiKeyStore(config(hash_api_keys=False, api_keys={"k1": "plain"}))
        store.add("k1", "plain", ["read_only"])
        self.assertEqual(store.resolve("plain").key_id, "k1")

    def test_unknown_role_is_ignored(self):
        store = ApiKeyStore(config(api_keys={"k1": hash_secret("s")}))
        store.add("k1", "s", ["not_a_role"])
        self.assertEqual(store.resolve("s").roles, frozenset())
class SecretStorageTests(unittest.TestCase):
    """API-key storage: scrypt now, with legacy digests still readable."""

    def test_scrypt_digest_is_salted_and_verifiable(self):
        from app.core.security import ApiKeyStore

        store = ApiKeyStore(
            config(enabled=True, api_keys={}, key_roles={})
        )
        store.add("k1", "s3cret", ["service_account"])
        stored = store._keys["k1"]
        self.assertTrue(stored.startswith("scrypt$"), stored)
        self.assertEqual(store.resolve("s3cret").key_id, "k1")

    def test_identical_secrets_hash_differently(self):
        """Per-key salt: two keys with the same secret must not collide."""
        from app.core.security import ApiKeyStore

        store = ApiKeyStore(config(enabled=True, api_keys={}, key_roles={}))
        store.add("k1", "same", ["service_account"])
        store.add("k2", "same", ["service_account"])
        self.assertNotEqual(store._keys["k1"], store._keys["k2"])
        self.assertEqual(store.resolve("same").key_id, "k1")

    def test_wrong_secret_is_rejected(self):
        from app.core.security import ApiKeyStore

        store = ApiKeyStore(config(enabled=True, api_keys={}, key_roles={}))
        store.add("k1", "s3cret", ["service_account"])
        with self.assertRaises(AuthenticationError):
            store.resolve("wrong")

    def test_legacy_sha256_keys_still_authenticate(self):
        """A deployment upgrading must not lock every caller out."""
        import hashlib

        from app.core.security import ApiKeyStore

        legacy = hashlib.sha256(b"old-secret").hexdigest()
        store = ApiKeyStore(
            config(enabled=True, api_keys={"k1": legacy}, key_roles={"k1": "service_account"})
        )
        self.assertEqual(store.resolve("old-secret").key_id, "k1")

    def test_wrong_secret_against_a_legacy_key_is_rejected(self):
        import hashlib

        from app.core.security import ApiKeyStore

        legacy = hashlib.sha256(b"old-secret").hexdigest()
        store = ApiKeyStore(
            config(enabled=True, api_keys={"k1": legacy}, key_roles={"k1": "service_account"})
        )
        with self.assertRaises(AuthenticationError):
            store.resolve("nope")

    def test_committed_config_provisions_no_working_credential(self):
        """No shipped key may be derivable from the repository."""
        import hashlib
        import pathlib

        from app.core.config import load_config

        repo = pathlib.Path(__file__).resolve().parents[1]
        config_file = load_config(repo / "config" / "engine_config.yaml")
        self.assertEqual(
            config_file.security.api_keys,
            {},
            msg="credentials must come from NSFW_API_KEYS, never from the repo",
        )


class SecurityContextTests(unittest.TestCase):
    def test_disabled_returns_anonymous_principal(self):
        context = SecurityContext(config(enabled=False, anonymous_roles=["service_account"]))
        principal = context.authenticate(None)
        self.assertTrue(principal.is_anonymous)
        self.assertTrue(principal.has(Permission.CLASSIFY))

    def test_enabled_requires_key(self):
        context = SecurityContext(config(enabled=True, api_keys={"k": hash_secret("s")}))
        with self.assertRaises(AuthenticationError):
            context.authenticate(None)

    def test_tenant_is_bound_to_principal(self):
        """The configured binding is authoritative, not the request header.

        SECURITY: this test previously asserted the opposite - that an *unbound*
        key could simply present ``X-Tenant-Id: acme`` and be believed. Nothing
        bound a key to a tenant, so the header - fully client-controlled - was
        the only source of tenant identity, and any valid key could act as any
        tenant. The header is now refused unless it matches the binding.
        """
        context = SecurityContext(
            config(
                enabled=True,
                api_keys={"k": hash_secret("s")},
                key_roles={"k": "service_account"},
                key_tenants={"k": "acme"},
            )
        )
        principal = context.authenticate("s", tenant_id="acme")
        self.assertEqual(principal.tenant_id, "acme")

    def test_tenant_binding_overrides_a_missing_header(self):
        context = SecurityContext(
            config(
                enabled=True,
                api_keys={"k": hash_secret("s")},
                key_roles={"k": "service_account"},
                key_tenants={"k": "acme"},
            )
        )
        self.assertEqual(context.authenticate("s").tenant_id, "acme")

    def test_spoofed_tenant_header_is_refused(self):
        context = SecurityContext(
            config(
                enabled=True,
                api_keys={"k": hash_secret("s")},
                key_roles={"k": "service_account"},
                key_tenants={"k": "acme"},
            )
        )
        with self.assertRaises(AuthorizationError):
            context.authenticate("s", tenant_id="victim-corp")

    def test_unbound_key_cannot_assert_a_tenant(self):
        context = SecurityContext(
            config(
                enabled=True,
                api_keys={"k": hash_secret("s")},
                key_roles={"k": "service_account"},
            )
        )
        with self.assertRaises(AuthorizationError):
            context.authenticate("s", tenant_id="victim-corp")

    def test_unbound_key_is_fine_without_a_header(self):
        """Single-tenant deployments send no header and must keep working."""
        context = SecurityContext(
            config(
                enabled=True,
                api_keys={"k": hash_secret("s")},
                key_roles={"k": "service_account"},
            )
        )
        self.assertEqual(context.authenticate("s").tenant_id, "")

    def test_require_tenant_header(self):
        context = SecurityContext(config(enabled=True, require_tenant_header=True))
        with self.assertRaises(AuthenticationError):
            context.authenticate(None, tenant_id="")

    def test_status_never_leaks_secrets(self):
        context = SecurityContext(config(enabled=True, api_keys={"k": hash_secret("secret")}))
        status = context.status()
        self.assertTrue(status["enabled"])
        self.assertEqual(status["api_keys_configured"], 1)
        self.assertNotIn("secret", repr(status))


class AuditLogTests(unittest.TestCase):
    def test_records_metadata_only(self):
        audit = AuditLog(config())
        principal = Principal(key_id="k1", roles=frozenset({Role.SERVICE_ACCOUNT}), tenant_id="acme")
        audit.record("classify", principal, verdict="NSFW", action="BLOCK")
        entry = audit.entries()[-1]
        self.assertEqual(entry["verdict"], "NSFW")
        self.assertEqual(entry["key_id"], "k1")
        self.assertEqual(entry["tenant_id"], "acme")

    def test_is_bounded(self):
        audit = AuditLog(config(max_audit_entries=5))
        for index in range(20):
            audit.record("classify", None, index=index)
        self.assertEqual(len(audit), 5)

    def test_limit_returns_tail(self):
        audit = AuditLog(config())
        for index in range(10):
            audit.record("e", None, index=index)
        self.assertEqual(audit.entries(limit=3)[-1]["index"], 9)

    def test_disabled_audit_records_nothing(self):
        audit = AuditLog(config(audit_enabled=False))
        audit.record("classify")
        self.assertEqual(len(audit), 0)


class ConfigWiringTests(unittest.TestCase):
    def test_security_section_is_loaded(self):
        cfg = load_config()
        self.assertTrue(cfg.security.enabled)
        self.assertTrue(cfg.security.audit_enabled)
        self.assertIn("classifier", cfg.security.key_roles)

    def test_bad_role_spec_is_survivable(self):
        cfg = SecurityConfig(anonymous_roles=["read_only", "bogus"])
        principal = SecurityContext(cfg).authenticate(None)
        self.assertIn(Role.READ_ONLY, principal.roles)


class RestAuthWiringTests(unittest.TestCase):
    """Route wiring, without needing the (env-broken) TestClient transport."""

    def _paths(self):
        from app.api.rest.router import create_app

        def iter_routes(routes):
            # Starlette >=1.10 keeps include_router() entries lazy as
            # _IncludedRouter wrappers; unwrap them to reach APIRoutes.
            for route in routes:
                inner = getattr(route, "original_router", None)
                if inner is not None:
                    yield from iter_routes(inner.routes)
                else:
                    yield route

        secured, public = [], []
        for route in iter_routes(create_app().routes):
            dependant = getattr(route, "dependant", None)
            if dependant is None:
                continue
            permissions = [
                getattr(dep.call, "__nsfw_permission__", None)
                for dep in dependant.dependencies
            ]
            (secured if any(permissions) else public).append(route.path)
        return secured, public

    def test_probes_stay_public(self):
        # Kubernetes probes and Prometheus scrapes must not need credentials.
        _, public = self._paths()
        for path in ("/health", "/metrics", "/"):
            self.assertIn(path, public, f"{path} must stay public")

    def test_data_endpoints_are_protected(self):
        secured, _ = self._paths()
        for path in ("/classify", "/enforce", "/config"):
            self.assertIn(path, secured, f"{path} must be protected")

    def test_app_exposes_security_context(self):
        from app.api.rest.router import create_app

        self.assertIsNotNone(getattr(create_app().state, "security", None))

    def test_engine_health_reports_security(self):
        from app.core.engine import NsfwEngine

        info = NsfwEngine(load_config()).health()
        self.assertIn("security", info)
        self.assertIn("enabled", info["security"])


if __name__ == "__main__":
    unittest.main(verbosity=2)