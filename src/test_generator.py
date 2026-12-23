"""
Test Case Generator — builds the per-scheme case list the tester runs.

What gets mutated is driven by the credentials actually supplied for each
scheme, not by the driver's "required" flags (getPropertyInfo marks every
credential property required for every scheme on many CData drivers, e.g.
Workday reports OAuthClientId as required for Basic). Whatever you had to
supply to make the VALID case authenticate is exactly what must be rejected
when missing or wrong.

Connection-routing properties (URLs, hosts, ConnectionType, Schema, ...) are
passed through but never mutated: a bad BaseURL is a DNS test, not an auth test,
and a missing ConnectionType just falls back to its default.

Per scheme:  VALID, CONTROL (OAuth only), MISSING <cred>..., INVALID <cred>...
"""
from __future__ import annotations
import itertools
import logging
import re
import uuid

from .jdbc_tester import is_headless_oauth, is_oauth_case
from .models import DriverInfo, ExpectedOutcome, MutationType, TestCase

logger = logging.getLogger(__name__)

_INVALID_VALUES: dict[str, str] = {
    "url":      "https://INVALID.NONEXISTENT.example.com/",
    "tenant":   "00000000-0000-0000-0000-000000000000",
    "id":       "INVALID_CLIENT_ID_X9Z",
    "secret":   "INVALID_SECRET_X9Z!!!",
    "password": "WRONG_PASSWORD_X9Z!!!",
    "username": "invalid_user@nonexistent.example.com",
    "token":    "INVALID.TOKEN.X9Z",
    "cert":     "INVALID_CERT_DATA",
    "key":      "INVALID_KEY_DATA",
    "domain":   "INVALID_DOMAIN_X9Z",
    "user":     "invalid_user@nonexistent.example.com",
    "default":  "INVALID_VALUE_X9Z",
}

_STRUCTURAL_EXACT = frozenset({
    "authscheme", "initiateoauth", "oauthsettingslocation", "callbackurl", "url", "baseurl",
    "server", "host", "port", "database", "schema", "catalog", "connectiontype", "edition",
    "sharepointedition", "region", "environment", "version", "apiversion", "location",
    "poolmaxsize", "logintimeout", "timeout", "logfile", "verbosity", "other", "rtk",
    "sharepointurl", "instanceurl", "ssologinurl", "usesandbox", "oauthgranttype", "scope",
    "oauthversion", "readonly", "querypassthrough",
})
_STRUCTURAL_PATTERN = re.compile(r"^(proxy|ssl|log|firewall|cache)|(url|uri|endpoint|timeout|port)$")

# Schemes that legitimately need no credentials: run VALID only.
_NO_CREDENTIAL_SCHEMES = frozenset({"none", "anonymous", "azuremsi"})


# Non-secret props that locate the account/tenant (RoleId, Domain, AccountId…). Sent with
# every case but never mutated: a wrong value there tests routing, not authentication.
_ADDRESS = frozenset({
    "server", "host", "port", "database", "accountid", "account", "domain", "tenant",
    "azuretenant", "tenantid", "companyid", "subdomain", "url", "baseurl", "instanceurl", "shopurl", "siteurl",
    "serverurl", "endpoint", "projectid", "datasetid", "propertyid", "roleid", "locationid",
})


# The tenant only routes a delegated sign-in (the signed-in user implies it), but app-only
# schemes have no user, so there it is a required credential and gets Missing/Invalid cases.
_APP_ONLY_SCHEMES = frozenset({"azureserviceprincipal", "azureserviceprincipalcert", "azuremsi"})
_TENANT_PROPS = frozenset({"tenant", "azuretenant", "tenantid"})


def is_address(prop: str, scheme: str | None = None) -> bool:
    """True for props sent on every case but never mutated. Pass scheme when it matters:
    without one the tenant counts as an address (e.g. when mapping it from 1Password)."""
    p = re.sub(r"[^a-z0-9]", "", prop.lower())
    if scheme and p in _TENANT_PROPS and scheme.lower() in _APP_ONLY_SCHEMES:
        return False
    return p in _ADDRESS


def is_structural(prop: str) -> bool:
    p = prop.lower()
    return p in _STRUCTURAL_EXACT or bool(_STRUCTURAL_PATTERN.search(p))


class TestGenerator:
    def generate(
        self,
        driver_info: DriverInfo,
        credentials_by_scheme: dict[str, dict[str, str]],
        base_props_by_scheme: dict[str, dict[str, str]] | None = None,
        scheme_names: list[str] | None = None,
        catalogs: list[str] | None = None,
        schemas: list[str] | None = None,
        proxy_props: dict[str, str] | None = None,
        ssl_props: dict[str, str] | None = None,
        skip_reasons: dict[str, str] | None = None,
    ) -> list[TestCase]:
        """
        credentials_by_scheme: {scheme: {prop: value}} — kept separate per scheme so two
            schemes with different User/Password values never overwrite each other.
        base_props_by_scheme: {"*": {...common...}, scheme: {...scheme-only...}}.
        skip_reasons: {scheme: why} — reported as SKIPPED rows instead of silently dropped.
        """
        schemes = scheme_names or driver_info.supported_schemes
        base = base_props_by_scheme or {}
        skip_reasons = skip_reasons or {}
        known_props = {p.name for p in driver_info.all_properties}
        inject_authscheme = "AuthScheme" in known_props or len(driver_info.supported_schemes) > 1

        cases: list[TestCase] = []
        for scheme in schemes:
            creds = dict(credentials_by_scheme.get(scheme) or {})
            for catalog, schema in itertools.product(catalogs or [None], schemas or [None]):
                suffix = _scope_label(catalog, schema)

                def case(label, mutation, props, prop=None, value=None, skip=None,
                         expected=ExpectedOutcome.FAIL):
                    return TestCase(
                        case_id=_new_id(), label=f"{scheme} | {label}{suffix}", auth_scheme=scheme,
                        driver_id=driver_info.driver_id, catalog=catalog, schema=schema,
                        connection_props=props, mutation_type=mutation, mutated_property=prop,
                        mutated_value=value, expected_outcome=expected, skip_reason=skip,
                    )

                skip = skip_reasons.get(scheme)
                if not skip and not creds and scheme.lower() not in _NO_CREDENTIAL_SCHEMES:
                    skip = "No credentials were supplied or mapped for this scheme."
                if skip:
                    cases.append(case("All Valid", MutationType.VALID, {}, skip=skip,
                                      expected=ExpectedOutcome.PASS))
                    continue

                props: dict[str, str] = dict(creds)
                props.update(base.get("*", {}))       # explicit base_props beat 1Password values
                props.update(base.get(scheme, {}))
                if inject_authscheme:
                    props["AuthScheme"] = scheme
                if catalog:
                    props["Catalog"] = catalog
                if schema:
                    props["Schema"] = schema
                props.update(proxy_props or {})
                props.update(ssl_props or {})

                cases.append(case("All Valid", MutationType.VALID, dict(props),
                                  expected=ExpectedOutcome.PASS))
                if is_oauth_case(scheme, props):
                    cases.append(case("Control (valid, empty token cache)", MutationType.CONTROL,
                                      dict(props), expected=ExpectedOutcome.PASS))

                targets = [k for k in creds if not is_structural(k) and not is_address(k, scheme)]
                for prop in targets:
                    p = dict(props)
                    p.pop(prop, None)
                    cases.append(case(f"Missing {prop}", MutationType.MISSING_PROPERTY, p, prop=prop))
                for prop in targets:
                    p = dict(props)
                    bad = _make_invalid_value(prop)
                    p[prop] = bad
                    cases.append(case(f"Invalid {prop}", MutationType.INVALID_VALUE, p, prop=prop, value=bad))
                if (is_oauth_case(scheme, props) and not is_headless_oauth(scheme, props)
                        and "OAuthAccessToken" not in targets):
                    # Interactive sign-in: later cases reuse its token, so check that a bad
                    # token is refused too (run with InitiateOAuth=OFF, no refresh token).
                    p = dict(props)
                    bad = _make_invalid_value("OAuthAccessToken")
                    p["OAuthAccessToken"] = bad
                    cases.append(case("Invalid OAuthAccessToken", MutationType.INVALID_VALUE, p,
                                      prop="OAuthAccessToken", value=bad))

        logger.info(f"Generated {len(cases)} test cases for {len(schemes)} scheme(s)")
        return cases

    def generate_summary(self, cases: list[TestCase]) -> dict:
        from collections import Counter
        return {
            "total": len(cases),
            "by_scheme": dict(Counter(c.auth_scheme for c in cases)),
            "by_mutation": dict(Counter(c.mutation_type.value for c in cases)),
            "skipped_schemes": {c.auth_scheme: c.skip_reason for c in cases if c.skip_reason},
        }


def _new_id() -> str:
    return str(uuid.uuid4())[:8]


def _scope_label(catalog: str | None, schema: str | None) -> str:
    parts = [f"catalog={catalog}"] if catalog else []
    if schema:
        parts.append(f"schema={schema}")
    return f" [{', '.join(parts)}]" if parts else ""


def _make_invalid_value(prop_name: str) -> str:
    lower = prop_name.lower()
    for keyword, val in _INVALID_VALUES.items():
        if keyword in lower:
            return val
    return _INVALID_VALUES["default"]
