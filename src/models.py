"""
Core data models for the Auth Scheme Test Automation Service.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class MutationType(str, Enum):
    VALID = "VALID"
    # Valid credentials run under the same token-cache isolation as the mutations.
    # If this fails, a failing mutation proves nothing about the mutated value.
    CONTROL = "CONTROL"
    MISSING_PROPERTY = "MISSING_PROPERTY"
    INVALID_VALUE = "INVALID_VALUE"


class ExpectedOutcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"


class TestStatus(str, Enum):
    PASS = "PASS"                  # Actual matched expected
    FAIL = "FAIL"                  # Actual did not match expected
    ERROR = "ERROR"                # Infrastructure problem (network, timeout, license) — says nothing about auth
    INCONCLUSIVE = "INCONCLUSIVE"  # Ran, but the result can't be attributed to the mutation (e.g. baseline failed)
    SKIPPED = "SKIPPED"            # Not run (e.g. no credentials for the scheme)


class JobStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


@dataclass
class ConnectionProperty:
    name: str
    description: str = ""
    data_type: str = "string"
    required: bool = False
    default_value: str | None = None
    valid_values: list[str] = field(default_factory=list)
    applies_to_schemes: list[str] = field(default_factory=list)  # empty = all schemes


@dataclass
class AuthSchemeInfo:
    name: str
    grant_type: str = "N/A"
    required_properties: list[str] = field(default_factory=list)
    optional_properties: list[str] = field(default_factory=list)
    notes: str = ""
    # Non-auth properties (structural) to always include
    base_properties: dict[str, str] = field(default_factory=dict)


@dataclass
class DriverInfo:
    driver_class: str
    jdbc_url_prefix: str              # e.g. "jdbc:sharepoint:"
    jar_path: str
    supported_schemes: list[str] = field(default_factory=list)
    all_properties: list[ConnectionProperty] = field(default_factory=list)
    catalogs: list[str] = field(default_factory=list)
    schemas: list[str] = field(default_factory=list)
    driver_id: str = ""               # UUID assigned at load time
    driver_version: str = ""          # Implementation-Version from the JAR manifest, e.g. 26.0.9747.0
    default_scheme: str = ""          # AuthScheme default reported by getPropertyInfo()
    edition: str = "jdbc"             # jdbc | odbc | adonet | python
    target: str = ""                  # odbc: driver name; adonet: DLL path; python: module
    secret_props: list[str] = field(default_factory=list)   # flagged SENSITIVE/PASSWORD by the driver
    metadata_source: str = ""         # where schemes/properties came from
    # From sys_connection_props, keyed by normalized property name:
    # {"name", "category", "sensitivity", "schemes": [AuthSchemes it applies to; empty = all]}
    prop_meta: dict[str, dict] = field(default_factory=dict)


@dataclass
class TestCase:
    case_id: str
    label: str                        # Human-readable: "OAuth - Missing OAuthClientId"
    auth_scheme: str
    driver_id: str
    catalog: str | None = None
    schema: str | None = None
    connection_props: dict[str, str] = field(default_factory=dict)
    mutation_type: MutationType = MutationType.VALID
    mutated_property: str | None = None
    mutated_value: str | None = None   # The bad/empty value injected
    expected_outcome: ExpectedOutcome = ExpectedOutcome.PASS
    skip_reason: str | None = None     # Set → case is reported as SKIPPED without running


@dataclass
class TestResult:
    case_id: str
    label: str
    auth_scheme: str
    catalog: str | None
    schema: str | None
    mutation_type: MutationType
    mutated_property: str | None
    expected_outcome: ExpectedOutcome
    actual_connected: bool             # Did the driver actually connect?
    test_status: TestStatus            # Final verdict
    error_message: str | None = None
    duration_ms: float = 0.0
    timestamp: str = ""
    jdbc_url: str = ""                 # Sanitized (no secrets)
    reason: str = ""                   # Why this verdict was reached, in plain language
    probe_query: str = ""              # Query used to prove the session was authenticated
    error_kind: str = ""               # timeout | infra | auth | config | other
    error_classes: list[str] = field(default_factory=list)   # Java exception classes in the cause chain
    leaked_props: list[str] = field(default_factory=list)    # secret props whose value appeared in the raw error
    log_leaks: list[str] = field(default_factory=list)       # secrets written unmasked to the driver log
    log_evidence: list[str] = field(default_factory=list)    # "line N: ..." with the secret masked
    log_scanned: bool = False                                 # a driver log was captured and scanned


@dataclass
class TestJob:
    job_id: str
    driver_id: str
    status: JobStatus = JobStatus.QUEUED
    total_cases: int = 0
    completed_cases: int = 0
    passed: int = 0
    failed: int = 0
    errors: int = 0
    inconclusive: int = 0
    skipped: int = 0
    results: list[TestResult] = field(default_factory=list)
    error: str | None = None
    created_at: str = ""
    started_at: str | None = None
    completed_at: str | None = None
    driver_class: str = ""
    driver_version: str = ""
    jar_path: str = ""
    edition: str = "jdbc"


@dataclass
class ProxyConfig:
    enabled: bool = False
    server: str = ""
    port: int = 8888
    user: str | None = None
    password: str | None = None
    ssl_server_cert: str | None = None   # e.g. "*" to accept all


@dataclass
class SSLConfig:
    enabled: bool = False
    server_cert: str | None = None       # "*" or PEM path
    client_cert: str | None = None
    client_cert_key: str | None = None
