"""
Turns a finished job into driver bug candidates, each ready to become a Jira ticket.

Only patterns that point at the DRIVER are reported. Environment problems (network,
timeouts on the valid case, wrong credentials) are listed as "needs triage" rather
than bugs, because the tester cannot tell them apart from a driver fault.

Categories
  AUTH_BYPASS        mutation returned data (missing/invalid credential accepted)   — Critical
  SECRET_IN_ERROR    a supplied secret value appears in an error message            — High
  SECRET_IN_LOG      a secret or token is written unmasked to the driver log        — High
  DRIVER_CRASH       bad/missing credential produces NPE, ClassCast, IndexOutOfBounds… — Medium
  HANG_ON_BAD_CREDS  mutation timed out while the valid case completed quickly      — Medium
  UNCLEAR_ERROR      rejection with an empty, null or class-name-only message       — Low
  VALID_REJECTED     valid credentials failed with an auth/config/other error       — needs triage
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .models import MutationType, TestJob, TestResult, TestStatus

_CRASH_CLASSES = re.compile(
    r"(NullPointerException|ClassCastException|IndexOutOfBounds|ArrayIndexOutOfBounds|"
    r"StringIndexOutOfBounds|NumberFormatException|IllegalStateException|"
    r"UnsupportedOperationException|ConcurrentModificationException|StackOverflowError|"
    r"NoSuchElementException)"
)
_EMPTY_MSG = re.compile(r"^\s*([\w.$]+(Exception|Error))?\s*(:\s*(null|none)?)?\s*$", re.IGNORECASE)

SEVERITY = {
    "AUTH_BYPASS": "Critical",
    "SECRET_IN_ERROR": "High",
    "SECRET_IN_LOG": "High",
    "DRIVER_CRASH": "Medium",
    "HANG_ON_BAD_CREDS": "Medium",
    "UNCLEAR_ERROR": "Low",
    "VALID_REJECTED": "Needs triage",
}


@dataclass
class Finding:
    id: str
    category: str
    severity: str
    scheme: str
    title: str
    detail: str
    cases: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    expected: str = ""
    actual: str = ""
    is_bug: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


def _what(r: TestResult) -> str:
    verb = "missing" if r.mutation_type == MutationType.MISSING_PROPERTY else "invalid"
    return f"{verb} {r.mutated_property}"


def analyze(job: TestJob) -> list[Finding]:
    findings: list[Finding] = []
    by_scheme: dict[str, list[TestResult]] = {}
    for r in job.results:
        by_scheme.setdefault(r.auth_scheme, []).append(r)

    def add(category, scheme, title, detail, rows, expected, actual, is_bug=True):
        findings.append(Finding(
            id=f"F{len(findings) + 1}", category=category, severity=SEVERITY[category],
            scheme=scheme, title=title, detail=detail, cases=[r.label for r in rows],
            evidence=[f"{r.label}: {r.error_message or '(no error — connected and returned data)'}"
                      for r in rows][:6],
            expected=expected, actual=actual, is_bug=is_bug,
        ))

    for scheme, rows in by_scheme.items():
        valid = next((r for r in rows if r.mutation_type == MutationType.VALID), None)
        muts = [r for r in rows if r.mutation_type in (MutationType.MISSING_PROPERTY,
                                                       MutationType.INVALID_VALUE)]

        bypass = [r for r in muts if r.test_status == TestStatus.FAIL]
        if bypass:
            props = ", ".join(sorted({_what(r) for r in bypass}))
            add("AUTH_BYPASS", scheme,
                f"{scheme} authenticates with {props}",
                "The driver authenticated and returned data although a required credential was "
                "missing or invalid. The same query fails without valid credentials in the "
                "control case, so this is not explained by a cached token.",
                bypass, "Connection is refused with an authentication error",
                "Connection succeeds and the probe query returns data")

        leaks = [r for r in rows if r.leaked_props]
        if leaks:
            props = ", ".join(sorted({p for r in leaks for p in r.leaked_props}))
            add("SECRET_IN_ERROR", scheme,
                f"{scheme} error message contains the value of {props}",
                "A secret connection property value is echoed in the exception text. Error "
                "messages end up in logs, UIs and support tickets. (Values are masked in this report.)",
                leaks, "Secret values never appear in error messages",
                f"The value of {props} appears in the error text")

        log_leaks = [r for r in rows if r.log_leaks]
        if log_leaks:
            what = ", ".join(sorted({p for r in log_leaks for p in r.log_leaks}))
            findings.append(Finding(
                id=f"F{len(findings) + 1}", category="SECRET_IN_LOG", severity=SEVERITY["SECRET_IN_LOG"],
                scheme=scheme, title=f"{scheme}: {what} written to the driver log unmasked",
                detail="With Logfile and Verbosity set, the driver writes a secret or token in plain "
                       "text. Customers attach these logs to support tickets, so every credential in "
                       "them is exposed. (Values are masked in this report.)",
                cases=[r.label for r in log_leaks],
                evidence=[f"{r.label}: {e}" for r in log_leaks for e in r.log_evidence][:6],
                expected="Secrets and tokens are masked in the log at every Verbosity",
                actual=f"{what} appear in plain text in the log",
            ))

        crashes = [r for r in muts + ([valid] if valid else [])
                   if r and r.error_message and (_CRASH_CLASSES.search(" ".join(r.error_classes))
                                                 or _CRASH_CLASSES.search(r.error_message or ""))]
        if crashes:
            classes = sorted({m.group(1) for r in crashes
                              for m in [_CRASH_CLASSES.search(" ".join(r.error_classes) + " " + (r.error_message or ""))]
                              if m})
            add("DRIVER_CRASH", scheme,
                f"{scheme}: {', '.join(classes)} on bad or missing credentials",
                "The driver failed with an internal exception instead of a clear authentication "
                "or validation error.",
                crashes, "A clear error naming the missing/invalid property",
                f"Internal exception: {', '.join(classes)}")

        if valid and valid.test_status == TestStatus.PASS:
            hangs = [r for r in muts if r.error_kind == "timeout"
                     and r.duration_ms > 3 * max(valid.duration_ms, 5000)]
            if hangs:
                add("HANG_ON_BAD_CREDS", scheme,
                    f"{scheme} hangs instead of failing on {', '.join(sorted({_what(r) for r in hangs}))}",
                    "With valid credentials the connection completes quickly; with the mutated "
                    "value the driver neither connects nor fails until the test timeout.",
                    hangs, "Fails fast with an authentication error",
                    f"No response until the {round(max(r.duration_ms for r in hangs) / 1000)}s timeout")

        unclear = [r for r in muts if r.test_status == TestStatus.PASS and not r.actual_connected
                   and (not r.error_message or _EMPTY_MSG.match(r.error_message.split(" | caused by:")[0]))]
        if unclear:
            add("UNCLEAR_ERROR", scheme,
                f"{scheme}: unhelpful error for {', '.join(sorted({_what(r) for r in unclear}))}",
                "The connection is correctly refused, but the error has no message (or only an "
                "exception class name), so users can't tell which property is wrong.",
                unclear, "An error naming the missing/invalid property",
                "Empty or class-name-only error message")

        if valid and valid.test_status == TestStatus.FAIL:
            add("VALID_REJECTED", scheme,
                f"{scheme}: valid credentials did not authenticate",
                "Could be a driver bug or simply wrong/expired credentials or a wrong routing "
                "property. Check the credentials manually before filing.",
                [valid], "Connection succeeds and the probe query returns data",
                f"Failed ({valid.error_kind or 'unknown'} error)", is_bug=False)

    return findings


def jira_draft(job: TestJob, f: Finding, project: str = "DRIVERS") -> dict:
    """Summary + description for a Jira bug, in Markdown (the Atlassian MCP accepts it)."""
    driver = job.driver_class.split(".")[-1].replace("Driver", "") if job.driver_class else "Driver"
    summary = f"[{driver} JDBC {job.driver_version}] {f.title}"
    cases = "\n".join(f"- {c}" for c in f.cases)
    evidence = "\n".join(f"- `{e[:400]}`" for e in f.evidence)
    log_step = ("0. Add Logfile=<path>;Verbosity=3 to the connection and open the log after each step.\n"
                if f.category == "SECRET_IN_LOG" else "")
    description = f"""## Summary
{f.detail}

## Environment
- Driver: {job.driver_class} {job.driver_version}
- Edition: JDBC
- AuthScheme: {f.scheme}
- Found by: CData Auth Scheme Tester (job {job.job_id})

## Steps to reproduce
{log_step}1. Connect with AuthScheme={f.scheme} and valid credentials; run a query that returns data — succeeds.
2. Repeat with the property change listed under Affected cases (one at a time), using an empty OAuthSettingsLocation file for OAuth schemes.
3. Run the same query.

## Affected cases
{cases}

## Expected result
{f.expected}

## Actual result
{f.actual}

## Evidence (secrets masked)
{evidence}

Severity suggested by the tester: {f.severity}
"""
    return {"project": project, "issue_type": "Bug", "summary": summary[:250],
            "description": description, "severity": f.severity}
