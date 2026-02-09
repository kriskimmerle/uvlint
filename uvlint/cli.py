#!/usr/bin/env python3
"""
uvlint - Lint uv configuration for security and best practices.

Checks:
- pyproject.toml [tool.uv] sections
- uv.toml files
- Workspace configurations
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None  # type: ignore

from . import __version__


@dataclass
class Finding:
    """A lint finding."""
    rule: str
    severity: str  # error, warning, info
    message: str
    file: str
    key: Optional[str] = None
    suggestion: Optional[str] = None
    
    def __str__(self):
        loc = f"{self.file}"
        if self.key:
            loc += f" [{self.key}]"
        return f"[{self.rule}] {self.severity.upper()}: {self.message} ({loc})"


@dataclass
class LintReport:
    """Complete lint report."""
    files_checked: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    
    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "error"]
    
    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "warning"]
    
    @property
    def infos(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "info"]
    
    @property
    def score(self) -> int:
        """Score from 0-100."""
        if not self.findings:
            return 100
        penalty = len(self.errors) * 20 + len(self.warnings) * 5 + len(self.infos) * 1
        return max(0, 100 - penalty)
    
    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90: return "A"
        if s >= 80: return "B"
        if s >= 70: return "C"
        if s >= 60: return "D"
        return "F"


# Rule definitions
RULES = {
    "UV001": ("error", "HTTP index URL is insecure"),
    "UV002": ("warning", "Index URL points to untrusted mirror"),
    "UV003": ("warning", "Override allows older package version"),
    "UV004": ("info", "No Python version constraint specified"),
    "UV005": ("warning", "Workspace member path does not exist"),
    "UV006": ("error", "Dev dependency group may leak to production"),
    "UV007": ("warning", "Resolution strategy may cause conflicts"),
    "UV008": ("info", "Consider pinning package sources"),
    "UV009": ("warning", "Exclude pattern may miss important files"),
    "UV010": ("error", "Constraint file not found"),
    "UV011": ("warning", "Override file not found"),
    "UV012": ("info", "Large number of overrides may indicate dependency issues"),
    "UV013": ("warning", "Native TLS disabled - less secure"),
    "UV014": ("error", "Keyring disabled with authenticated index"),
    "UV015": ("warning", "Link mode 'copy' is slower than 'hardlink'"),
}


def check_index_url(url: str, file: str, key: str) -> list[Finding]:
    """Check index URL for security issues."""
    findings = []
    parsed = urlparse(url)
    
    # UV001: HTTP is insecure
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        findings.append(Finding(
            rule="UV001",
            severity="error",
            message=f"Index URL uses HTTP: {url}",
            file=file,
            key=key,
            suggestion="Use HTTPS for package indexes",
        ))
    
    # UV002: Untrusted mirrors
    trusted_hosts = {
        "pypi.org", "files.pythonhosted.org",
        "pypi.python.org",  # legacy
        "download.pytorch.org",
        "pypi.nvidia.com",
        "pypi.ngc.nvidia.com",
    }
    
    if parsed.hostname and parsed.hostname not in trusted_hosts:
        # Allow private registries (common patterns)
        private_patterns = [
            r".*\.jfrog\.io$",
            r".*\.cloudsmith\.io$",
            r".*\.gemfury\.com$",
            r".*\.packagecloud\.io$",
            r".*\.devpi\.net$",
            r".*nexus.*",
            r".*artifactory.*",
            r"^pypi\.",
            r"^pip\.",
        ]
        is_private = any(re.match(p, parsed.hostname or "", re.I) for p in private_patterns)
        
        if not is_private:
            findings.append(Finding(
                rule="UV002",
                severity="warning", 
                message=f"Index URL may be untrusted mirror: {parsed.hostname}",
                file=file,
                key=key,
                suggestion="Verify this is an authorized package index",
            ))
    
    return findings


def check_override(override: dict, file: str) -> list[Finding]:
    """Check package override for issues."""
    findings = []
    
    # UV003: Overrides that pin to older versions
    # This is heuristic - we flag if there's a `<` constraint without `>=`
    pkg = override.get("name", "unknown")
    version = override.get("version", "")
    
    if isinstance(version, str):
        if "<" in version and ">=" not in version and ">" not in version:
            findings.append(Finding(
                rule="UV003",
                severity="warning",
                message=f"Override for '{pkg}' restricts to older versions: {version}",
                file=file,
                key=f"tool.uv.override",
                suggestion="Consider if this restriction is still necessary",
            ))
    
    return findings


def lint_uv_config(config: dict, file: str, base_path: Path) -> list[Finding]:
    """Lint a [tool.uv] or uv.toml configuration."""
    findings = []
    
    # Check index URLs
    index_url = config.get("index-url")
    if index_url:
        findings.extend(check_index_url(index_url, file, "tool.uv.index-url"))
    
    extra_index_urls = config.get("extra-index-url", [])
    if isinstance(extra_index_urls, str):
        extra_index_urls = [extra_index_urls]
    for url in extra_index_urls:
        findings.extend(check_index_url(url, file, "tool.uv.extra-index-url"))
    
    # Check indexes (new format)
    indexes = config.get("index", [])
    for idx in indexes:
        if isinstance(idx, dict):
            url = idx.get("url", "")
            if url:
                findings.extend(check_index_url(url, file, f"tool.uv.index[{idx.get('name', '?')}]"))
    
    # UV004: No Python version
    if "python-version" not in config and "requires-python" not in config:
        # Check if it's in project table
        findings.append(Finding(
            rule="UV004",
            severity="info",
            message="No Python version constraint in uv config",
            file=file,
            key="tool.uv",
            suggestion="Consider adding python-version or requires-python",
        ))
    
    # Check workspace members
    workspace = config.get("workspace", {})
    members = workspace.get("members", [])
    for member in members:
        # Expand globs
        if "*" not in member:
            member_path = base_path / member
            if not member_path.exists():
                findings.append(Finding(
                    rule="UV005",
                    severity="warning",
                    message=f"Workspace member path does not exist: {member}",
                    file=file,
                    key="tool.uv.workspace.members",
                ))
    
    # UV006: Dev dependencies in default group
    dev_deps = config.get("dev-dependencies", [])
    if dev_deps:
        # Check if there's a proper group separation
        groups = config.get("dependency-groups", {})
        if not groups:
            findings.append(Finding(
                rule="UV006",
                severity="error",
                message="dev-dependencies defined but no dependency-groups - may leak to production",
                file=file,
                key="tool.uv.dev-dependencies",
                suggestion="Use [dependency-groups] for proper dev/prod separation",
            ))
    
    # UV007: Resolution strategy
    resolution = config.get("resolution")
    if resolution == "lowest":
        findings.append(Finding(
            rule="UV007",
            severity="warning",
            message="Resolution strategy 'lowest' may cause compatibility issues",
            file=file,
            key="tool.uv.resolution",
            suggestion="Consider 'highest' or 'lowest-direct' for better compatibility",
        ))
    
    # Check overrides
    overrides = config.get("override", [])
    if isinstance(overrides, list):
        for ovr in overrides:
            if isinstance(ovr, dict):
                findings.extend(check_override(ovr, file))
        
        # UV012: Many overrides
        if len(overrides) > 10:
            findings.append(Finding(
                rule="UV012",
                severity="info",
                message=f"Large number of overrides ({len(overrides)}) may indicate dependency issues",
                file=file,
                key="tool.uv.override",
                suggestion="Consider cleaning up dependency constraints",
            ))
    
    # UV010: Constraint files
    constraint_files = config.get("constraint", [])
    if isinstance(constraint_files, str):
        constraint_files = [constraint_files]
    for cf in constraint_files:
        cf_path = base_path / cf
        if not cf_path.exists():
            findings.append(Finding(
                rule="UV010",
                severity="error",
                message=f"Constraint file not found: {cf}",
                file=file,
                key="tool.uv.constraint",
            ))
    
    # UV011: Override files
    override_files = config.get("override-file", [])
    if isinstance(override_files, str):
        override_files = [override_files]
    for of in override_files:
        of_path = base_path / of
        if not of_path.exists():
            findings.append(Finding(
                rule="UV011",
                severity="warning",
                message=f"Override file not found: {of}",
                file=file,
                key="tool.uv.override-file",
            ))
    
    # UV013: Native TLS
    if config.get("native-tls") is False:
        findings.append(Finding(
            rule="UV013",
            severity="warning",
            message="Native TLS disabled - using less secure rustls",
            file=file,
            key="tool.uv.native-tls",
            suggestion="Enable native-tls for better security",
        ))
    
    # UV014: Keyring disabled with auth
    if config.get("keyring-provider") == "disabled":
        # Check if there are authenticated indexes
        has_auth_index = any(
            "@" in (config.get("index-url") or "") or
            any("@" in url for url in config.get("extra-index-url", []))
        )
        if has_auth_index:
            findings.append(Finding(
                rule="UV014",
                severity="error",
                message="Keyring disabled but authenticated index URLs detected",
                file=file,
                key="tool.uv.keyring-provider",
                suggestion="Enable keyring for secure credential management",
            ))
    
    # UV015: Link mode
    if config.get("link-mode") == "copy":
        findings.append(Finding(
            rule="UV015",
            severity="warning",
            message="Link mode 'copy' is slower than 'hardlink' or 'symlink'",
            file=file,
            key="tool.uv.link-mode",
            suggestion="Use 'hardlink' or 'symlink' for better performance",
        ))
    
    return findings


def lint_pyproject(path: Path) -> list[Finding]:
    """Lint a pyproject.toml file."""
    if tomllib is None:
        raise ImportError("tomllib/tomli required")
    
    content = path.read_text(encoding="utf-8")
    data = tomllib.loads(content)
    
    findings = []
    
    # Check [tool.uv] section
    tool = data.get("tool", {})
    uv_config = tool.get("uv", {})
    
    if uv_config:
        findings.extend(lint_uv_config(uv_config, str(path), path.parent))
    
    # Check project.requires-python
    project = data.get("project", {})
    if not project.get("requires-python") and not uv_config.get("python-version"):
        # Only report if there's uv config (otherwise not a uv project)
        if uv_config:
            pass  # Already reported in lint_uv_config
    
    return findings


def lint_uv_toml(path: Path) -> list[Finding]:
    """Lint a uv.toml file."""
    if tomllib is None:
        raise ImportError("tomllib/tomli required")
    
    content = path.read_text(encoding="utf-8")
    data = tomllib.loads(content)
    
    return lint_uv_config(data, str(path), path.parent)


def lint_directory(directory: Path) -> LintReport:
    """Lint all uv configuration in a directory."""
    report = LintReport()
    
    # Check pyproject.toml
    pyproject = directory / "pyproject.toml"
    if pyproject.exists():
        report.files_checked.append(str(pyproject))
        try:
            report.findings.extend(lint_pyproject(pyproject))
        except Exception as e:
            report.findings.append(Finding(
                rule="UV000",
                severity="error",
                message=f"Failed to parse: {e}",
                file=str(pyproject),
            ))
    
    # Check uv.toml
    uv_toml = directory / "uv.toml"
    if uv_toml.exists():
        report.files_checked.append(str(uv_toml))
        try:
            report.findings.extend(lint_uv_toml(uv_toml))
        except Exception as e:
            report.findings.append(Finding(
                rule="UV000",
                severity="error",
                message=f"Failed to parse: {e}",
                file=str(uv_toml),
            ))
    
    # Check .uv/uv.toml (user config in project)
    uv_dir_toml = directory / ".uv" / "uv.toml"
    if uv_dir_toml.exists():
        report.files_checked.append(str(uv_dir_toml))
        try:
            report.findings.extend(lint_uv_toml(uv_dir_toml))
        except Exception as e:
            report.findings.append(Finding(
                rule="UV000",
                severity="error",
                message=f"Failed to parse: {e}",
                file=str(uv_dir_toml),
            ))
    
    return report


# Output formatters
class Colors:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    GRAY = "\033[90m"
    BOLD = "\033[1m"


def format_human(report: LintReport, output, use_color: bool = True):
    """Format report for human reading."""
    c = Colors if use_color else type('NoColor', (), {k: '' for k in dir(Colors) if not k.startswith('_')})()
    
    output.write(f"\n{c.BOLD}uvlint Report{c.RESET}\n")
    output.write("=" * 50 + "\n\n")
    
    if report.files_checked:
        output.write(f"Files checked: {', '.join(report.files_checked)}\n\n")
    else:
        output.write(f"{c.YELLOW}No uv configuration files found.{c.RESET}\n\n")
        return
    
    if not report.findings:
        output.write(f"{c.GREEN}✓ No issues found!{c.RESET}\n\n")
        output.write(f"Score: {c.GREEN}{report.score}/100 ({report.grade}){c.RESET}\n")
        return
    
    # Group by severity
    if report.errors:
        output.write(f"{c.RED}{c.BOLD}Errors ({len(report.errors)}):{c.RESET}\n")
        for f in report.errors:
            output.write(f"  {c.RED}✗ [{f.rule}] {f.message}{c.RESET}\n")
            output.write(f"    {c.GRAY}{f.file}")
            if f.key:
                output.write(f" [{f.key}]")
            output.write(f"{c.RESET}\n")
            if f.suggestion:
                output.write(f"    {c.BLUE}→ {f.suggestion}{c.RESET}\n")
        output.write("\n")
    
    if report.warnings:
        output.write(f"{c.YELLOW}{c.BOLD}Warnings ({len(report.warnings)}):{c.RESET}\n")
        for f in report.warnings:
            output.write(f"  {c.YELLOW}⚠ [{f.rule}] {f.message}{c.RESET}\n")
            output.write(f"    {c.GRAY}{f.file}")
            if f.key:
                output.write(f" [{f.key}]")
            output.write(f"{c.RESET}\n")
            if f.suggestion:
                output.write(f"    {c.BLUE}→ {f.suggestion}{c.RESET}\n")
        output.write("\n")
    
    if report.infos:
        output.write(f"{c.BLUE}{c.BOLD}Info ({len(report.infos)}):{c.RESET}\n")
        for f in report.infos:
            output.write(f"  {c.BLUE}ℹ [{f.rule}] {f.message}{c.RESET}\n")
            if f.suggestion:
                output.write(f"    {c.GRAY}→ {f.suggestion}{c.RESET}\n")
        output.write("\n")
    
    # Score
    score_color = c.GREEN if report.score >= 80 else c.YELLOW if report.score >= 60 else c.RED
    output.write(f"Score: {score_color}{report.score}/100 ({report.grade}){c.RESET}\n")


def format_json(report: LintReport, output):
    """Format as JSON."""
    data = {
        "files_checked": report.files_checked,
        "summary": {
            "errors": len(report.errors),
            "warnings": len(report.warnings),
            "info": len(report.infos),
            "score": report.score,
            "grade": report.grade,
        },
        "findings": [
            {
                "rule": f.rule,
                "severity": f.severity,
                "message": f.message,
                "file": f.file,
                "key": f.key,
                "suggestion": f.suggestion,
            }
            for f in report.findings
        ],
    }
    json.dump(data, output, indent=2)
    output.write("\n")


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uvlint",
        description="Lint uv configuration for security and best practices.",
        epilog="""
Rules:
  UV001  HTTP index URL is insecure (error)
  UV002  Index URL points to untrusted mirror (warning)
  UV003  Override allows older package version (warning)
  UV004  No Python version constraint specified (info)
  UV005  Workspace member path does not exist (warning)
  UV006  Dev dependency group may leak to production (error)
  UV007  Resolution strategy may cause conflicts (warning)
  UV010  Constraint file not found (error)
  UV011  Override file not found (warning)
  UV012  Large number of overrides (info)
  UV013  Native TLS disabled (warning)
  UV014  Keyring disabled with authenticated index (error)
  UV015  Link mode 'copy' is slower (warning)
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path.cwd(),
        help="Directory to lint (default: current directory)",
    )
    
    parser.add_argument(
        "-f", "--format",
        choices=["human", "json"],
        default="human",
        help="Output format",
    )
    
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if any issues found",
    )
    
    parser.add_argument(
        "--min-score",
        type=int,
        metavar="N",
        help="Exit non-zero if score below N",
    )
    
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version=f"uvlint {__version__}",
    )
    
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = create_parser()
    args = parser.parse_args(argv)
    
    if not args.path.exists():
        print(f"Error: Path not found: {args.path}", file=sys.stderr)
        return 1
    
    if args.path.is_file():
        # Single file mode
        if args.path.name == "pyproject.toml":
            report = LintReport(files_checked=[str(args.path)])
            report.findings = lint_pyproject(args.path)
        elif args.path.suffix == ".toml":
            report = LintReport(files_checked=[str(args.path)])
            report.findings = lint_uv_toml(args.path)
        else:
            print(f"Error: Unknown file type: {args.path}", file=sys.stderr)
            return 1
    else:
        # Directory mode
        report = lint_directory(args.path)
    
    # Output
    use_color = not args.no_color and sys.stdout.isatty()
    
    if args.format == "human":
        format_human(report, sys.stdout, use_color=use_color)
    else:
        format_json(report, sys.stdout)
    
    # Exit codes
    if args.check and report.findings:
        return 1
    if args.min_score is not None and report.score < args.min_score:
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
