"""
Offline regression tests used for recent work.

These tests deliberately make no network calls: they exercise packaging,
normalization, output formatting and CLI argument parsing with fixtures.
"""

import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _build_wheel(tmp_path):
    wheel_dir = tmp_path / "dist"
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "-q", "-o", str(wheel_dir), str(REPO_ROOT)],
        check=True,
    )
    wheels = list(wheel_dir.glob("*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


# --- PR #1: packaging -------------------------------------------------------

def test_resolvers_subpackage_is_packaged_in_wheel(tmp_path):
    """The built wheel must include the resolvers subpackage."""
    with zipfile.ZipFile(_build_wheel(tmp_path)) as zf:
        names = set(zf.namelist())
    for module in (
        "whois_tool/resolvers/__init__.py",
        "whois_tool/resolvers/base.py",
        "whois_tool/resolvers/ipwhois_resolver.py",
        "whois_tool/resolvers/python_whois_resolver.py",
        "whois_tool/resolvers/system_resolver.py",
    ):
        assert module in names, f"{module} missing from wheel"


def test_python_whois_error_import_works():
    """The python-whois resolver must import with the installed version."""
    from whois_tool.resolvers.python_whois_resolver import PythonWhoisResolver

    assert PythonWhoisResolver is not None


# --- PR #2: RDAP organization + output ------------------------------------

RDAP_FIXTURE = {
    "ip": "104.17.127.5",
    "asn": "AS13335",
    "asn_country_code": "US",
    "asn_description": "CLOUDFLARENET - Cloudflare, Inc., US",
    "network": {"cidr": "104.17.0.0/16", "name": "CLOUD14"},
    "objects": {
        "CLOUD14": {"roles": ["registrant"], "contact": {"name": "Cloudflare, Inc."}},
        "ABUSE": {"roles": ["abuse"], "contact": {"name": "Abuse Desk"}},
    },
}


def test_rdap_registrant_organization():
    from whois_tool.util import normalize_whois_result

    result = normalize_whois_result(dict(RDAP_FIXTURE), "rdap")
    assert result["organization"] == "Cloudflare, Inc."
    assert result["asn"] == "13335"
    assert result["country"] == "US"


def test_rdap_fallback_to_asn_description():
    from whois_tool.util import normalize_whois_result

    data = {
        "ip": "1.1.1.1",
        "asn_description": "APNIC and Cloudflare DNS Resolver project, AU",
        "network": {"cidr": "1.1.1.0/24", "name": "APNIC-LABS"},
        "objects": {},
    }
    result = normalize_whois_result(data, "rdap")
    assert result["organization"] == "APNIC and Cloudflare DNS Resolver project, AU"


def test_rdap_fallback_to_network_name():
    from whois_tool.util import normalize_whois_result

    data = {"ip": "8.8.8.8", "network": {"cidr": "8.8.8.0/24", "name": "GOOGLE"}}
    result = normalize_whois_result(data, "rdap")
    assert result["organization"] == "GOOGLE"


def test_whois_org_and_nets_take_precedence():
    from whois_tool.util import normalize_whois_result

    org_result = normalize_whois_result(
        {"ip": "2.2.2.2", "org": "Example Corp", **RDAP_FIXTURE}, "whois"
    )
    assert org_result["organization"] == "Example Corp"
    nets_result = normalize_whois_result(
        {"ip": "3.3.3.3", "nets": [{"description": "Legacy Net Inc"}], **RDAP_FIXTURE}, "whois"
    )
    assert nets_result["organization"] == "Legacy Net Inc"


def test_missing_values_render_as_unknown_in_text(tmp_path):
    from whois_tool.output import write_text

    out = tmp_path / "out.txt"
    assert write_text(
        [{"ip": "8.8.8.8", "organization": None, "country": "US", "asn": None}], str(out)
    )
    text = out.read_text()
    assert "Organization:     Unknown" in text
    assert "ASN:              Unknown" in text


# --- PR #3: entry point -----------------------------------------------------

def test_package_name_entry_point_in_wheel(tmp_path):
    with zipfile.ZipFile(_build_wheel(tmp_path)) as zf:
        eps = [n for n in zf.namelist() if n.endswith("entry_points.txt")]
        assert len(eps) == 1
        content = zf.read(eps[0]).decode()
    assert "ip-whois-tool = whois_tool.cli:main" in content


# --- PR #4: prog name -------------------------------------------------------

@pytest.mark.parametrize(
    "argv0, expected",
    [
        ("/usr/local/bin/ip-whois-tool", "ip-whois-tool"),
        ("/usr/local/bin/ip-whois", "ip-whois"),
        ("ip-lookup", "ip-lookup"),
    ],
)
def test_prog_name_is_command_basename(argv0, expected, monkeypatch, capsys):
    from whois_tool import cli

    monkeypatch.setattr(sys, "argv", [argv0])
    with pytest.raises(SystemExit) as exc:
        cli.parse_args([])
    assert exc.value.code == 2
    usage = capsys.readouterr().err
    assert f"usage: {expected} " in usage
    assert "python.exe" not in usage and str(REPO_ROOT) not in usage
