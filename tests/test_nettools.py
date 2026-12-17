import importlib.metadata
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import dns.exception
import pytest
from errbot.utils import entry_point_plugins, find_roots

from nettools.nettools import is_valid_ipaddress

pytest_plugins = ["errbot.backends.test"]


class TestPackaging:
    def test_entry_point_registered(self):
        eps = importlib.metadata.entry_points(group="errbot.plugins")
        names = [ep.name for ep in eps]
        assert "nettools" in names

        ep = next(ep for ep in eps if ep.name == "nettools")
        plugin_cls = ep.load()
        assert plugin_cls.__name__ == "Nettools"

    def test_entry_point_discovers_plug_file(self):
        paths = entry_point_plugins("errbot.plugins")
        plug_files = [Path(p) / "nettools.plug" for p in paths if (Path(p) / "nettools.plug").exists()]
        assert plug_files, "Expected nettools.plug to be discoverable via errbot.plugins entry point"

    def test_repo_root_discovers_plug_file(self):
        repo_root = Path(__file__).resolve().parent.parent
        roots = find_roots(str(repo_root))
        expected = str(repo_root / "src" / "nettools")
        assert expected in roots


class TestHelpers:
    @pytest.mark.parametrize(
        ("address", "expected"),
        [
            ("127.0.0.1", True),
            ("8.8.8.8", True),
            ("2001:4860:4860::8888", True),
            ("example.com", False),
            ("999.999.999.999", False),
            ("", False),
        ],
    )
    def test_is_valid_ipaddress(self, address, expected):
        assert is_valid_ipaddress(address) is expected


class TestNettoolsCommands:
    def _plugin_module(self, testbot):
        plugin = testbot.bot.plugin_manager.plugins["Nettools"]
        return plugin, sys.modules[plugin.__class__.__module__]

    def test_plugin_loads_and_shows_in_status(self, testbot):
        testbot.push_message("!status plugins")
        assert "Nettools" in testbot.pop_message()

    def test_dig_command(self, testbot):
        completed = subprocess.CompletedProcess(
            args=["dig", "example.com"], returncode=0, stdout="example.com. 300 IN A 93.184.216.34\n"
        )
        with patch("subprocess.run", return_value=completed) as mock_run:
            testbot.push_message("!dig example.com")
            response = testbot.pop_message()

        mock_run.assert_called_once()
        assert mock_run.call_args[0][0] == ["dig", "example.com"]
        assert "93.184.216.34" in response

    def test_host_command(self, testbot):
        completed = subprocess.CompletedProcess(
            args=["host", "example.com"], returncode=0, stdout="example.com has address 93.184.216.34\n"
        )
        with patch("subprocess.run", return_value=completed) as mock_run:
            testbot.push_message("!host example.com")
            response = testbot.pop_message()

        mock_run.assert_called_once()
        assert mock_run.call_args[0][0] == ["host", "example.com"]
        assert "example.com has address 93.184.216.34" in response

    def test_nslookup_command(self, testbot):
        completed = subprocess.CompletedProcess(
            args=["nslookup", "example.com"], returncode=0, stdout="Address: 93.184.216.34\n"
        )
        with patch("subprocess.run", return_value=completed) as mock_run:
            testbot.push_message("!nslookup example.com")
            response = testbot.pop_message()

        mock_run.assert_called_once()
        assert mock_run.call_args[0][0] == ["nslookup", "example.com"]
        assert "93.184.216.34" in response

    @pytest.mark.parametrize("cmd", ["!nslookup", "!nslookup -", "!nslookup -interactive"])
    def test_nslookup_rejects_interactive_mode(self, testbot, cmd):
        testbot.push_message(cmd)
        assert "interactive mode is not supported" in testbot.pop_message()

    def test_execute_handles_missing_binary(self, testbot):
        with patch("subprocess.run", side_effect=FileNotFoundError("No such file or directory")):
            testbot.push_message("!dig example.com")
            response = testbot.pop_message()
        assert "Failed to run dig" in response

    def test_whois_found(self, testbot):
        fake_domain = SimpleNamespace(name="example.com", registrar="IANA")
        with patch("whois.query", return_value=fake_domain) as mock_whois:
            testbot.push_message("!whois example.com")
            response = testbot.pop_message()

        mock_whois.assert_called_once_with("example.com")
        assert "example.com" in response
        assert "IANA" in response

    def test_whois_not_found(self, testbot):
        with patch("whois.query", return_value=None):
            testbot.push_message("!whois invalid.invalid")
            response = testbot.pop_message()
        assert "Couldn't find any whois record for invalid.invalid" in response

    def test_geoip_unavailable(self, testbot):
        _, mod = self._plugin_module(testbot)
        with patch.object(mod, "GeoIP", None):
            testbot.push_message("!geoip 8.8.8.8")
            response = testbot.pop_message()
        assert "GeoIP module couldn't be initialized" in response

    def test_geoip_db_not_ready(self, testbot):
        plugin, mod = self._plugin_module(testbot)
        plugin.gi = None
        with patch.object(mod, "GeoIP", MagicMock()):
            testbot.push_message("!geoip 8.8.8.8")
            response = testbot.pop_message()
        assert "GeoIP database isn't available right now" in response

    def test_geoip_ip_and_hostname_lookup(self, testbot):
        plugin, mod = self._plugin_module(testbot)
        record = {
            "city": "Mountain View",
            "postal_code": "94043",
            "region_name": "California",
            "region": "CA",
            "country_name": "United States",
            "time_zone": "America/Los_Angeles",
            "longitude": -122.0838,
            "latitude": 37.386,
        }
        mock_gi = MagicMock()
        mock_gi.record_by_addr.return_value = record
        mock_gi.record_by_name.return_value = None
        plugin.gi = mock_gi

        with patch.object(mod, "GeoIP", MagicMock()):
            testbot.push_message("!geoip 8.8.8.8")
            response = testbot.pop_message()
            assert "Mountain View" in response
            assert "United States" in response
            mock_gi.record_by_addr.assert_called_once_with("8.8.8.8")

            testbot.push_message("!geoip unknown.example")
            response = testbot.pop_message()
            assert "Couldn't find any record for unknown.example" in response
            mock_gi.record_by_name.assert_called_once_with("unknown.example")

    def test_check_rbl_clean_and_listed(self, testbot):
        plugin, _ = self._plugin_module(testbot)
        plugin.rbl_list = ["clean.rbl.test", "listed.rbl.test", "notxt.rbl.test"]

        def fake_gethostbyname(host):
            if "clean.rbl.test" in host:
                err = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
                raise err
            return "127.0.0.2"

        txt_record = MagicMock()
        txt_record.to_text.return_value = '"Listed for testing"'

        def fake_resolve(qname, rdtype):
            if "notxt.rbl.test" in qname:
                raise dns.exception.DNSException("No TXT record")
            return [txt_record]

        with (
            patch("socket.gethostbyname", side_effect=fake_gethostbyname),
            patch("dns.resolver.resolve", side_effect=fake_resolve),
        ):
            testbot.push_message("!check_rbl -t 1 1.2.3.4")
            messages = [testbot.pop_message() for _ in range(4)]

        combined = "\n".join(messages)
        assert "Checking 3 RBLs for 1.2.3.4" in combined
        assert '1.2.3.4 is blacklisted on listed.rbl.test ("Listed for testing").' in combined
        assert "1.2.3.4 is blacklisted on notxt.rbl.test (127.0.0.2)." in combined
        assert "1.2.3.4 is blacklisted on 2 out of 3 RBLs." in combined

    def test_check_rbl_hostname_resolution_failure(self, testbot):
        with patch("socket.gethostbyname", side_effect=socket.gaierror("resolution failed")):
            testbot.push_message("!check_rbl bad.invalid")
            response = testbot.pop_message()
        assert "Couldn't resolve bad.invalid" in response
