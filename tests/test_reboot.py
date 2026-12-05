"""
Unit tests for `homeshield.py reboot` CLI subcommand and `reboot_router()`.
All network, Telnet, input, and clock/sleep operations are mocked.
"""

import sys
from unittest.mock import MagicMock, call, patch

import pytest

import homeshield


class TestRebootArgparse:
    def test_main_parses_reboot_with_yes_and_ip(self, monkeypatch):
        monkeypatch.setattr(
            sys, "argv", ["homeshield.py", "reboot", "--ip", "192.168.1.254", "--yes"]
        )
        with patch("homeshield.reboot_router", return_value=0) as mock_reboot:
            rc = homeshield.main()

        assert rc == 0
        mock_reboot.assert_called_once_with("192.168.1.254", assume_yes=True)

    def test_main_parses_reboot_default_no_yes(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["homeshield.py", "reboot"])
        with patch("homeshield.reboot_router", return_value=1) as mock_reboot:
            rc = homeshield.main()

        assert rc == 1
        mock_reboot.assert_called_once_with(homeshield.ROUTER_IP, assume_yes=False)


class TestRebootConfirmation:
    @pytest.mark.parametrize("answer", ["n", "N", "no", "", "maybe"])
    def test_confirmation_abort_skips_telnet_and_returns_nonzero(self, answer):
        with (
            patch("builtins.input", return_value=answer) as mock_input,
            patch("homeshield.get_telnet_session") as mock_session,
            patch("homeshield.TelnetClient.probe_telnet") as mock_probe,
            patch("homeshield.time.sleep") as mock_sleep,
        ):
            rc = homeshield.reboot_router("192.168.1.1", assume_yes=False)

        assert rc == 1
        mock_input.assert_called_once()
        mock_session.assert_not_called()
        mock_probe.assert_not_called()
        mock_sleep.assert_not_called()

    @pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
    def test_confirmation_interrupt_aborts_cleanly(self, exc):
        with (
            patch("builtins.input", side_effect=exc),
            patch("homeshield.get_telnet_session") as mock_session,
            patch("homeshield.TelnetClient.probe_telnet") as mock_probe,
        ):
            rc = homeshield.reboot_router("192.168.1.1", assume_yes=False)

        assert rc == 1
        mock_session.assert_not_called()
        mock_probe.assert_not_called()

    @pytest.mark.parametrize("answer", ["y", "Y", "yes", " YES "])
    def test_confirmation_yes_proceeds_with_reboot(self, answer):
        mock_sock = MagicMock()
        mock_run_cmd = MagicMock(return_value="")
        clock = {"t": 0.0}

        def fake_sleep(secs):
            clock["t"] += secs

        with (
            patch("builtins.input", return_value=answer) as mock_input,
            patch("homeshield.get_telnet_session", return_value=(mock_sock, mock_run_cmd)) as mock_session,
            patch("homeshield.TelnetClient.probe_telnet", return_value=True) as mock_probe,
            patch("homeshield.time.sleep", side_effect=fake_sleep),
            patch("homeshield.time.monotonic", side_effect=lambda: clock["t"]),
        ):
            rc = homeshield.reboot_router("192.168.1.1", assume_yes=False)

        assert rc == 0
        mock_input.assert_called_once()
        mock_session.assert_called_once_with("192.168.1.1")
        mock_run_cmd.assert_called_once_with("reboot || /sbin/reboot")
        mock_sock.close.assert_called_once()
        mock_probe.assert_called_once_with("192.168.1.1", timeout=2.0)


class TestRebootExecutionAndPolling:
    @pytest.mark.parametrize(
        "disconnect_exc",
        [None, ConnectionResetError("reset by peer"), BrokenPipeError("broken pipe"), EOFError("eof"), OSError("closed")],
    )
    def test_assume_yes_sends_reboot_ignores_disconnect_and_polls_telnet(self, disconnect_exc):
        mock_sock = MagicMock()
        if disconnect_exc is None:
            mock_run_cmd = MagicMock(return_value="")
        else:
            mock_run_cmd = MagicMock(side_effect=disconnect_exc)

        clock = {"t": 100.0}
        sleep_calls = []

        def fake_sleep(secs):
            sleep_calls.append(secs)
            clock["t"] += secs

        with (
            patch("builtins.input") as mock_input,
            patch("homeshield.get_telnet_session", return_value=(mock_sock, mock_run_cmd)) as mock_session,
            patch("homeshield.TelnetClient.probe_telnet", side_effect=[False, False, True]) as mock_probe,
            patch("homeshield.time.sleep", side_effect=fake_sleep),
            patch("homeshield.time.monotonic", side_effect=lambda: clock["t"]),
            patch("homeshield.subprocess.run") as mock_subproc,
        ):
            rc = homeshield.reboot_router("192.168.1.1", assume_yes=True)

        assert rc == 0
        mock_input.assert_not_called()
        mock_session.assert_called_once_with("192.168.1.1")
        mock_run_cmd.assert_called_once_with("reboot || /sbin/reboot")
        mock_sock.close.assert_called_once()
        assert sleep_calls == [15, 5, 5]
        assert mock_probe.call_args_list == [
            call("192.168.1.1", timeout=2.0),
            call("192.168.1.1", timeout=2.0),
            call("192.168.1.1", timeout=2.0),
        ]
        # Must probe Telnet port 23 rather than running ICMP ping
        mock_subproc.assert_not_called()

    def test_socket_always_closed_in_finally_even_on_unexpected_error(self):
        mock_sock = MagicMock()
        mock_run_cmd = MagicMock(side_effect=RuntimeError("unexpected failure"))

        with (
            patch("homeshield.get_telnet_session", return_value=(mock_sock, mock_run_cmd)),
            patch("homeshield.time.sleep"),
        ):
            with pytest.raises(RuntimeError, match="unexpected failure"):
                homeshield.reboot_router("192.168.1.1", assume_yes=True)

        mock_sock.close.assert_called_once()

    def test_timeout_after_300s_returns_1(self):
        mock_sock = MagicMock()
        mock_run_cmd = MagicMock(return_value="")
        clock = {"t": 0.0}
        sleep_calls = []

        def fake_sleep(secs):
            sleep_calls.append(secs)
            clock["t"] += secs

        with (
            patch("homeshield.get_telnet_session", return_value=(mock_sock, mock_run_cmd)),
            patch("homeshield.TelnetClient.probe_telnet", return_value=False) as mock_probe,
            patch("homeshield.time.sleep", side_effect=fake_sleep),
            patch("homeshield.time.monotonic", side_effect=lambda: clock["t"]),
        ):
            rc = homeshield.reboot_router("192.168.1.1", assume_yes=True)

        assert rc == 1
        assert sleep_calls[0] == 15
        assert all(s == 5 for s in sleep_calls[1:])
        assert clock["t"] == 315.0
        # Initial probe at t=15s + 60 probes after each 5s sleep up to t=315s
        assert mock_probe.call_count == 61
        mock_sock.close.assert_called_once()


class TestRebootValidation:
    @pytest.mark.parametrize(
        "bad_ip",
        [
            "",
            "192.168.1.1; rm -rf /",
            "192.168.1.1 && reboot",
            "-192.168.1.1",
            "not valid host",
        ],
    )
    def test_invalid_ip_raises_value_error_before_prompt_or_telnet(self, bad_ip):
        with (
            patch("builtins.input") as mock_input,
            patch("homeshield.get_telnet_session") as mock_session,
            patch("homeshield.TelnetClient.probe_telnet") as mock_probe,
            patch("homeshield.time.sleep") as mock_sleep,
        ):
            with pytest.raises(ValueError):
                homeshield.reboot_router(bad_ip, assume_yes=False)

        mock_input.assert_not_called()
        mock_session.assert_not_called()
        mock_probe.assert_not_called()
        mock_sleep.assert_not_called()
