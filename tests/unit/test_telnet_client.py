#!/usr/bin/env python3
"""
Unit tests for core/telnet_client.py
Tests the _has_shell_prompt function fix for heredoc upload issue.
"""

import pytest
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

# Import the functions directly to avoid zte_crypto import issues
from core.telnet_client import _has_shell_prompt, _strip_iac


class TestHasShellPrompt:
    """Test _has_shell_prompt() function for heredoc upload fix."""

    # === Valid shell prompts (should return True) ===
    
    def test_root_prompt_basic(self):
        assert _has_shell_prompt(b'root@zte:/# ') is True
    
    def test_root_prompt_with_path(self):
        assert _has_shell_prompt(b'root@zte:/userconfig# ') is True
    
    def test_user_prompt(self):
        assert _has_shell_prompt(b'user@zte:~$ ') is True
    
    def test_bare_root_prompt(self):
        assert _has_shell_prompt(b'# ') is True
    
    def test_bare_user_prompt(self):
        assert _has_shell_prompt(b'$ ') is True
    
    def test_prompt_with_trailing_spaces(self):
        assert _has_shell_prompt(b'root@zte:/#   ') is True
    
    def test_prompt_with_tab(self):
        assert _has_shell_prompt(b'root@zte:/#\t') is True
    
    def test_prompt_at_buffer_start(self):
        assert _has_shell_prompt(b'root@host:path# ') is True
        assert _has_shell_prompt(b'user@host:path$ ') is True
    
    def test_prompt_after_newline(self):
        """Prompt at start of line after previous output ended with newline."""
        assert _has_shell_prompt(b'previous output\nroot@zte:/# ') is True
        assert _has_shell_prompt(b'line1\nline2\n# ') is True
        assert _has_shell_prompt(b'line1\nline2\n$ ') is True
    
    def test_full_heredoc_then_prompt(self):
        """Realistic: heredoc upload completes, then shell prompt appears."""
        heredoc_output = b'cat << EOF > file\nline1\nline2\nEOF\nroot@zte:/# '
        assert _has_shell_prompt(heredoc_output) is True

    # === Invalid - Heredoc content (should return False) ===
    
    def test_heredoc_line_ending_with_newline(self):
        assert _has_shell_prompt(b'export PS1="\$ "\n') is False
    
    def test_heredoc_comment_line(self):
        assert _has_shell_prompt(b'# This is a comment\n') is False
    
    def test_heredoc_variable_line(self):
        assert _has_shell_prompt(b'echo "Hello \$WORLD"\n') is False
    
    def test_heredoc_multiple_lines(self):
        assert _has_shell_prompt(b'line1\nline2\necho hello\n') is False
    
    def test_chunk_ending_mid_line_with_hash(self):
        """Chunk boundary in middle of heredoc line containing #."""
        assert _has_shell_prompt(b'line1\nline2\npartial # comment') is False
    
    def test_chunk_ending_mid_line_with_dollar(self):
        """Chunk boundary in middle of heredoc line containing $."""
        assert _has_shell_prompt(b'line1\nline2\necho \$VAR') is False

    # === Invalid - Buffer ends with newline/CR (should return False) ===
    
    def test_buffer_ends_with_newline(self):
        assert _has_shell_prompt(b'root@zte:/# \n') is False
    
    def test_buffer_ends_with_cr(self):
        assert _has_shell_prompt(b'root@zte:/# \r') is False
    
    def test_buffer_ends_with_crlf(self):
        assert _has_shell_prompt(b'root@zte:/# \r\n') is False

    # === Invalid - Login prompts (should return False) ===
    
    def test_login_banner(self):
        assert _has_shell_prompt(b'login: ') is False
    
    def test_login_incorrect(self):
        assert _has_shell_prompt(b'Login incorrect\n') is False

    # === Telnet IAC sequences (should work correctly) ===
    
    def test_prompt_with_iac_do_echo(self):
        """IAC DO ECHO (0xff 0xfb 0x01) before prompt."""
        iac_echo = b'\xff\xfb\x01'
        assert _has_shell_prompt(iac_echo + b'root@zte:/# ') is True
    
    def test_prompt_with_iac_will_sga(self):
        """IAC WILL SUPPRESS_GO_AHEAD (0xff 0xfb 0x03) before prompt."""
        iac_sga = b'\xff\xfb\x03'
        assert _has_shell_prompt(iac_sga + b'root@zte:/# ') is True
    
    def test_prompt_with_iac_in_middle(self):
        """IAC sequence in middle of hostname."""
        iac_echo = b'\xff\xfb\x01'
        assert _has_shell_prompt(b'root@zte' + iac_echo + b':/# ') is True
    
    def test_heredoc_with_iac(self):
        """IAC sequence in heredoc content - should not match."""
        iac_echo = b'\xff\xfb\x01'
        assert _has_shell_prompt(iac_echo + b'echo hello\n') is False
    
    def test_multiple_iacs_then_prompt(self):
        iac_echo = b'\xff\xfb\x01'
        iac_sga = b'\xff\xfb\x03'
        assert _has_shell_prompt(iac_echo + iac_sga + b'root@zte:/# ') is True


class TestStripIac:
    """Test _strip_iac() function."""

    def test_no_iac_unchanged(self):
        assert _strip_iac(b'hello world') == b'hello world'
    
    def test_iac_iac_escaping(self):
        """IAC IAC -> single IAC."""
        assert _strip_iac(b'hello\xff\xffworld') == b'hello\xffworld'
    
    def test_iac_will_option(self):
        """IAC WILL option -> stripped."""
        assert _strip_iac(b'hello\xff\xfb\x01world') == b'helloworld'
    
    def test_iac_do_option(self):
        """IAC DO option -> stripped."""
        assert _strip_iac(b'hello\xff\xfd\x03world') == b'helloworld'
    
    def test_subnegotiation(self):
        """IAC SB ... IAC SE -> stripped entirely (subnegotiation content not passed to application)."""
        # SB 01 00 (subnegotiation) ... SE
        assert _strip_iac(b'hello\xff\xfa\x01\x00\xff\xf0world') == b'helloworld'
    
    def test_subnegotiation_with_iac_iac_inside(self):
        """IAC IAC inside subnegotiation -> stripped with rest of subnegotiation."""
        assert _strip_iac(b'hello\xff\xfa\x01\xff\xff\x00\xff\xf0world') == b'helloworld'


if __name__ == '__main__':
    pytest.main([__file__, '-v'])