"""Compile-fail verification runner for `perno-http` linear handles, `Send` bounds, and Tier-1 isolation."""

from std.os import remove
from std.os.path import exists
from std.subprocess import run
from std.testing import TestSuite, assert_true


def _cleanup_file(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _run_compile_fail(
    fixture_path: String,
    out_bin: String,
    required_substr_a: String,
    required_substr_b: String,
) raises:
    var marker = "__PERNO_HTTP_CF_EXIT__:"
    var cmd = String(
        t"mojo build -I . {fixture_path} -o {out_bin} 2>&1; echo \"{marker}$?\""
    )
    var output: String
    try:
        output = run(cmd)
    finally:
        _cleanup_file(out_bin)

    var parts = output.split(marker)
    assert_true(
        len(parts) >= 2,
        String(t"missing exit marker for {fixture_path}; output:\n{output}"),
    )
    var code_str = String(parts[len(parts) - 1]).strip()
    assert_true(
        code_str != "0",
        String(
            t"expected non-zero exit code for compile-fail fixture"
            t" {fixture_path}, got 0; output:\n{output}"
        ),
    )
    assert_true(
        not exists(out_bin),
        String(
            t"compile-fail fixture {fixture_path} unexpectedly produced binary"
        ),
    )
    assert_true(
        required_substr_a in output and required_substr_b in output,
        String(
            t"fixture {fixture_path} failed for unexpected reason.\nExpected"
            t" substrings: '{required_substr_a}' and"
            t" '{required_substr_b}'\nActual compiler output:\n{output}"
        ),
    )


def test_fail_drop_closing_http_connection() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_closing_http_connection.mojo",
        "/tmp/perno_http_cf_drop_closing_http_connection",
        "abandoned without being explicitly destroyed",
        "ClosingHttpConnection",
    )


def test_fail_drop_closing_upgraded_io() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_closing_upgraded_io.mojo",
        "/tmp/perno_http_cf_drop_closing_upgraded_io",
        "abandoned without being explicitly destroyed",
        "ClosingUpgradedIo",
    )


def test_fail_drop_closing_client() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_closing_client.mojo",
        "/tmp/perno_http_cf_drop_closing_client",
        "abandoned without being explicitly destroyed",
        "ClosingClient",
    )


def test_fail_drop_closing_client_connection() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_closing_client_connection.mojo",
        "/tmp/perno_http_cf_drop_closing_client_connection",
        "abandoned without being explicitly destroyed",
        "ClosingClientConnection",
    )


def test_fail_drop_http_client() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_http_client.mojo",
        "/tmp/perno_http_cf_drop_http_client",
        "abandoned without being explicitly destroyed",
        "HttpClient",
    )


def test_fail_drop_client_connection() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_client_connection.mojo",
        "/tmp/perno_http_cf_drop_client_connection",
        "abandoned without being explicitly destroyed",
        "ClientConnection",
    )


def test_fail_drop_linear_body() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_linear_body.mojo",
        "/tmp/perno_http_cf_drop_linear_body",
        "abandoned without being explicitly destroyed",
        "LinearBody",
    )


def test_fail_raise_over_closing_client() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_raise_over_closing_client.mojo",
        "/tmp/perno_http_cf_raise_over_closing_client",
        "abandoned without being explicitly destroyed",
        "value was not consumed when an error is thrown",
    )


def test_fail_escape_client_handle() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_escape_client_handle.mojo",
        "/tmp/perno_http_cf_escape_client_handle",
        "use of uninitialized value",
        "g",
    )


def test_fail_extensions_non_send() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_extensions_non_send.mojo",
        "/tmp/perno_http_cf_extensions_non_send",
        "_NotSend",
        "Send",
    )


def test_fail_tier1_no_spi_leak() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_tier1_no_spi_leak.mojo",
        "/tmp/perno_http_cf_tier1_no_spi_leak",
        "H1Parser",
        "perno_http",
    )


def test_fail_copy_body_sender() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_copy_body_sender.mojo",
        "/tmp/perno_http_cf_copy_body_sender",
        "BodySender",
        "copy",
    )


def test_fail_cookie_jar_non_send() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_cookie_jar_non_send.mojo",
        "/tmp/perno_http_cf_cookie_jar_non_send",
        "CookieJar",
        "Send",
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
