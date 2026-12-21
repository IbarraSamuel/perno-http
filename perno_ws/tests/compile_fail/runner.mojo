"""Compile-fail verification runner for `perno_ws` linear closing guards and Tier-1 isolation."""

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
    var marker = "__PERNO_WS_CF_EXIT__:"
    var cmd = String(
        t"mojo build -I . -I ../perno_compress -I .. {fixture_path} -o"
        t" {out_bin} 2>&1; echo \"{marker}$?\""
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


def test_fail_drop_closing_websocket() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_closing_websocket.mojo",
        "/tmp/perno_ws_cf_drop_closing_websocket",
        "abandoned without being explicitly destroyed",
        "ClosingWebSocket",
    )


def test_fail_drop_closing_ws_read_half() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_closing_ws_read_half.mojo",
        "/tmp/perno_ws_cf_drop_closing_ws_read_half",
        "abandoned without being explicitly destroyed",
        "ClosingWsReadHalf",
    )


def test_fail_drop_closing_ws_write_half() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_drop_closing_ws_write_half.mojo",
        "/tmp/perno_ws_cf_drop_closing_ws_write_half",
        "abandoned without being explicitly destroyed",
        "ClosingWsWriteHalf",
    )


def test_fail_raise_over_closing_websocket() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_raise_over_closing_websocket.mojo",
        "/tmp/perno_ws_cf_raise_over_closing_websocket",
        "abandoned without being explicitly destroyed",
        "value was not consumed when an error is thrown",
    )


def test_fail_escape_websocket_handle() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_escape_websocket_handle.mojo",
        "/tmp/perno_ws_cf_escape_websocket_handle",
        "use of uninitialized value",
        "g",
    )


def test_fail_tier1_no_spi_leak() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_tier1_no_spi_leak.mojo",
        "/tmp/perno_ws_cf_tier1_no_spi_leak",
        "WsFrameCodec",
        "perno_ws",
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
