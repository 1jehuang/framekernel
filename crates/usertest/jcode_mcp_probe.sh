# Fixed transcript for the exec-worker bash tool, not its native MCP registry.
set -eu
init='{"jsonrpc":"2.0","id":17,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}'
ready='{"jsonrpc":"2.0","method":"notifications/initialized"}'
call='{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"echo","arguments":{"text":"guest-peer"}}}'
hello='{"jsonrpc":"2.0","id":17,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}'
result='{"jsonrpc":"2.0","id":23,"result":{"content":[{"type":"text","text":"guest-peer"}]}}'
# The restored worker supplies its freshly edited challenge. Keep the
# no-argument transcript for the standalone worker smoke test.
if (( $# )); then
    [[ $1 =~ ^edited-[0-9]+$ ]] || exit 5
    call=${call/guest-peer/$1}
    result=${result/guest-peer/$1}
fi
expect() { local line; IFS= read -r line && [[ $line == "$1" ]]; }
coproc MCP {
    expect "$init" && printf '%s\n' "$hello" && expect "$ready" && expect "$call" && printf '%s\n' "$result" || exit 2
    if IFS= read -r extra; then exit 3; fi
}
pid=$MCP_PID
# Preserve descriptors past coproc exit, and close the original writer for EOF.
exec {recv}<&"${MCP[0]}" {send}>&"${MCP[1]}"
orig=${MCP[1]}; exec {orig}>&-
printf '%s\n' "$init" >&$send
expect "$hello" <&$recv
printf '%s\n' "$ready" "$call" >&$send
expect "$result" <&$recv
exec {send}>&-
if IFS= read -r extra <&$recv; then exit 4; fi
wait "$pid"
printf '%s\n' mcp-stdio-exchange-ok
if (( $# )); then printf '%s\n' "$result"; fi
