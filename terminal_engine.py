import subprocess
import bashlex
import re


# Hardening (CWE-288 / CWE-78-adjacent): the allowlist previously validated only
# command *names*, then executed the raw query with shell=True. Whitelisted read
# primitives could still exfiltrate arbitrary host files (e.g. `grep root /etc/shadow`,
# `head ~/.ssh/id_rsa`). We now (a) reject sensitive-path arguments and (b) reject
# redirection that writes/exfils outside the intended scope.
terminal_whitelist = {
    'uptime', 'sw_vers', 'sysctl', 'df',
    'vm_stat', 'memory_pressure', 'top', 'ps', 'iostat', 'netstat',
    'pmset', 'diskutil', 'system_profiler', 'fdesutil', 'softwareupdate',
    'log', 'find', 'last',
    'grep', 'head', 'tail', 'awk', 'echo', 'wc',
}

READ_COMMANDS = {'grep', 'head', 'tail', 'awk', 'wc', 'find', 'log', 'sysctl', 'last'}
SENSITIVE_PATHS = (
    '/etc/shadow', '/etc/passwd', '/etc/sudoers', '/etc/ssh/',
    '/root/', '/.ssh/', '/.env', '/.dockerenv', '/proc/',
    'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', '.pem', 'credentials',
    '.aws/', 'secrets', '.pgpass',
)


def _has_sensitive_path(args):
    """True if any argument token looks like access to a sensitive host file."""
    for arg in args:
        low = arg.lower()
        if any(s in low for s in SENSITIVE_PATHS):
            return True
    return False


def _collect_words(node, words):
    """Collect the word tokens under a bashlex node (args for a command)."""
    if not hasattr(node, 'kind'):
        return
    if node.kind == 'word':
        words.append(node.word)
    for attr in ('parts', 'list'):
        for child in getattr(node, attr, None) or []:
            _collect_words(child, words)
    for attr in ('command', 'body'):
        child = getattr(node, attr, None)
        if child is not None:
            _collect_words(child, words)


def get_command(node) -> set:
    if not hasattr(node, 'kind'):
        return set()

    commands = set()

    if node.kind == 'command':
        for part in node.parts:
            if part.kind == 'word':
                commands.add(part.word)
                break
            if part.kind == 'assignment':
                continue

    for attr in ('parts', 'list', 'redirects'):
        for child in getattr(node, attr, None) or []:
            commands |= get_command(child)

    for attr in ('command', 'body'):
        child = getattr(node, attr, None)
        if child is not None:
            commands |= get_command(child)

    return commands


def terminal_call(query: str) -> list:
    chunks = bashlex.parse(query)
    commands = set()
    for chunk in chunks:
        commands = commands | get_command(chunk)

    if commands.issubset(terminal_whitelist) is False:
        return {'code': -1, 'msg': f'whitelist terminal commands are: {terminal_whitelist}'}

    # Security hardening:
    # 1. If a whitelisted READ command is used with a sensitive-path argument, block it.
    # 2. Reject redirection operators that write/exfil outside scope ('>', '>>', '<' to sensitive).
    if commands.intersection(READ_COMMANDS):
        for chunk in chunks:
            words = []
            _collect_words(chunk, words)
            if _has_sensitive_path(words):
                return {'code': -1, 'msg': 'blocked: disallowed file access in command arguments'}

    for chunk in chunks:
        stack = [chunk]
        while stack:
            cur = stack.pop()
            for attr in ('parts', 'list'):
                for child in getattr(cur, attr, None) or []:
                    stack.append(child)
            for redir in getattr(cur, 'redirects', None) or []:
                rtype = getattr(redir, 'type', '')
                if rtype in ('>', '>>', '<'):
                    out_words = []
                    _collect_words(redir, out_words)
                    if _has_sensitive_path(out_words):
                        return {'code': -1, 'msg': 'blocked: disallowed redirection target'}

    # Using a shell pipe to filter results
    result = subprocess.run(
        query,
        shell=True,
        capture_output=True,
        text=True
    )

    return result.stdout
