import subprocess
import bashlex


terminal_whitelist = {
    'uptime', 'sw_vers', 'sysctl', 'df',
    'vm_stat', 'memory_pressure', 'top', 'ps', 'iostat', 'netstat',
    'pmset', 'diskutil', 'system_profiler', 'fdesutil', 'softwareupdate',
    'log', 'find', 'last',
    'grep', 'head', 'tail', 'awk', 'echo', 'wc',
}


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

    # Using a shell pipe to filter results
    result = subprocess.run(
        query, 
        shell=True, 
        capture_output=True, 
        text=True
    )

    return result.stdout
