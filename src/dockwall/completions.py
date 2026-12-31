"""Shell completions, generated from one command/flag table.

`dockwall completions bash|zsh|fish` prints the script; the table
below is the single source so the three shells cannot drift apart.
"""

COMMANDS = {
    "scan": ["--json", "--sarif", "--html", "--quiet", "--no-color",
             "--allowlist", "--config"],
    "check": ["--json", "--sarif", "--html", "--quiet", "--no-color",
              "--allowlist", "--config"],
    "fix": ["--apply", "--yes", "--all", "--include-web",
            "--include-ssh", "--scan", "--allowlist", "--config"],
    "guard": ["--allow", "--port", "--ipv6", "--apply", "--yes",
              "--undo", "--include-web", "--include-ssh", "--state",
              "--allowlist", "--config"],
    "watch": ["--interval", "--webhook", "--once", "--state",
              "--allowlist", "--config"],
    "explain": [],
    "completions": [],
}

DESCRIPTIONS = {
    "scan": "scan this host (default)",
    "check": "static preflight of compose files (no daemon)",
    "fix": "dry-run diff binding sensitive ports to 127.0.0.1",
    "guard": "DOCKER-USER allowlist generator (dry-run default)",
    "watch": "alert only on NEW critical/high exposure",
    "explain": "explain a rule, e.g. DW-003",
    "completions": "print shell completion script",
}

RULE_IDS = ["DW-%03d" % n for n in range(1, 15)]


def _bash():
    lines = [
        "# dockwall bash completion — eval \"$(dockwall completions bash)\"",
        "_dockwall() {",
        "    local cur prev cmd",
        "    cur=\"${COMP_WORDS[COMP_CWORD]}\"",
        "    cmd=\"${COMP_WORDS[1]}\"",
        "    if [ \"$COMP_CWORD\" -eq 1 ]; then",
        "        COMPREPLY=( $(compgen -W \"%s --version --help\" "
        "-- \"$cur\") )" % " ".join(COMMANDS),
        "        return",
        "    fi",
        "    case \"$cmd\" in",
    ]
    for name, flags in COMMANDS.items():
        words = " ".join(flags)
        if name == "explain":
            words = " ".join(RULE_IDS)
        elif name == "completions":
            words = "bash zsh fish"
        lines.append(
            "        %s) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ) ;;"
            % (name, words))
    lines += [
        "        *) COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") ) ;;"
        % " ".join(COMMANDS["scan"]),
        "    esac",
        "}",
        "complete -F _dockwall dockwall",
        "",
    ]
    return "\n".join(lines)


def _zsh():
    lines = [
        "#compdef dockwall",
        "# dockwall zsh completion — dockwall completions zsh > "
        "\"${fpath[1]}/_dockwall\"",
        "_dockwall() {",
        "    local -a commands",
        "    commands=(",
    ]
    for name, desc in DESCRIPTIONS.items():
        lines.append("        '%s:%s'" % (name, desc))
    lines += [
        "    )",
        "    if (( CURRENT == 2 )); then",
        "        _describe 'command' commands",
        "        return",
        "    fi",
        "    case $words[2] in",
    ]
    for name, flags in COMMANDS.items():
        if name == "explain":
            args = " ".join("'%s'" % rule for rule in RULE_IDS)
            lines.append("        explain) _arguments %s ;;" % args)
        elif name == "completions":
            lines.append("        completions) _arguments "
                         "'1:shell:(bash zsh fish)' ;;")
        else:
            args = " ".join("'%s'" % flag for flag in flags)
            lines.append("        %s) _arguments %s ;;" % (name, args))
    lines += [
        "    esac",
        "}",
        "_dockwall \"$@\"",
        "",
    ]
    return "\n".join(lines)


def _fish():
    lines = [
        "# dockwall fish completion — dockwall completions fish | source",
    ]
    for name, desc in DESCRIPTIONS.items():
        lines.append(
            "complete -c dockwall -n '__fish_use_subcommand' -a %s "
            "-d '%s'" % (name, desc))
    for name, flags in COMMANDS.items():
        for flag in flags:
            lines.append(
                "complete -c dockwall -n '__fish_seen_subcommand_from "
                "%s' -l %s" % (name, flag.lstrip("-")))
    for rule in RULE_IDS:
        lines.append(
            "complete -c dockwall -n '__fish_seen_subcommand_from "
            "explain' -a %s" % rule)
    for shell in ("bash", "zsh", "fish"):
        lines.append(
            "complete -c dockwall -n '__fish_seen_subcommand_from "
            "completions' -a %s" % shell)
    lines.append("")
    return "\n".join(lines)


def render_completions(shell):
    if shell == "bash":
        return _bash()
    if shell == "zsh":
        return _zsh()
    if shell == "fish":
        return _fish()
    raise ValueError("unknown shell %r (bash, zsh or fish)" % shell)
