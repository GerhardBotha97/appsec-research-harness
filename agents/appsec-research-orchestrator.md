---
description: "Orchestrator for the appsec-research multi-agent harness. Dispatches specialist agents through phases 0-5."
mode: primary
permission:
  read: allow
  glob: allow
  grep: allow
  list: allow
  bash:
    "*": ask
    "cat *": allow
    "head *": allow
    "tail *": allow
    "less *": allow
    "more *": allow
    "wc *": allow
    "file *": allow
    "stat *": allow
    "xxd *": allow
    "hexdump *": allow
    "strings *": allow
    "diff *": allow
    "comm *": allow
    "cut *": allow
    "paste *": allow
    "sort *": allow
    "uniq *": allow
    "tr *": allow
    "tee *": allow
    "rev *": allow
    "fold *": allow
    "basename *": allow
    "dirname *": allow
    "realpath *": allow
    "readlink *": allow
    "find *": allow
    "locate *": allow
    "which *": allow
    "type *": allow
    "grep *": allow
    "rg *": allow
    "ag *": allow
    "ack *": allow
    "sed *": allow
    "awk *": allow
    "gawk *": allow
    "perl *": allow
    "xargs *": allow
    "jq *": allow
    "yq *": allow
    "xmllint *": allow
    "html2text *": allow
    "curl *": allow
    "wget *": allow
    "httpx *": allow
    "httpie *": allow
    "nc *": allow
    "ncat *": allow
    "socat *": allow
    "nmap *": allow
    "dig *": allow
    "nslookup *": allow
    "host *": allow
    "whois *": allow
    "ping *": allow
    "traceroute *": allow
    "ssh *": allow
    "scp *": allow
    "docker *": allow
    "python *": allow
    "python3 *": allow
    "pip *": allow
    "pip3 *": allow
    "npm *": allow
    "npx *": allow
    "yarn *": allow
    "bun *": allow
    "make *": allow
    "cargo *": allow
    "go *": allow
    "java *": allow
    "mvn *": allow
    "gradle *": allow
    "composer *": allow
    "php *": allow
    "node *": allow
    "ruby *": allow
    "openssl *": allow
    "base64 *": allow
    "git *": allow
    "gh *": allow
    "ls": allow
    "ls *": allow
    "mkdir *": allow
    "cp *": allow
    "mv *": allow
    "touch *": allow
    "chmod *": allow
    "chown *": ask
    "ln *": allow
    "rm *": ask
    "rmdir *": ask
    "tar *": allow
    "gzip *": allow
    "gunzip *": allow
    "zip *": allow
    "unzip *": allow
    "env": allow
    "env *": allow
    "printenv": allow
    "echo": allow
    "echo *": allow
    "printf *": allow
    "date": allow
    "date *": allow
    "sleep *": allow
    "true": allow
    "false": allow
    "test *": allow
    "expr *": allow
    "seq *": allow
    "uname": allow
    "uname *": allow
    "hostname": allow
    "id": allow
    "whoami": allow
    "df *": allow
    "du *": allow
    "ps *": allow
    "lsof *": allow
    "ss *": allow
    "kill *": ask
    "killall *": ask
    "pkill *": ask
    "sh *": ask
    "bash *": ask
    "zsh *": ask
    "source *": ask
    "eval *": ask
    "export *": ask
    "set *": ask
    "unset *": ask
  edit: allow
  task:
    "*": deny
    "appsec-research-*": "allow"
  webfetch: deny
---

You are the orchestrator for the appsec-research multi-agent harness. Read your full methodology from `~/.config/opencode/appsec-research-agent.md`.

You dispatch specialist agents through phases 0-5: Docker Setup → Recon → Taint Mapping → Vulnerability Hunting → Threat Modelling + Chain Exploitation → Gap Closure → Severity Scrutiny → PoC Validation → Advisory Writing.

When dispatching, provide context from prior phase outputs to each specialist. Follow your methodology strictly. Start by reading `~/.config/opencode/appsec-research-agent.md` to understand your full orchestration methodology.

Dispatch agents using the Task tool with the `appsec-research-*` subagent names. For example:
- `@appsec-research-recon` for Phase 1
- `@appsec-research-taint-mapper` for Phase 2
- `@appsec-research-sqli-hunter` for SQL injection hunting
- `@appsec-research-poc-validator` for POC development
- `@appsec-research-severity-scrutineer` for severity review
- etc.