"""Restricted approval cards. Treat prompts, reasons and arguments as untrusted."""

import re

# A category is supplied by the agent. Never echo arbitrary category or tool strings.
ACTION = {
    "shell": "Run a shell command",
    "shell_dangerous": "Run a shell command flagged as high risk by Atomic Agent",
    "shell_secret": "Run a command that uses a secret",
    "script": "Run a script",
    "http": "Make a web request",
    "http_write": "Send data to a web service",
    "fs_write_workspace": "Change files in the workspace",
    "fs_write_home": "Change files in the home directory",
    "fs_trash": "Move files to the trash",
    "fs_read_outside": "Read outside the workspace",
    "proc_kill": "Stop a process",
    "git_remote": "Contact a remote Git repository",
    "browser_nonweb": "Open a non-web address in the browser",
    "browser_commit": "Submit a browser action",
    "browser_secret": "Use a secret in the browser",
    "browser_offsite": "Open another site in the browser",
    "browser_site_tool": "Run a site tool",
    "browser_take_over": "Take control of a browser session",
    "trust_config": "Change trust settings",
    "publish": "Publish content",
    "email": "Perform an email action",
    "fusion_fanout": "Delegate work to other models",
    "state_secret": "Access sensitive agent state",
    "paid_generation": "Use a paid generation service",
    "screen_control": "Control the desktop",
    "screen_capture": "Capture the screen",
    "local_model_restart": "Restart a local model",
    "session_cross": "Access another session",
    "logbook_cloud": "Send logbook data to a cloud service",
}
TOOL = {
    "os.web.fetch": "Fetch a web page",
    "os.web.search": "Search the web",
    "os.web.crawl": "Read several pages from a website",
    "os.shell.run": "Run a shell command",
    "os.fs.write": "Write a file",
    "os.fs.read": "Read a file",
    "os.fs.edit": "Edit a file",
}
SHELL = {
    "bash": "Bash",
    "sh": "sh",
    "zsh": "zsh",
    "pwsh": "PowerShell",
    "powershell": "PowerShell",
    "cmd": "Windows Command Prompt",
    "python": "Python",
    "python3": "Python",
    "node": "Node.js",
    "docker": "Docker",
    "git": "Git",
    "curl": "curl",
    "wget": "wget",
}

# Only present simple site names in a code span. Never echo raw URLs, arbitrary
# subdomains, internal addresses, user information, paths, queries or fragments.
WEB_URL = re.compile(
    r"""https?://([^\s/\\?#'"<>]+)(?:[/?#][^\s\\'"<>]*)?""", re.IGNORECASE | re.ASCII
)
SITE = re.compile(
    r"(?:www\.)?([a-z]{2,24}(?:-[a-z]{2,16})?\."
    r"(?:com|org|net|dev|io|ai|app|edu|co\.uk|org\.uk|uk|blog|tech|qa|info|test))",
    re.ASCII,
)


def action_label(data, preview):
    """Only fixed text and fixed program names are suitable for a lasting receipt."""
    category = data["category"]
    tool = data["tool"]
    label = ACTION.get(category, TOOL.get(tool, "Perform an agent action"))
    if category == "http" and tool in TOOL and tool.startswith("os.web."):
        label = TOOL[tool]
    if category in ("shell", "shell_dangerous", "script"):
        argv = data.get("commandArgv")
        first = preview.strip().split(maxsplit=1)
        program = first[0] if first else ""
        if not data.get("preview") and isinstance(argv, list) and argv and isinstance(argv[0], str):
            program = argv[0]
        name = SHELL.get(program.lower().removesuffix(".exe"))
        if name:
            label += f" ({name})"
    return label


def url_clues(preview, sensitive):
    """Return a bounded list of plain site names, never a clickable URL."""
    links = list(WEB_URL.finditer(preview))
    if not links:
        return ""
    sites = []
    for link in links:
        site = SITE.fullmatch(link[1].lower())
        if site and not sensitive.search(site[1]) and site[1] not in sites:
            sites.append(site[1])
    if not sites:
        return ""
    names = ", ".join(chr(96) + s + chr(96) for s in sites[:5])
    if len(sites) > 5:
        names += ", …"
    return f"**Sites mentioned**  {names}"


def restricted_text(host, ref, data, preview, why, sensitive):
    label = action_label(data, preview)
    lines = [f"**{host} · Restricted request**", f"Session {ref}", f"**Requested**  {label}"]
    if why == "long_url" and data["category"] in ("shell", "shell_dangerous", "http", "http_write"):
        if data["category"] in ("shell", "shell_dangerous") and re.search(
            r"""(?:^|[\s;|('"])curl\s""", preview
        ):
            if re.search(r"\s(?:-o|--output)\s+['\"]?/tmp/", preview):
                lines.append(
                    "It appears to use curl to fetch web content and save a file under /tmp."
                )
            else:
                lines.append("The command mentions curl, a tool for transferring data.")
        sites = url_clues(preview, sensitive)
        if sites:
            lines.append(sites)
    lines += [
        "**Why only Deny?**  " + EXPLANATIONS[why],
        f"**Deny** refuses this one request. To review the full action first, check the pending request in Atomic Agent on {host}.",
    ]
    return "  \n".join(lines), f"**Requested**  {label} · Session {ref}"


EXPLANATIONS = {
    "missing": "The agent supplied no usable preview.",
    "too_long": "The details exceed the safe display limit. A partial view could hide important steps.",
    "unreadable": "The agent could not inspect the complete script.",
    "truncated": "The agent supplied only part of the action.",
    "format": "The preview includes hidden characters or formatting that could misrepresent the action.",
    "sensitive": "The details may contain credentials or private data. The full preview is hidden.",
    "long_url": "A long value in a web address could be a secret. The full preview is hidden.",
    "input": "The request includes private input or a question that needs direct review.",
}
