"""Welcome screen shown by a bare `vulnix`: the logo, current status and every command."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from vulnix import __version__

# A shield (protection) with a scan line across it (inspection) next to the wordmark.
SHIELD = [
    "  ▄▄██████████▄▄  ",
    " ███▀▀▀▀▀▀▀▀▀▀███ ",
    " ██  ╲      ╱  ██ ",
    " ██━━━╲━━━━╱━━━██ ",
    " ██    ╲  ╱    ██ ",
    "  ██    ╲╱    ██  ",
    "   ▀██▄    ▄██▀   ",
    "     ▀▀████▀▀     ",
]
WORDMARK = [
    "",
    "██╗   ██╗██╗   ██╗██╗     ███╗   ██╗██╗██╗  ██╗",
    "██║   ██║██║   ██║██║     ████╗  ██║██║╚██╗██╔╝",
    "██║   ██║██║   ██║██║     ██╔██╗ ██║██║ ╚███╔╝ ",
    "╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██║ ██╔██╗ ",
    " ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║██║██╔╝ ██╗",
    "  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═╝",
    "",
]
GRADIENT = ["#93c5fd", "#60a5fa", "#60a5fa", "#3b82f6", "#3b82f6", "#2563eb", "#2563eb", "#1d4ed8"]
SCAN_LINE = 3  # the row of the shield drawn as the scanner beam
TAGLINE = "Local-first security scanner  ·  code, dependencies, secrets, infrastructure, live sites"

COMMANDS: list[tuple[str, list[tuple[str, str]]]] = [
    ("Scan", [
        ("vulnix scan all", "everything in this project"),
        ("vulnix scan dependencies", "vulnerable packages"),
        ("vulnix scan code", "source code"),
        ("vulnix scan secrets", "hard-coded credentials"),
        ("vulnix scan infra", "Docker, Kubernetes, Terraform"),
        ("vulnix scan live <url>", "a running site you may test"),
        ("vulnix scan server --config <dir>", "NGINX / Apache configuration"),
        ("vulnix report", "HTML report of the latest scan"),
    ]),
    ("AI brain", [
        ("vulnix analyze", "understand the project, show the plan"),
        ("vulnix scan all --ai", "AI-directed scan"),
        ("vulnix ask \"<question>\"", "ask about the results"),
        ("vulnix status", "workflow state and audit trail"),
        ("vulnix mode [ai|classic]", "switch between AI and classic"),
        ("vulnix key set|status|remove", "Groq API key"),
    ]),
    ("Intelligence & setup", [
        ("vulnix intel update", "refresh vulnerability data"),
        ("vulnix intel status", "sources and freshness"),
        ("vulnix intel cve <id>", "everything about one CVE"),
        ("vulnix init", "set up this project"),
        ("vulnix doctor", "check the installation"),
        ("vulnix <command> --help", "options of any command"),
    ]),
]


def logo(width: int) -> Text:
    """The coloured logo; a compact wordmark when the terminal is too narrow for the full one."""
    text = Text()
    if width < len(SHIELD[0]) + len(WORDMARK[1]) + 4:
        text.append("◢◣ ", style=f"bold {GRADIENT[0]}")
        text.append("VULNIX", style=f"bold {GRADIENT[4]}")
        return text
    for row, (shield, word) in enumerate(zip(SHIELD, WORDMARK, strict=True)):
        colour = GRADIENT[row]
        text.append(shield, style=f"bold {'#ef4444' if row == SCAN_LINE else colour}")
        text.append("  ")
        text.append(word, style=f"bold {colour}")
        if row < len(SHIELD) - 1:
            text.append("\n")
    return text


def status_line(mode: str, key_source: str | None, intel_ready: bool | None) -> Text:
    line = Text()
    line.append(f"v{__version__}", style="dim")
    line.append("   mode ", style="dim")
    line.append(mode, style="bold #60a5fa")
    line.append("   Groq key ", style="dim")
    line.append("ready" if key_source else "not set", style="green" if key_source else "yellow")
    if intel_ready is not None:
        line.append("   intelligence ", style="dim")
        line.append("synced" if intel_ready else "run `vulnix intel update`", style="green" if intel_ready else "yellow")
    return line


def commands_table() -> Group:
    def block(title: str, rows: list[tuple[str, str]]) -> Table:
        t = Table(title=title, title_style="bold", title_justify="left", show_header=False, box=None, padding=(0, 2, 0, 0), expand=False)
        t.add_column(no_wrap=True)
        t.add_column()
        for command, meaning in rows:  # Text objects: brackets such as [ai|classic] must not be read as markup
            t.add_row(Text(command, style="#60a5fa"), Text(meaning, style="dim"))
        return t

    spaced: list[Table | Text] = []
    for title, rows in COMMANDS:
        spaced += [block(title, rows), Text("")]
    return Group(*spaced[:-1])


def show_banner(console: Console, *, mode: str, key_source: str | None, intel_ready: bool | None) -> None:
    width = console.size.width
    console.print()
    console.print(logo(width))
    console.print(Text(TAGLINE, style="dim") if width >= len(TAGLINE) else Text("Local-first security scanner", style="dim"))
    console.print(status_line(mode, key_source, intel_ready))
    console.print()
    console.print(Panel(commands_table(), title="Commands", title_align="left", border_style="#1e3a8a", padding=(1, 2), expand=False))
    console.print(Text("Only scan systems you are authorized to test.", style="dim italic"))
