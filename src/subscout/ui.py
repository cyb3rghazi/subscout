"""Tiny console helper: coloured status lines that play nicely with progress bars."""

from __future__ import annotations

import sys

from colorama import Fore, Style, init
from tqdm import tqdm

_quiet = False


def setup(no_color: bool = False, quiet: bool = False) -> None:
    global _quiet
    _quiet = quiet
    # Status output goes to stderr so stdout stays clean for piping results.
    init(autoreset=True, strip=True if (no_color or not sys.stderr.isatty()) else None)


def _emit(color: str, prefix: str, msg: str, *, always: bool = False) -> None:
    if _quiet and not always:
        return
    tqdm.write(f"{color}{prefix} {msg}{Style.RESET_ALL}", file=sys.stderr)


def info(msg: str) -> None:
    _emit(Fore.CYAN, "[*]", msg)


def found(msg: str) -> None:
    _emit(Fore.GREEN, "[+]", msg, always=True)


def miss(msg: str) -> None:
    _emit(Fore.RED, "[-]", msg)


def warn(msg: str) -> None:
    _emit(Fore.YELLOW, "[!]", msg, always=True)


def error(msg: str) -> None:
    _emit(Fore.RED, "[!]", msg, always=True)


def done(msg: str) -> None:
    _emit(Fore.GREEN, "[✔]", msg)


def banner() -> None:
    if _quiet:
        return
    from pyfiglet import Figlet

    from subscout import __version__

    print(Fore.MAGENTA + Figlet(font="slant").renderText("subscout") + Style.RESET_ALL, end="", file=sys.stderr)
    print(Fore.CYAN + f"subscout v{__version__} - subdomain recon pipeline\n" + Style.RESET_ALL, file=sys.stderr)
