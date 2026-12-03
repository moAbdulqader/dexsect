import os
import sys


# Official DexSect Brand Palette (derived from project cover banner)
BRAND_PALETTE = {
    "bg_void": "#111015",
    "bg_sidebar": "#15131B",
    "bg_card": "#1B1823",
    "bg_card_alt": "#231F2D",
    "border": "#33293A",
    "dex_orange": "#FF8C24",
    "dex_amber": "#FFA94D",
    "sect_cream": "#F5EFE6",
    "shield_crimson": "#B83B5E",
    "text_muted": "#A39AA8",
    "status_ok": "#34D399",
    "status_warn": "#FBBF24",
    "status_err": "#F87171",
}


def supports_truecolor() -> bool:
    ct = os.environ.get("COLORTERM", "").lower()
    term = os.environ.get("TERM", "").lower()
    return ("truecolor" in ct or "24bit" in ct or "xterm-256color" in term or "WT_SESSION" in os.environ)


class BrandColors:
    """DexSect Official Terminal Colors (24-bit Truecolor with 16-color fallback)."""

    def __init__(self, enabled: bool = True) -> None:
        if not enabled:
            for attr in (
                "RESET", "BOLD", "DIM", "ORANGE", "CREAM", "CRIMSON",
                "MUTED", "OK", "WARN", "ERR", "INFO", "ACTIVE_BG",
            ):
                setattr(self, attr, "")
            return

        self.RESET = "\033[0m"
        self.BOLD = "\033[1m"
        self.DIM = "\033[2m"

        if supports_truecolor():
            self.ORANGE = "\033[38;2;255;140;36m"   # #FF8C24 (Dex)
            self.CREAM = "\033[38;2;245;239;230m"   # #F5EFE6 (Sect)
            self.CRIMSON = "\033[38;2;184;59;94m"   # #B83B5E (Shield Circuit)
            self.MUTED = "\033[38;2;148;138;154m"   # #948A9A
            self.OK = "\033[38;2;52;211;153m"       # #34D399
            self.WARN = "\033[38;2;251;191;36m"     # #FBBF24
            self.ERR = "\033[38;2;248;113;113m"     # #F87171
            self.INFO = "\033[38;2;255;169;77m"     # #FFA94D
            self.ACTIVE_BG = "\033[48;2;42;31;45m"
        else:
            self.ORANGE = "\033[93m"
            self.CREAM = "\033[97m"
            self.CRIMSON = "\033[35m"
            self.MUTED = "\033[90m"
            self.OK = "\033[92m"
            self.WARN = "\033[33m"
            self.ERR = "\033[91m"
            self.INFO = "\033[93m"
            self.ACTIVE_BG = ""
