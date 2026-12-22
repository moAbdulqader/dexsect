import json
from pathlib import Path
from typing import Any, Dict, List

from .platform_utils import get_config_dir


BUILTIN_LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"
USER_LOCALES_DIR = get_config_dir() / "locales"


def get_user_locales_dir() -> Path:
    return get_config_dir() / "locales"


def available_locales() -> List[str]:
    found = set()
    for d in (BUILTIN_LOCALES_DIR, get_user_locales_dir()):
        if d.is_dir():
            for p in d.glob("*.json"):
                found.add(p.stem.lower())
    return sorted(found) or ["en"]


def load_locale(lang: str = "en") -> Dict[str, Any]:
    lang_clean = (lang or "en").strip().lower()
    en_data = json.loads((BUILTIN_LOCALES_DIR / "en.json").read_text(encoding="utf-8"))
    if lang_clean == "en":
        return en_data

    for d in (get_user_locales_dir(), BUILTIN_LOCALES_DIR):
        cand = d / f"{lang_clean}.json"
        if cand.is_file():
            try:
                custom = json.loads(cand.read_text(encoding="utf-8"))
                if not isinstance(custom, dict):
                    continue
                merged = dict(en_data)
                merged["lang"] = custom.get("lang", lang_clean)
                merged["dir"] = custom.get("dir", en_data.get("dir", "ltr"))
                merged["name"] = custom.get("name", lang_clean)
                for sec in ("ui", "kpis", "sections", "md", "domains", "diff"):
                    sec_val = custom.get(sec, {})
                    if isinstance(sec_val, dict):
                        merged[sec] = {**en_data.get(sec, {}), **sec_val}
                return merged
            except Exception:
                pass
    return en_data
