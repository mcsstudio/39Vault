"""
39Vault - Local-First Password, API, Passkey, TOTP & SSH Key Manager (Tkinter)
Encryption: AES-256-GCM + PBKDF2-HMAC-SHA256 (600,000 iterations)
Backward compatible with legacy .vault & KetKhoa envelopes (auto-migrated to .evault on save).
Uses native Tkinter + cryptography for a lightweight RAM footprint (~25-35 MB).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import tempfile
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

APP_NAME = "39Vault"
LEGACY_APP_NAMES = ("KetKhoa",)
SUPPORTED_APPS = (APP_NAME,) + LEGACY_APP_NAMES

PBKDF2_ITERATIONS = 600_000
MIN_PBKDF2_ITERATIONS = 100_000
EOTP_ITERATIONS = 150_000
MIN_EOTP_ITERATIONS = 50_000
DEFAULT_VAULT_FILE = os.path.join(os.path.expanduser("~"), "39Vault.evault")
UI_CONFIG_FILE = os.path.join(os.path.expanduser("~"), ".39vault_ui.json")

THEMES: Dict[str, Dict[str, str]] = {
    "light": {
        "bg": "#F1F5F9",
        "surface": "#FFFFFF",
        "card": "#FFFFFF",
        "subtle": "#E2E8F0",
        "filter_bg": "#E8EEF4",
        "input_bg": "#FFFFFF",
        "input_fg": "#0F172A",
        "field_bg": "#F8FAFC",
        "fg": "#0F172A",
        "muted": "#64748B",
        "border": "#CBD5E1",
        "accent": "#0F766E",
        "accent_fg": "#FFFFFF",
        "accent_soft": "#CCFBF1",
        "accent_text": "#0F766E",
        "totp_bg": "#F0FDFA",
        "select_bg": "#CCFBF1",
        "select_fg": "#0F172A",
        "status_bg": "#E2E8F0",
        "status_fg": "#334155",
        "danger_bg": "#FEE2E2",
        "danger_fg": "#B91C1C",
        "err_fg": "#DC2626",
    },
    "dark": {
        "bg": "#0B0F14",
        "surface": "#161B22",
        "card": "#131820",
        "subtle": "#212936",
        "filter_bg": "#11161D",
        "input_bg": "#0D1117",
        "input_fg": "#F1F5F9",
        "field_bg": "#0F141B",
        "fg": "#F1F5F9",
        "muted": "#94A3B8",
        "border": "#303A49",
        "accent": "#0F766E",
        "accent_fg": "#FFFFFF",
        "accent_soft": "#133B37",
        "accent_text": "#5EEAD4",
        "totp_bg": "#102826",
        "select_bg": "#14443F",
        "select_fg": "#F0FDFA",
        "status_bg": "#11161D",
        "status_fg": "#94A3B8",
        "danger_bg": "#3F1A1D",
        "danger_fg": "#FCA5A5",
        "err_fg": "#F87171",
    },
}


def get_theme(parent_or_cfg: Any) -> Dict[str, str]:
    if isinstance(parent_or_cfg, dict):
        return THEMES.get(str(parent_or_cfg.get("theme", "light")), THEMES["light"])
    ui_cfg = getattr(parent_or_cfg, "ui_config", None)
    if isinstance(ui_cfg, dict):
        return THEMES.get(str(ui_cfg.get("theme", "light")), THEMES["light"])
    return THEMES["light"]


def configure_ttk_theme(root: tk.Tk, theme: Dict[str, str]) -> None:
    """Style ttk widgets (Entry, Combobox, Scrollbar) so Dark Mode has zero stark white boxes."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(
        "TEntry",
        fieldbackground=theme["input_bg"],
        foreground=theme["input_fg"],
        background=theme["input_bg"],
        bordercolor=theme["border"],
        lightcolor=theme["border"],
        darkcolor=theme["border"],
        insertcolor=theme["fg"],
        padding=4,
    )
    style.map(
        "TEntry",
        fieldbackground=[("readonly", theme["subtle"]), ("disabled", theme["subtle"])],
        foreground=[("disabled", theme["muted"])],
        bordercolor=[("focus", theme["accent"])],
    )

    style.configure(
        "TCombobox",
        fieldbackground=theme["input_bg"],
        foreground=theme["input_fg"],
        background=theme["subtle"],
        bordercolor=theme["border"],
        lightcolor=theme["border"],
        darkcolor=theme["border"],
        arrowcolor=theme["fg"],
        padding=4,
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", theme["input_bg"])],
        foreground=[("readonly", theme["input_fg"])],
        background=[("readonly", theme["subtle"]), ("active", theme["border"])],
        bordercolor=[("focus", theme["accent"])],
    )

    style.configure(
        "Vertical.TScrollbar",
        background=theme["subtle"],
        troughcolor=theme["surface"],
        bordercolor=theme["surface"],
        arrowcolor=theme["muted"],
        gripcount=0,
    )
    style.map(
        "Vertical.TScrollbar",
        background=[("active", theme["border"])],
    )

    # Ensure ttk.Combobox dropdown popups match current theme
    root.option_add("*TCombobox*Listbox.background", theme["input_bg"])
    root.option_add("*TCombobox*Listbox.foreground", theme["input_fg"])
    root.option_add("*TCombobox*Listbox.selectBackground", theme["accent"])
    root.option_add("*TCombobox*Listbox.selectForeground", theme["accent_fg"])


def load_background_photo(path: str, width: int, height: int) -> Tuple[Optional[Any], Optional[str]]:
    """Load PNG/GIF natively, or JPG/WEBP if Pillow is installed."""
    if not path or not os.path.exists(path):
        return None, None
    ext = os.path.splitext(path)[1].lower()
    if ext in (".jpg", ".jpeg", ".webp", ".bmp"):
        try:
            from PIL import Image, ImageTk  # type: ignore
            img = Image.open(path).convert("RGB")
            if width > 100 and height > 100:
                # Cover-fit image cleanly
                iw, ih = img.size
                scale = max(width / max(iw, 1), height / max(ih, 1))
                nw, nh = max(1, int(iw * scale)), max(1, int(ih * scale))
                img = img.resize((nw, nh), Image.Resampling.LANCZOS)
                left = max(0, (nw - width) // 2)
                top = max(0, (nh - height) // 2)
                img = img.crop((left, top, left + width, top + height))
            return ImageTk.PhotoImage(img), None
        except ImportError:
            return None, "Để dùng ảnh JPG/WebP, hãy cài Pillow (pip install pillow) hoặc chọn tệp PNG/GIF."
        except Exception as exc:
            return None, f"Không thể mở ảnh nền: {exc}"
    try:
        return tk.PhotoImage(file=path), None
    except Exception as exc:
        return None, f"Không thể đọc ảnh nền: {exc}"


def load_ui_config() -> Dict[str, Any]:
    defaults: Dict[str, Any] = {
        "theme": "light",
        "modalBlur": True,
        "modalAlpha": 0.94,
        "backgroundImage": "",
    }
    try:
        if os.path.exists(UI_CONFIG_FILE):
            with open(UI_CONFIG_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                defaults.update(loaded)
    except Exception:
        pass
    if defaults.get("theme") not in THEMES:
        defaults["theme"] = "light"
    try:
        defaults["modalAlpha"] = max(0.75, min(1.0, float(defaults.get("modalAlpha", 0.94))))
    except (TypeError, ValueError):
        defaults["modalAlpha"] = 0.94
    return defaults


def save_ui_config(cfg: Dict[str, Any]) -> None:
    try:
        atomic_write_json(UI_CONFIG_FILE, cfg)
    except Exception:
        pass


def center_window(win: tk.Wm, width: int, height: int, parent: Optional[tk.Misc] = None) -> None:
    """Center a Tk/Toplevel window on screen (clamped so it never spawns in a corner)."""
    try:
        win.update_idletasks()
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        if parent is not None and parent.winfo_exists():
            px = parent.winfo_rootx()
            py = parent.winfo_rooty()
            pw = max(parent.winfo_width(), 1)
            ph = max(parent.winfo_height(), 1)
            if pw > 100 and ph > 100:
                x = px + (pw - width) // 2
                y = py + (ph - height) // 2
            else:
                x = (sw - width) // 2
                y = (sh - height) // 2
        else:
            x = (sw - width) // 2
            y = (sh - height) // 2
        x = max(16, min(x, max(16, sw - width - 16)))
        y = max(16, min(y, max(16, sh - height - 48)))
        win.geometry(f"{width}x{height}+{x}+{y}")
    except tk.TclError:
        win.geometry(f"{width}x{height}")


def apply_window_alpha(win: tk.Wm, enabled: bool, alpha: float = 0.94) -> None:
    try:
        val = max(0.75, min(1.0, float(alpha))) if enabled else 1.0
        win.attributes("-alpha", val)
    except tk.TclError:
        pass


_KEYBOARD_WALKS = (
    "qwerty",
    "asdfgh",
    "zxcvbn",
    "qazwsx",
    "1qaz2wsx",
    "123qwe",
    "qweasd",
    "poiuyt",
    "lkjhgf",
    "mnbvcx",
)

_COMMON_WEAK_WORDS = {
    "password",
    "matkhau",
    "admin",
    "iloveyou",
    "welcome",
    "letmein",
    "dragon",
    "monkey",
    "master",
    "secret",
    "passcode",
    "39vault",
    "ketkhoa",
    "qwerty",
    "abcxyz",
}


def validate_master_password(password: str) -> Optional[str]:
    """Reject easy/predictable master passwords (repeats, sequences, keyboard walks, common words)."""
    if not password:
        return "Vui lòng nhập mật khẩu chính."
    if len(password) < 8:
        return "Mật khẩu chính cần tối thiểu 8 ký tự."

    lower = password.lower()
    n = len(lower)

    # 1. Single repeated character or 4+ identical consecutive characters (e.g. 11111111, aaaa)
    if len(set(lower)) <= 1:
        return "Không được lặp lại cùng một ký tự (vd: 11111111, aaaaaaaa)."
    for i in range(n - 3):
        if lower[i] == lower[i + 1] == lower[i + 2] == lower[i + 3]:
            return "Không được lặp lại cùng một ký tự liên tiếp (vd: 1111, aaaa)."

    # 2. Periodic repeating chunks (e.g. 39393939, 12121212, 123123123, my393939!)
    for p in range(1, n // 2 + 1):
        if n % p == 0 and lower[:p] * (n // p) == lower:
            return "Không được lặp lại cụm số hoặc ký tự dễ đoán (vd: 39393939, 121212)."
    for p in range(2, 5):
        for i in range(0, n - p * 3 + 1):
            chunk = lower[i : i + p]
            if lower[i + p : i + p * 2] == chunk and lower[i + p * 2 : i + p * 3] == chunk:
                return "Không được lặp lại cụm số hoặc ký tự dễ đoán (vd: 39393939, 121212)."

    # 3. Ascending/descending numeric sequences >= 4 digits (e.g. 123456, 654321, 7890)
    for i in range(0, n - 3):
        seg = lower[i : i + 4]
        if seg.isascii() and seg.isdigit():
            d0, d1, d2, d3 = (ord(ch) - 48 for ch in seg)
            asc = (d1 - d0) % 10 == 1 and (d2 - d1) % 10 == 1 and (d3 - d2) % 10 == 1
            desc = (d0 - d1) % 10 == 1 and (d1 - d2) % 10 == 1 and (d2 - d3) % 10 == 1
            if asc or desc:
                return "Không được chứa dãy số tiến hoặc lùi liên tiếp (vd: 123456, 654321)."

    # 4. Ascending/descending alphabetic sequences >= 4 letters (e.g. abcd, dcba)
    for i in range(0, n - 3):
        seg = lower[i : i + 4]
        if seg.isascii() and seg.isalpha():
            c0, c1, c2, c3 = (ord(ch) for ch in seg)
            asc = c1 - c0 == 1 and c2 - c1 == 1 and c3 - c2 == 1
            desc = c0 - c1 == 1 and c1 - c2 == 1 and c2 - c3 == 1
            if asc or desc:
                return "Không được chứa dãy chữ cái tiến hoặc lùi liên tiếp (vd: abcd, dcba)."

    # 5. Common keyboard walks
    for walk in _KEYBOARD_WALKS:
        if walk in lower or walk[::-1] in lower:
            return "Không được dùng chuỗi phím dễ đoán trên bàn phím (vd: qwerty, asdfgh)."

    # 6. Common weak words (exact or letters-only after stripping digits/symbols)
    letters_only = "".join(ch for ch in lower if "a" <= ch <= "z")
    if lower in _COMMON_WEAK_WORDS or letters_only in _COMMON_WEAK_WORDS:
        return "Mật khẩu quá phổ biến hoặc dễ đoán. Hãy kết hợp nhiều từ, số và ký tự đặc biệt."

    return None

# Exact required order for Add/Edit dropdown and filter classification
CATEGORIES: Tuple[Tuple[str, str], ...] = (
    ("API", "api"),
    ("Passkey", "passkey"),
    ("TOTP", "totp"),
    ("Password", "password"),
    ("SSH key", "ssh"),
    ("other", "other"),
)
CATEGORY_LABEL_TO_KEY: Dict[str, str] = {label: key for label, key in CATEGORIES}
CATEGORY_KEY_TO_LABEL: Dict[str, str] = {key: label for label, key in CATEGORIES}
CATEGORY_BADGE: Dict[str, str] = {
    "api": "API",
    "passkey": "PASSKEY",
    "totp": "TOTP",
    "password": "PASSWORD",
    "ssh": "SSH KEY",
    "other": "OTHER",
}
VALID_CATEGORY_KEYS = tuple(key for _, key in CATEGORIES)


def normalize_category(raw: Optional[str]) -> str:
    value = (raw or "").strip().lower()
    if value in VALID_CATEGORY_KEYS:
        return value
    if value == "note":
        return "other"
    if value in ("ssh key", "ssh_key", "ssh-key"):
        return "ssh"
    return "other"


def normalize_seed(value: str, multiline: bool = False) -> str:
    if multiline:
        normalized = value.replace("\r\n", "\n").replace("\r", "\n")
        return normalized.strip("\n ")
    return " ".join(value.replace("\r", " ").replace("\n", " ").strip().split())


def normalize_base32(secret: str) -> str:
    cleaned = "".join(secret.upper().split()).replace("-", "").rstrip("=")
    return cleaned


def is_valid_base32(secret: str) -> bool:
    cleaned = normalize_base32(secret)
    if len(cleaned) < 8:
        return False
    alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    return all(ch in alphabet for ch in cleaned)


def parse_otpauth_uri(uri: str) -> Optional[Dict[str, Any]]:
    trimmed = uri.strip()
    if not trimmed.lower().startswith("otpauth://totp/"):
        return None
    try:
        parsed = urlparse(trimmed)
        params = parse_qs(parsed.query)
        secret_list = params.get("secret")
        if not secret_list:
            return None
        secret = normalize_base32(secret_list[0])
        if not is_valid_base32(secret):
            return None

        raw_label = unquote(parsed.path.lstrip("/"))
        label_issuer = ""
        account = raw_label
        if ":" in raw_label:
            label_issuer, account = raw_label.split(":", 1)
            label_issuer = label_issuer.strip()
            account = account.strip()

        issuer = (params.get("issuer", [label_issuer])[0] or label_issuer).strip()
        alg = params.get("algorithm", ["SHA1"])[0].upper().replace("-", "")
        if alg not in ("SHA1", "SHA256", "SHA512"):
            alg = "SHA1"
        digits_raw = int(params.get("digits", ["6"])[0])
        digits = 8 if digits_raw == 8 else 6
        period_raw = int(params.get("period", ["30"])[0])
        period = period_raw if 10 <= period_raw <= 120 else 30

        return {
            "secret": secret,
            "issuer": issuer,
            "account": account,
            "algorithm": alg,
            "digits": digits,
            "period": period,
        }
    except Exception:
        return None


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError(
            f"So vong lap PBKDF2 khong an toan ({iterations} < {MIN_PBKDF2_ITERATIONS})."
        )
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def is_valid_eotp_code(code: str) -> bool:
    return len(code) == 6 and code.isdigit()


def hash_eotp(code: str) -> Dict[str, Any]:
    if not is_valid_eotp_code(code):
        raise ValueError("Mã eOTP phải gồm đúng 6 chữ số (0-9).")
    salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=EOTP_ITERATIONS,
    )
    digest = kdf.derive(code.encode("utf-8"))
    return {
        "enabled": True,
        "salt": base64.b64encode(salt).decode("ascii"),
        "hash": base64.b64encode(digest).decode("ascii"),
        "iterations": EOTP_ITERATIONS,
    }


def verify_eotp(code: str, config: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(config, dict) or not config.get("enabled"):
        return False
    if not is_valid_eotp_code(code):
        return False
    try:
        iterations = int(config.get("iterations", 0))
        if iterations < MIN_EOTP_ITERATIONS:
            return False
        salt = base64.b64decode(config["salt"])
        expected = base64.b64decode(config["hash"])
        if len(salt) < 8 or len(expected) < 16:
            return False
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=len(expected),
            salt=salt,
            iterations=iterations,
        )
        candidate = kdf.derive(code.encode("utf-8"))
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


def encrypt_vault(payload: Dict[str, Any], password: str) -> Dict[str, Any]:
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    key = derive_key(password, salt, PBKDF2_ITERATIONS)
    aesgcm = AESGCM(key)
    plaintext = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ciphertext = aesgcm.encrypt(iv, plaintext, None)
    return {
        "app": APP_NAME,
        "format": "evault",
        "version": 1,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": PBKDF2_ITERATIONS,
        "cipher": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_vault(envelope: Dict[str, Any], password: str) -> Tuple[Dict[str, Any], Optional[str]]:
    if not isinstance(envelope, dict):
        raise ValueError("File .evault (hoặc .vault cũ) không hợp lệ.")
    app_tag = envelope.get("app")
    if app_tag not in SUPPORTED_APPS:
        raise ValueError("File không đúng định dạng .evault (39Vault) hoặc .vault (KetKhoa cũ).")
    if envelope.get("cipher") != "AES-256-GCM":
        raise ValueError("Thuat toan ma hoa khong duoc ho tro.")

    try:
        iterations = int(envelope.get("iterations", 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("Thong so iterations khong hop le.") from exc
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError(
            f"So vong lap PBKDF2 qua thap ({iterations} < {MIN_PBKDF2_ITERATIONS})."
        )

    salt = base64.b64decode(envelope["salt"])
    iv = base64.b64decode(envelope["iv"])
    ciphertext = base64.b64decode(envelope["ciphertext"])
    if len(salt) < 8 or len(iv) != 12 or len(ciphertext) < 16:
        raise ValueError("Du lieu ma hoa bi thieu hoac hong.")

    key = derive_key(password, salt, iterations)
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(iv, ciphertext, None)
    payload = json.loads(plaintext.decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        raise ValueError("Cau truc du lieu ben trong ket khong hop le.")

    migrated_from = app_tag if app_tag in LEGACY_APP_NAMES else None
    return payload, migrated_from


def atomic_write_json(target_path: str, data: Dict[str, Any]) -> None:
    target_dir = os.path.dirname(os.path.abspath(target_path)) or "."
    os.makedirs(target_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".39vault_", suffix=".tmp", dir=target_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            json.dump(data, tmp_file, ensure_ascii=False, indent=2)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def generate_totp(
    secret_b32: str,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> Tuple[str, int]:
    cleaned = normalize_base32(secret_b32)
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    key = base64.b32decode(cleaned + padding, casefold=True)
    safe_period = period if period and period > 0 else 30
    safe_digits = 8 if digits == 8 else 6
    now = int(time.time())
    counter = now // safe_period
    remaining = safe_period - (now % safe_period)
    msg = struct.pack(">Q", counter)
    digest_mod = {
        "SHA1": hashlib.sha1,
        "SHA256": hashlib.sha256,
        "SHA512": hashlib.sha512,
    }.get(algorithm.upper(), hashlib.sha1)
    h = hmac.new(key, msg, digest_mod).digest()
    offset = h[-1] & 0x0F
    code_int = struct.unpack(">I", h[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** safe_digits)).zfill(safe_digits), remaining


def get_primary_seed(item: Dict[str, Any]) -> str:
    """Return canonical seed/secret string for display or edit pre-fill."""
    if item.get("seedPhrase"):
        return str(item["seedPhrase"])
    cat = normalize_category(item.get("category"))
    if cat == "api":
        return str(item.get("apiKey", ""))
    if cat == "passkey":
        return str(item.get("passkeyRecoveryCodes") or item.get("passkeyCredentialId") or "")
    if cat == "totp":
        totp = item.get("totp")
        return str(totp.get("secret", "")) if isinstance(totp, dict) else ""
    if cat == "password":
        return str(item.get("password", ""))
    if cat == "ssh":
        return str(item.get("sshPrivateKey", ""))
    return str(item.get("seedValue") or item.get("notes") or "")


class ItemDialog(tk.Toplevel):
    """Category-first modal dialog for creating and editing 39Vault items."""

    def __init__(
        self,
        parent: tk.Misc,
        on_save: Callable[[Dict[str, Any]], None],
        initial_item: Optional[Dict[str, Any]] = None,
        default_category: str = "api",
    ) -> None:
        super().__init__(parent)
        self.on_save = on_save
        self.initial_item = initial_item
        self.is_editing = initial_item is not None

        self.title("Sửa mục — 39Vault" if self.is_editing else "Thêm mục mới — 39Vault")
        self.configure(bg=get_theme(parent)["bg"])
        self.resizable(True, True)
        self.minsize(520, 480)
        self.transient(parent)
        self.grab_set()

        start_cat = (
            normalize_category(initial_item.get("category"))
            if initial_item
            else normalize_category(default_category)
        )
        if start_cat not in CATEGORY_KEY_TO_LABEL:
            start_cat = "api"

        # Persistent cross-category state so switching dropdown preserves Title & Seed
        self.cat_label_var = tk.StringVar(value=CATEGORY_KEY_TO_LABEL[start_cat])
        self.title_var = tk.StringVar(value=(initial_item or {}).get("title", ""))
        self.seed_buffer = get_primary_seed(initial_item) if initial_item else ""
        self.seed_visible = tk.BooleanVar(value=False)
        self.seed_single_var = tk.StringVar(value=self.seed_buffer)
        self.seed_text_widget: Optional[tk.Text] = None

        # Per-category vars initialized from initial_item if editing
        src = initial_item or {}
        totp_src = src.get("totp") if isinstance(src.get("totp"), dict) else {}

        self.api_secret_var = tk.StringVar(value=src.get("apiSecret", ""))
        self.api_endpoint_var = tk.StringVar(value=src.get("apiBaseUrl", ""))
        self.api_env_var = tk.StringVar(value=src.get("apiEnvironment", "Production"))

        self.pk_domain_var = tk.StringVar(value=src.get("passkeyDomain", ""))
        self.pk_user_var = tk.StringVar(value=src.get("passkeyUser", ""))
        self.pk_device_var = tk.StringVar(value=src.get("passkeyDevice", ""))

        self.totp_digits_var = tk.StringVar(value=str(totp_src.get("digits", 6)))
        self.totp_period_var = tk.StringVar(value=str(totp_src.get("period", 30)))
        self.totp_alg_var = tk.StringVar(value=str(totp_src.get("algorithm", "SHA1")))
        self.totp_account_var = tk.StringVar(value=str(totp_src.get("account", "")))
        self.totp_issuer_var = tk.StringVar(value=str(totp_src.get("issuer", "")))

        self.pw_user_var = tk.StringVar(value=src.get("username", ""))
        self.pw_url_var = tk.StringVar(value=src.get("url", ""))
        self.pw_totp_var = tk.StringVar(
            value=str(totp_src.get("secret", "")) if start_cat == "password" else ""
        )

        self.ssh_host_var = tk.StringVar(value=src.get("sshHost", ""))
        self.ssh_user_var = tk.StringVar(value=src.get("sshUser", ""))
        self.ssh_port_var = tk.StringVar(value=str(src.get("sshPort", "22") or "22"))
        self.ssh_passphrase_var = tk.StringVar(value=src.get("sshPassphrase", ""))
        self.ssh_pubkey_buffer = str(src.get("sshPublicKey", ""))
        self.ssh_pubkey_widget: Optional[tk.Text] = None

        self.notes_buffer = str(src.get("notes", ""))
        self.notes_widget: Optional[tk.Text] = None

        self._build_shell()
        self._render_dynamic_fields()
        self._center_over_parent(parent)

        self.bind("<Escape>", lambda _e: self.destroy())
        self.protocol("WM_DELETE_WINDOW", self.destroy)

    def _center_over_parent(self, parent: tk.Misc) -> None:
        center_window(self, 560, 560, parent=parent)
        ui_cfg = getattr(parent, "ui_config", None)
        if isinstance(ui_cfg, dict):
            apply_window_alpha(self, bool(ui_cfg.get("modalBlur", True)), float(ui_cfg.get("modalAlpha", 0.94)))

    def _current_category_key(self) -> str:
        return CATEGORY_LABEL_TO_KEY.get(self.cat_label_var.get(), "other")

    def _is_multiline_seed_category(self, cat: str) -> bool:
        return cat in ("ssh", "passkey", "other")

    def _sync_buffers_from_widgets(self) -> None:
        if self.seed_text_widget is not None and self.seed_text_widget.winfo_exists():
            if self.seed_visible.get():
                self.seed_buffer = self.seed_text_widget.get("1.0", "end-1c")
        else:
            self.seed_buffer = self.seed_single_var.get()

        if self.ssh_pubkey_widget is not None and self.ssh_pubkey_widget.winfo_exists():
            self.ssh_pubkey_buffer = self.ssh_pubkey_widget.get("1.0", "end-1c")

        if self.notes_widget is not None and self.notes_widget.winfo_exists():
            self.notes_buffer = self.notes_widget.get("1.0", "end-1c")

    def _build_shell(self) -> None:
        theme = get_theme(self.master)
        self.theme = theme
        self.configure(bg=theme["bg"])

        header = tk.Frame(self, bg=theme["surface"], padx=20, pady=14)
        header.pack(fill="x")
        title_txt = "Sửa mục trong két" if self.is_editing else "Thêm mục mới"
        tk.Label(
            header,
            text=title_txt,
            font=("Segoe UI", 14, "bold"),
            bg=theme["surface"],
            fg=theme["fg"],
        ).pack(anchor="w")
        tk.Label(
            header,
            text="Chọn loại → Nhập tên → Nhập Seed / Secret → Nhấn Enter để lưu",
            font=("Segoe UI", 9),
            bg=theme["surface"],
            fg=theme["muted"],
        ).pack(anchor="w", pady=(2, 0))

        # Body container
        body = tk.Frame(self, bg=theme["bg"], padx=20, pady=14)
        body.pack(fill="both", expand=True)

        # Step 1: Category Dropdown (exact 6 ordered options)
        tk.Label(
            body,
            text="1. Chọn loại mục (Category)",
            font=("Segoe UI", 9, "bold"),
            bg=theme["bg"],
            fg=theme["fg"],
        ).pack(anchor="w")
        self.cat_combo = ttk.Combobox(
            body,
            textvariable=self.cat_label_var,
            values=[label for label, _ in CATEGORIES],
            state="readonly",
            font=("Segoe UI", 10),
        )
        self.cat_combo.pack(fill="x", pady=(4, 10))
        self.cat_combo.bind("<<ComboboxSelected>>", self._on_category_changed)

        # Step 2: Name / Title
        tk.Label(
            body,
            text="2. Tên mục (bắt buộc) *",
            font=("Segoe UI", 9, "bold"),
            bg=theme["bg"],
            fg=theme["fg"],
        ).pack(anchor="w")
        self.title_entry = ttk.Entry(body, textvariable=self.title_var, font=("Segoe UI", 10))
        self.title_entry.pack(fill="x", pady=(4, 10))
        self.title_entry.bind("<Return>", self._handle_enter_submit)

        # Scrollable dynamic area for Step 3 (Seed) + tailored category fields
        self.dynamic_frame = tk.Frame(body, bg=theme["bg"])
        self.dynamic_frame.pack(fill="both", expand=True)

        # Footer buttons
        footer = tk.Frame(self, bg=theme["surface"], padx=20, pady=12)
        footer.pack(fill="x", side="bottom")
        tk.Button(
            footer,
            text="Hủy",
            command=self.destroy,
            bg=theme["subtle"],
            fg=theme["fg"],
            activebackground=theme["border"],
            activeforeground=theme["fg"],
            relief="flat",
            padx=16,
            pady=7,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="right", padx=(8, 0))
        tk.Button(
            footer,
            text="Lưu thay đổi" if self.is_editing else "Lưu vào két",
            command=self._submit,
            bg=theme["accent"],
            fg=theme["accent_fg"],
            activebackground=theme["accent"],
            activeforeground=theme["accent_fg"],
            relief="flat",
            padx=18,
            pady=7,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="right")

        self.hint_lbl = tk.Label(
            footer,
            text="Enter để lưu nhanh",
            font=("Segoe UI", 8),
            bg=theme["surface"],
            fg=theme["muted"],
        )
        self.hint_lbl.pack(side="left")

        self.title_entry.focus_set()

    def _on_category_changed(self, _event=None) -> None:
        self._sync_buffers_from_widgets()
        self._render_dynamic_fields()

    def _toggle_seed_visibility(self) -> None:
        if self.seed_text_widget is not None and self.seed_text_widget.winfo_exists():
            # Save real text before switching to masked view
            if not self.seed_visible.get():
                # Currently visible? Wait: BooleanVar already flipped by Checkbutton
                self.seed_buffer = self.seed_text_widget.get("1.0", "end-1c")
                self._apply_multiline_seed_state()
            else:
                self._apply_multiline_seed_state()
        else:
            if hasattr(self, "seed_entry") and self.seed_entry.winfo_exists():
                self.seed_entry.configure(show="" if self.seed_visible.get() else "•")

    def _apply_multiline_seed_state(self) -> None:
        if self.seed_text_widget is None or not self.seed_text_widget.winfo_exists():
            return
        self.seed_text_widget.configure(state="normal")
        self.seed_text_widget.delete("1.0", "end")
        if self.seed_visible.get():
            self.seed_text_widget.insert("1.0", self.seed_buffer)
            self.seed_text_widget.configure(fg=self.theme["input_fg"], insertbackground=self.theme["fg"])
        else:
            masked = "•" * min(max(len(self.seed_buffer), 16), 64) if self.seed_buffer else ""
            self.seed_text_widget.insert("1.0", masked)
            self.seed_text_widget.configure(fg=self.theme["muted"], state="disabled")

    def _make_label_entry(
        self,
        parent: tk.Misc,
        label: str,
        var: tk.StringVar,
        show: str = "",
        pady: Tuple[int, int] = (0, 8),
    ) -> ttk.Entry:
        tk.Label(
            parent,
            text=label,
            font=("Segoe UI", 9, "bold"),
            bg=self.theme["bg"],
            fg=self.theme["fg"],
        ).pack(anchor="w")
        entry = ttk.Entry(parent, textvariable=var, show=show, font=("Consolas", 10) if show else ("Segoe UI", 10))
        entry.pack(fill="x", pady=(3, pady[1]))
        entry.bind("<Return>", self._handle_enter_submit)
        return entry

    def _render_dynamic_fields(self) -> None:
        for w in self.dynamic_frame.winfo_children():
            w.destroy()
        self.seed_text_widget = None
        self.ssh_pubkey_widget = None
        self.notes_widget = None

        cat = self._current_category_key()
        seed_labels = {
            "api": "3. Seed / API Key (bắt buộc nếu có) ",
            "passkey": "3. Seed / Credential ID hoặc Recovery Seed",
            "totp": "3. Base32 Seed / Secret (hỗ trợ dán otpauth://)",
            "password": "3. Seed / Mật khẩu",
            "ssh": "3. Private Key / Seed Key (nhiều dòng)",
            "other": "3. Seed phrase / Giá trị bí mật",
        }
        multiline = self._is_multiline_seed_category(cat)
        self.hint_lbl.configure(
            text="Ctrl+Enter để lưu (ô nhiều dòng) · Enter ở ô 1 dòng"
            if multiline
            else "Enter để lưu nhanh · Esc để hủy"
        )

        # Seed header + show/hide toggle
        t = self.theme
        seed_hdr = tk.Frame(self.dynamic_frame, bg=t["bg"])
        seed_hdr.pack(fill="x")
        tk.Label(
            seed_hdr,
            text=seed_labels[cat],
            font=("Segoe UI", 9, "bold"),
            bg=t["bg"],
            fg=t["fg"],
        ).pack(side="left")
        tk.Checkbutton(
            seed_hdr,
            text="Hiện seed",
            variable=self.seed_visible,
            command=self._toggle_seed_visibility,
            bg=t["bg"],
            fg=t["muted"],
            selectcolor=t["input_bg"],
            activebackground=t["bg"],
            activeforeground=t["fg"],
            highlightthickness=0,
            bd=0,
            font=("Segoe UI", 8),
            cursor="hand2",
        ).pack(side="right")

        if multiline:
            if not self.seed_buffer:
                self.seed_visible.set(True)
            txt = tk.Text(
                self.dynamic_frame,
                height=4,
                font=("Consolas", 9),
                bg=t["input_bg"],
                fg=t["input_fg"],
                insertbackground=t["fg"],
                relief="flat",
                bd=0,
                highlightthickness=1,
                highlightbackground=t["border"],
                highlightcolor=t["accent"],
                wrap="word",
            )
            txt.pack(fill="x", pady=(3, 8))
            txt.bind("<Control-Return>", self._handle_enter_submit)
            self.seed_text_widget = txt
            self._apply_multiline_seed_state()
        else:
            self.seed_single_var.set(self.seed_buffer)
            self.seed_entry = ttk.Entry(
                self.dynamic_frame,
                textvariable=self.seed_single_var,
                show="" if self.seed_visible.get() else "•",
                font=("Consolas", 10),
            )
            self.seed_entry.pack(fill="x", pady=(3, 8))
            self.seed_entry.bind("<Return>", self._handle_enter_submit)

        # Tailored per-category fields
        if cat == "api":
            self._make_label_entry(
                self.dynamic_frame, "API Secret / Webhook Secret (tùy chọn)", self.api_secret_var, show="•"
            )
            row = tk.Frame(self.dynamic_frame, bg=t["bg"])
            row.pack(fill="x", pady=(0, 8))
            left = tk.Frame(row, bg=t["bg"])
            left.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(left, text="Endpoint / Base URL", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            ep_entry = ttk.Entry(left, textvariable=self.api_endpoint_var, font=("Segoe UI", 9))
            ep_entry.pack(fill="x", pady=(3, 0))
            ep_entry.bind("<Return>", self._handle_enter_submit)

            right = tk.Frame(row, bg=t["bg"], width=150)
            right.pack(side="right", fill="y")
            right.pack_propagate(False)
            tk.Label(right, text="Môi trường", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            env_cb = ttk.Combobox(
                right,
                textvariable=self.api_env_var,
                values=["Production", "Staging", "Development"],
                state="readonly",
            )
            env_cb.pack(fill="x", pady=(3, 0))

        elif cat == "passkey":
            row = tk.Frame(self.dynamic_frame, bg=t["bg"])
            row.pack(fill="x", pady=(0, 8))
            left = tk.Frame(row, bg=t["bg"])
            left.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(left, text="RP Domain (tên miền)", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            d_entry = ttk.Entry(left, textvariable=self.pk_domain_var, font=("Segoe UI", 9))
            d_entry.pack(fill="x", pady=(3, 0))
            d_entry.bind("<Return>", self._handle_enter_submit)

            right = tk.Frame(row, bg=t["bg"])
            right.pack(side="right", fill="x", expand=True)
            tk.Label(right, text="Username / Email", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            u_entry = ttk.Entry(right, textvariable=self.pk_user_var, font=("Segoe UI", 9))
            u_entry.pack(fill="x", pady=(3, 0))
            u_entry.bind("<Return>", self._handle_enter_submit)
            self._make_label_entry(self.dynamic_frame, "Thiết bị lưu Passkey (tùy chọn)", self.pk_device_var)

        elif cat == "totp":
            row = tk.Frame(self.dynamic_frame, bg=t["bg"])
            row.pack(fill="x", pady=(0, 8))

            c1 = tk.Frame(row, bg=t["bg"])
            c1.pack(side="left", fill="x", expand=True, padx=(0, 6))
            tk.Label(c1, text="Digits", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            ttk.Combobox(c1, textvariable=self.totp_digits_var, values=["6", "8"], state="readonly").pack(fill="x", pady=(3, 0))

            c2 = tk.Frame(row, bg=t["bg"])
            c2.pack(side="left", fill="x", expand=True, padx=6)
            tk.Label(c2, text="Period (giây)", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            p_entry = ttk.Entry(c2, textvariable=self.totp_period_var)
            p_entry.pack(fill="x", pady=(3, 0))
            p_entry.bind("<Return>", self._handle_enter_submit)

            c3 = tk.Frame(row, bg=t["bg"])
            c3.pack(side="right", fill="x", expand=True, padx=(6, 0))
            tk.Label(c3, text="Algorithm", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            ttk.Combobox(c3, textvariable=self.totp_alg_var, values=["SHA1", "SHA256", "SHA512"], state="readonly").pack(fill="x", pady=(3, 0))

            row2 = tk.Frame(self.dynamic_frame, bg=t["bg"])
            row2.pack(fill="x", pady=(0, 8))
            left = tk.Frame(row2, bg=t["bg"])
            left.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(left, text="Issuer (tùy chọn)", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            i_entry = ttk.Entry(left, textvariable=self.totp_issuer_var)
            i_entry.pack(fill="x", pady=(3, 0))
            i_entry.bind("<Return>", self._handle_enter_submit)
            right = tk.Frame(row2, bg=t["bg"])
            right.pack(side="right", fill="x", expand=True)
            tk.Label(right, text="Account (tùy chọn)", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            a_entry = ttk.Entry(right, textvariable=self.totp_account_var)
            a_entry.pack(fill="x", pady=(3, 0))
            a_entry.bind("<Return>", self._handle_enter_submit)

        elif cat == "password":
            self._make_label_entry(self.dynamic_frame, "Username / Email", self.pw_user_var)
            self._make_label_entry(self.dynamic_frame, "URL / Website", self.pw_url_var)
            self._make_label_entry(
                self.dynamic_frame, "Khóa 2FA TOTP Base32 đính kèm (tùy chọn)", self.pw_totp_var
            )

        elif cat == "ssh":
            row = tk.Frame(self.dynamic_frame, bg=t["bg"])
            row.pack(fill="x", pady=(0, 8))
            c1 = tk.Frame(row, bg=t["bg"])
            c1.pack(side="left", fill="x", expand=True, padx=(0, 6))
            tk.Label(c1, text="SSH Host / IP", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            h_entry = ttk.Entry(c1, textvariable=self.ssh_host_var, font=("Consolas", 9))
            h_entry.pack(fill="x", pady=(3, 0))
            h_entry.bind("<Return>", self._handle_enter_submit)

            c2 = tk.Frame(row, bg=t["bg"])
            c2.pack(side="left", fill="x", expand=True, padx=6)
            tk.Label(c2, text="SSH User", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            u_entry = ttk.Entry(c2, textvariable=self.ssh_user_var, font=("Consolas", 9))
            u_entry.pack(fill="x", pady=(3, 0))
            u_entry.bind("<Return>", self._handle_enter_submit)

            c3 = tk.Frame(row, bg=t["bg"], width=74)
            c3.pack(side="right", fill="y", padx=(6, 0))
            c3.pack_propagate(False)
            tk.Label(c3, text="Port", font=("Segoe UI", 9, "bold"), bg=t["bg"], fg=t["fg"]).pack(anchor="w")
            pt_entry = ttk.Entry(c3, textvariable=self.ssh_port_var, font=("Consolas", 9))
            pt_entry.pack(fill="x", pady=(3, 0))
            pt_entry.bind("<Return>", self._handle_enter_submit)

            tk.Label(
                self.dynamic_frame,
                text="Public Key (.pub) — tùy chọn",
                font=("Segoe UI", 9, "bold"),
                bg=t["bg"],
                fg=t["fg"],
            ).pack(anchor="w")
            pub_txt = tk.Text(
                self.dynamic_frame,
                height=2,
                font=("Consolas", 9),
                bg=t["input_bg"],
                fg=t["input_fg"],
                insertbackground=t["fg"],
                relief="flat",
                bd=0,
                highlightthickness=1,
                highlightbackground=t["border"],
                highlightcolor=t["accent"],
                wrap="word",
            )
            pub_txt.insert("1.0", self.ssh_pubkey_buffer)
            pub_txt.pack(fill="x", pady=(3, 6))
            pub_txt.bind("<Control-Return>", self._handle_enter_submit)
            self.ssh_pubkey_widget = pub_txt
            self._make_label_entry(self.dynamic_frame, "Passphrase (tùy chọn)", self.ssh_passphrase_var, show="•")

        # Notes (shown for all categories, slightly taller for 'other')
        tk.Label(
            self.dynamic_frame,
            text="Ghi chú (Notes)",
            font=("Segoe UI", 9, "bold"),
            bg=t["bg"],
            fg=t["fg"],
        ).pack(anchor="w")
        notes_txt = tk.Text(
            self.dynamic_frame,
            height=4 if cat == "other" else 2,
            font=("Segoe UI", 9),
            bg=t["input_bg"],
            fg=t["input_fg"],
            insertbackground=t["fg"],
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=t["border"],
            highlightcolor=t["accent"],
            wrap="word",
        )
        notes_txt.insert("1.0", self.notes_buffer)
        notes_txt.pack(fill="both", expand=True, pady=(3, 0))
        notes_txt.bind("<Control-Return>", self._handle_enter_submit)
        self.notes_widget = notes_txt

    def _handle_enter_submit(self, _event=None) -> str:
        self._submit()
        return "break"

    def _submit(self) -> None:
        self._sync_buffers_from_widgets()
        title = self.title_var.get().strip()
        if not title:
            messagebox.showwarning("Thiếu thông tin", "Vui lòng nhập tên mục (Title).", parent=self)
            self.title_entry.focus_set()
            return

        cat = self._current_category_key()
        seed = normalize_seed(self.seed_buffer, multiline=self._is_multiline_seed_category(cat))
        notes = normalize_seed(self.notes_buffer, multiline=True)
        now = int(time.time() * 1000)

        item: Dict[str, Any] = {
            "id": self.initial_item.get("id") if self.initial_item else secrets.token_hex(8),
            "category": cat,
            "title": title,
            "seedPhrase": seed,
            "favorite": bool(self.initial_item.get("favorite", False)) if self.initial_item else False,
            "tags": list(self.initial_item.get("tags", [])) if self.initial_item else [],
            "notes": notes,
            "createdAt": self.initial_item.get("createdAt", now) if self.initial_item else now,
            "updatedAt": now,
        }

        if cat == "api":
            item["apiKey"] = seed
            item["apiSecret"] = self.api_secret_var.get().strip()
            item["apiBaseUrl"] = self.api_endpoint_var.get().strip()
            item["apiEnvironment"] = self.api_env_var.get().strip() or "Production"
            if self.initial_item and isinstance(self.initial_item.get("totp"), dict):
                item["totp"] = self.initial_item["totp"]

        elif cat == "passkey":
            item["passkeyDomain"] = self.pk_domain_var.get().strip()
            item["passkeyUser"] = self.pk_user_var.get().strip()
            item["passkeyDevice"] = self.pk_device_var.get().strip()
            item["passkeyRecoveryCodes"] = seed
            if self.initial_item and self.initial_item.get("passkeyCredentialId"):
                item["passkeyCredentialId"] = self.initial_item["passkeyCredentialId"]

        elif cat == "totp":
            parsed_uri = parse_otpauth_uri(seed)
            if parsed_uri:
                b32 = parsed_uri["secret"]
                digits = parsed_uri["digits"]
                period = parsed_uri["period"]
                alg = parsed_uri["algorithm"]
                issuer = self.totp_issuer_var.get().strip() or parsed_uri["issuer"] or title
                account = self.totp_account_var.get().strip() or parsed_uri["account"]
            else:
                b32 = normalize_base32(seed)
                if not is_valid_base32(b32):
                    messagebox.showwarning(
                        "Khóa TOTP không hợp lệ",
                        "Vui lòng nhập khóa Base32 hợp lệ (A-Z, 2-7) hoặc dán URI otpauth://totp/...",
                        parent=self,
                    )
                    return
                digits = 8 if self.totp_digits_var.get() == "8" else 6
                try:
                    period_val = int(self.totp_period_var.get().strip() or "30")
                except ValueError:
                    period_val = 30
                period = period_val if 10 <= period_val <= 120 else 30
                alg = self.totp_alg_var.get().upper()
                if alg not in ("SHA1", "SHA256", "SHA512"):
                    alg = "SHA1"
                issuer = self.totp_issuer_var.get().strip() or title
                account = self.totp_account_var.get().strip()

            item["seedPhrase"] = b32
            item["totp"] = {
                "secret": b32,
                "digits": digits,
                "period": period,
                "algorithm": alg,
                "issuer": issuer,
                "account": account,
            }

        elif cat == "password":
            item["username"] = self.pw_user_var.get().strip()
            item["password"] = seed
            item["url"] = self.pw_url_var.get().strip()
            attached_totp = self.pw_totp_var.get().strip()
            if attached_totp:
                parsed_uri = parse_otpauth_uri(attached_totp)
                if parsed_uri:
                    item["totp"] = parsed_uri
                else:
                    b32 = normalize_base32(attached_totp)
                    if not is_valid_base32(b32):
                        messagebox.showwarning(
                            "Khóa 2FA đính kèm không hợp lệ",
                            "Khóa Base32 đính kèm chỉ được chứa ký tự A-Z và số 2-7.",
                            parent=self,
                        )
                        return
                    item["totp"] = {
                        "secret": b32,
                        "digits": 6,
                        "period": 30,
                        "algorithm": "SHA1",
                        "issuer": title,
                        "account": item["username"],
                    }

        elif cat == "ssh":
            item["sshHost"] = self.ssh_host_var.get().strip()
            item["sshUser"] = self.ssh_user_var.get().strip()
            item["sshPort"] = self.ssh_port_var.get().strip() or "22"
            item["sshPrivateKey"] = seed
            item["sshPublicKey"] = normalize_seed(self.ssh_pubkey_buffer, multiline=True)
            item["sshPassphrase"] = self.ssh_passphrase_var.get().strip()

        else:  # other
            item["seedValue"] = seed

        self.on_save(item)
        self.destroy()


class EotpDialog(tk.Toplevel):
    """6-digit eOTP prompt (never cached — shown every time a secret is viewed or copied)."""

    def __init__(
        self,
        parent: tk.Misc,
        mode: str,
        reason: str,
        on_submit: Callable[[str], Optional[str]],
    ) -> None:
        super().__init__(parent)
        self.mode = mode
        self.on_submit = on_submit
        self.title("Thiết lập mã eOTP — 39Vault" if mode == "setup" else "Xác thực eOTP — 39Vault")
        w, h = (390, 275) if mode == "setup" else (380, 225)
        theme = get_theme(parent)
        self.resizable(False, False)
        self.configure(bg=theme["surface"])
        self.transient(parent)
        self.grab_set()
        center_window(self, w, h, parent=parent)
        ui_cfg = getattr(parent, "ui_config", None)
        if isinstance(ui_cfg, dict):
            apply_window_alpha(self, bool(ui_cfg.get("modalBlur", True)), float(ui_cfg.get("modalAlpha", 0.94)))
        self.bind("<Escape>", lambda _e: self.destroy())

        body = tk.Frame(self, bg=theme["surface"], padx=22, pady=18)
        body.pack(fill="both", expand=True)

        heading = "Thiết lập mã eOTP (6 chữ số)" if mode == "setup" else "Nhập mã eOTP (6 chữ số)"
        tk.Label(
            body,
            text=heading,
            font=("Segoe UI", 12, "bold"),
            bg=theme["surface"],
            fg=theme["fg"],
        ).pack(anchor="w")

        tk.Label(
            body,
            text=reason,
            font=("Segoe UI", 9),
            bg=theme["surface"],
            fg=theme["muted"],
            wraplength=336,
            justify="left",
        ).pack(anchor="w", pady=(3, 10))

        self.code_var = tk.StringVar()
        self.confirm_var = tk.StringVar()

        def _only_6_digits(new_val: str) -> bool:
            return len(new_val) <= 6 and (new_val.isdigit() or new_val == "")

        vcmd = (self.register(_only_6_digits), "%P")

        tk.Label(
            body,
            text="Mã eOTP mới:" if mode == "setup" else "Mã eOTP:",
            font=("Segoe UI", 9, "bold"),
            bg=theme["surface"],
            fg=theme["fg"],
        ).pack(anchor="w")
        code_entry = ttk.Entry(
            body,
            textvariable=self.code_var,
            show="•",
            font=("Consolas", 14, "bold"),
            justify="center",
            validate="key",
            validatecommand=vcmd,
        )
        code_entry.pack(fill="x", pady=(4, 8))
        code_entry.focus_set()

        confirm_entry: Optional[ttk.Entry] = None
        if mode == "setup":
            tk.Label(
                body,
                text="Xác nhận mã eOTP:",
                font=("Segoe UI", 9, "bold"),
                bg=theme["surface"],
                fg=theme["fg"],
            ).pack(anchor="w")
            confirm_entry = ttk.Entry(
                body,
                textvariable=self.confirm_var,
                show="•",
                font=("Consolas", 14, "bold"),
                justify="center",
                validate="key",
                validatecommand=vcmd,
            )
            confirm_entry.pack(fill="x", pady=(4, 8))

        self.err_var = tk.StringVar(value="")
        tk.Label(
            body,
            textvariable=self.err_var,
            font=("Segoe UI", 8),
            bg=theme["surface"],
            fg=theme["err_fg"],
            wraplength=336,
            justify="left",
        ).pack(anchor="w", pady=(0, 6))

        def handle_confirm(_event=None) -> None:
            code = self.code_var.get().strip()
            if not is_valid_eotp_code(code):
                self.err_var.set("Vui lòng nhập đúng 6 chữ số (0-9).")
                code_entry.focus_set()
                return
            if self.mode == "setup":
                confirm = self.confirm_var.get().strip()
                if code != confirm:
                    self.err_var.set("Mã eOTP xác nhận không khớp.")
                    if confirm_entry is not None:
                        confirm_entry.focus_set()
                    return
            error_msg = self.on_submit(code)
            if error_msg:
                self.err_var.set(error_msg)
                self.code_var.set("")
                if self.mode == "setup":
                    self.confirm_var.set("")
                code_entry.focus_set()
            else:
                self.destroy()

        code_entry.bind("<Return>", handle_confirm)
        if confirm_entry is not None:
            confirm_entry.bind("<Return>", handle_confirm)

        btn_row = tk.Frame(body, bg=theme["surface"])
        btn_row.pack(fill="x", pady=(2, 0))
        tk.Button(
            btn_row,
            text="Hủy",
            command=self.destroy,
            bg=theme["subtle"],
            fg=theme["fg"],
            activebackground=theme["border"],
            activeforeground=theme["fg"],
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(side="left")
        tk.Button(
            btn_row,
            text="Lưu & Tiếp tục" if mode == "setup" else "Xác nhận",
            command=handle_confirm,
            bg=theme["accent"],
            fg=theme["accent_fg"],
            activebackground=theme["accent"],
            activeforeground=theme["accent_fg"],
            relief="flat",
            padx=16,
            pady=6,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="right")


class Vault39App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("39Vault — Quản lý Mật khẩu, API, Passkey, SSH & 2FA")
        self.ui_config: Dict[str, Any] = load_ui_config()
        self._bg_photo: Optional[tk.PhotoImage] = None
        theme = THEMES.get(self.ui_config.get("theme", "light"), THEMES["light"])
        self.minsize(820, 520)
        self.configure(bg=theme["bg"])
        center_window(self, 1040, 660)

        self.vault_path = DEFAULT_VAULT_FILE
        self.master_password: Optional[str] = None
        self.legacy_migrated_from: Optional[str] = None
        self.payload: Dict[str, Any] = self._empty_payload()
        self._eotp_fail_count: int = 0

        self.selected_id: Optional[str] = None
        self.active_filter: str = "all"
        self.filtered_items: List[Dict[str, Any]] = []
        self.totp_label: Optional[tk.Label] = None

        # Managed lifecycle timers
        self._totp_timer_id: Optional[str] = None
        self._clip_timer_id: Optional[str] = None
        self._idle_timer_id: Optional[str] = None
        self._last_activity_ts: float = time.monotonic()
        self._activity_bound: bool = False

        self.bind("<Unmap>", self._on_window_minimize)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._show_lock_screen()

    def _apply_ttk_theme(self, theme: Dict[str, str]) -> None:
        """Configure all ttk widget styles so Dark/Light modes look cohesive with zero white boxes."""
        configure_ttk_theme(self, theme)
        style = ttk.Style(self)
        style.configure(
            "TCheckbutton",
            background=theme["surface"],
            foreground=theme["fg"],
            indicatorbackground=theme["input_bg"],
            indicatorcolor=theme["input_bg"],
            focuscolor=theme["surface"],
            font=("Segoe UI", 9),
        )
        style.map(
            "TCheckbutton",
            background=[("active", theme["surface"])],
            foreground=[("active", theme["fg"]), ("disabled", theme["muted"])],
            indicatorcolor=[("selected", theme["accent"]), ("!selected", theme["input_bg"])],
        )
        style.configure(
            "TRadiobutton",
            background=theme["surface"],
            foreground=theme["fg"],
            indicatorbackground=theme["input_bg"],
            indicatorcolor=theme["input_bg"],
            focuscolor=theme["surface"],
            font=("Segoe UI", 9),
        )
        style.map(
            "TRadiobutton",
            background=[("active", theme["surface"])],
            foreground=[("active", theme["fg"])],
            indicatorcolor=[("selected", theme["accent"]), ("!selected", theme["input_bg"])],
        )
        style.configure(
            "TScrollbar",
            background=theme["subtle"],
            troughcolor=theme["surface"],
            bordercolor=theme["surface"],
            arrowcolor=theme["muted"],
            gripcount=0,
        )
        style.map("TScrollbar", background=[("active", theme["border"])])
        style.configure(
            "TScale",
            background=theme["surface"],
            troughcolor=theme["subtle"],
            bordercolor=theme["border"],
        )
        style.configure("TFrame", background=theme["surface"])
        style.configure(
            "TNotebook",
            background=theme["surface"],
            bordercolor=theme["border"],
            tabmargins=[0, 4, 0, 0],
        )
        style.configure(
            "TNotebook.Tab",
            background=theme["subtle"],
            foreground=theme["muted"],
            bordercolor=theme["border"],
            padding=[16, 7],
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", theme["surface"]), ("active", theme["border"])],
            foreground=[("selected", theme["fg"]), ("active", theme["fg"])],
        )

    def _apply_theme_colors(self) -> Dict[str, str]:
        theme = get_theme(self.ui_config)
        self.theme = theme
        self.configure(bg=theme["bg"])
        self._apply_ttk_theme(theme)
        return theme

    def _apply_background_image(self) -> None:
        img_path = str(self.ui_config.get("backgroundImage", "") or "").strip()
        if not img_path or not os.path.exists(img_path):
            self._bg_photo = None
            return
        photo, _err = load_background_photo(img_path, max(self.winfo_width(), 1040), max(self.winfo_height(), 660))
        if photo is None:
            self._bg_photo = None
            return
        self._bg_photo = photo
        bg_lbl = tk.Label(self, image=self._bg_photo, bd=0, highlightthickness=0)
        bg_lbl.place(x=0, y=0, relwidth=1, relheight=1)
        bg_lbl.lower()

    def _on_window_minimize(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        if not self.master_password:
            return
        if bool(self.payload.get("settings", {}).get("lockOnHidden", False)):
            self._lock_vault(notice="Đã tự động khóa két khi thu nhỏ cửa sổ.")

    @staticmethod
    def _empty_payload() -> Dict[str, Any]:
        return {
            "schemaVersion": 2,
            "vaultName": "39Vault Personal",
            "updatedAt": int(time.time() * 1000),
            "settings": {
                "autoLockMinutes": 5,
                "clipboardClearSeconds": 20,
                "autoHideSecretSeconds": 20,
                "eotpMaxAttempts": 5,
                "lockOnHidden": False,
            },
            "items": [],
        }

    # --- Lifecycle & Timer Management ---
    def _cancel_timer(self, attr_name: str) -> None:
        timer_id = getattr(self, attr_name, None)
        if timer_id is not None:
            try:
                self.after_cancel(timer_id)
            except tk.TclError:
                pass
            setattr(self, attr_name, None)

    def _cancel_all_timers(self) -> None:
        self._cancel_timer("_totp_timer_id")
        self._cancel_timer("_clip_timer_id")
        self._cancel_timer("_idle_timer_id")

    def _on_user_activity(self, _event=None) -> None:
        self._last_activity_ts = time.monotonic()

    def _bind_activity(self) -> None:
        if self._activity_bound:
            return
        self.bind_all("<KeyPress>", self._on_user_activity, add="+")
        self.bind_all("<ButtonPress>", self._on_user_activity, add="+")
        self.bind_all("<Motion>", self._on_user_activity, add="+")
        self._activity_bound = True

    def _unbind_activity(self) -> None:
        if not self._activity_bound:
            return
        try:
            self.unbind_all("<KeyPress>")
            self.unbind_all("<ButtonPress>")
            self.unbind_all("<Motion>")
        except tk.TclError:
            pass
        self._activity_bound = False

    def _schedule_idle_check(self) -> None:
        self._cancel_timer("_idle_timer_id")
        if not self.master_password:
            return
        auto_lock_min = float(self.payload.get("settings", {}).get("autoLockMinutes", 5) or 0)
        if auto_lock_min > 0:
            idle_sec = time.monotonic() - self._last_activity_ts
            if idle_sec >= auto_lock_min * 60:
                self._lock_vault(notice=f"Đã tự động khóa két sau {int(auto_lock_min)} phút không thao tác.")
                return
        self._idle_timer_id = self.after(5000, self._schedule_idle_check)

    def _on_close(self) -> None:
        self._cancel_all_timers()
        self._unbind_activity()
        self.master_password = None
        self.destroy()

    def _clear_root(self) -> None:
        for widget in self.winfo_children():
            widget.destroy()

    # --- Lock / Unlock Screen ---
    def _lock_vault(self, notice: Optional[str] = None) -> None:
        self._cancel_all_timers()
        self._unbind_activity()
        self.master_password = None
        self.selected_id = None
        self.totp_label = None
        self._eotp_fail_count = 0
        self.payload = self._empty_payload()
        self._show_lock_screen(notice=notice)

    def _show_lock_screen(self, notice: Optional[str] = None) -> None:
        self._cancel_all_timers()
        self._unbind_activity()
        self._clear_root()
        t = self._apply_theme_colors()
        self._apply_background_image()
        self.master_password = None

        frame = tk.Frame(
            self,
            bg=t["surface"],
            bd=0,
            highlightthickness=1,
            highlightbackground=t["border"],
            padx=36,
            pady=32,
        )
        frame.place(relx=0.5, rely=0.5, anchor="center", width=460)

        tk.Label(
            frame, text="39Vault", font=("Segoe UI", 24, "bold"), bg=t["surface"], fg=t["fg"]
        ).pack(anchor="w")
        tk.Label(
            frame,
            text="AES-256-GCM · PBKDF2 600,000 vòng · Lưu trữ cục bộ an toàn",
            font=("Segoe UI", 9),
            bg=t["surface"],
            fg=t["muted"],
        ).pack(anchor="w", pady=(2, 14))

        if notice:
            tk.Label(
                frame,
                text=notice,
                font=("Segoe UI", 9),
                bg=t["totp_bg"],
                fg=t["accent_text"],
                padx=10,
                pady=6,
                anchor="w",
                wraplength=380,
                justify="left",
            ).pack(fill="x", pady=(0, 12))

        exists = os.path.exists(self.vault_path)
        lbl_path = tk.Label(
            frame,
            text=f"Tệp két: {os.path.basename(self.vault_path)}",
            font=("Segoe UI", 9),
            bg=t["surface"],
            fg=t["muted"],
        )
        lbl_path.pack(anchor="w", pady=(0, 8))

        tk.Label(
            frame,
            text="Mật khẩu chính (Master Password):",
            font=("Segoe UI", 10, "bold"),
            bg=t["surface"],
            fg=t["fg"],
        ).pack(anchor="w")
        pw_var = tk.StringVar()
        pw_entry = ttk.Entry(frame, textvariable=pw_var, show="•", font=("Segoe UI", 11))
        pw_entry.pack(fill="x", pady=(6, 4))
        pw_entry.focus_set()

        pw_hint_var = tk.StringVar(value="")
        pw_hint_lbl = tk.Label(
            frame,
            textvariable=pw_hint_var,
            font=("Segoe UI", 8),
            bg=t["surface"],
            fg=t["err_fg"],
            anchor="w",
            wraplength=390,
            justify="left",
        )
        pw_hint_lbl.pack(fill="x", pady=(0, 10))

        def update_pw_hint(*_args: Any) -> None:
            pw_cur = pw_var.get()
            if not pw_cur or os.path.exists(self.vault_path):
                pw_hint_var.set("")
                return
            err = validate_master_password(pw_cur)
            if err:
                pw_hint_var.set(err)
                pw_hint_lbl.configure(fg=t["err_fg"])
            else:
                pw_hint_var.set("Mật khẩu chính đạt chuẩn an toàn.")
                pw_hint_lbl.configure(fg=t["accent_text"])

        pw_var.trace_add("write", update_pw_hint)

        btn_action = tk.Button(
            frame,
            text="Mở khóa két" if exists else "Tạo két 39Vault mới",
            bg=t["accent"],
            fg=t["accent_fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=16,
            pady=8,
            cursor="hand2",
        )

        def handle_unlock(_event=None) -> None:
            pw = pw_var.get()
            creating_new = not os.path.exists(self.vault_path)
            if creating_new:
                easy_err = validate_master_password(pw)
                if easy_err:
                    messagebox.showwarning("39Vault — Mật khẩu dễ đoán", easy_err)
                    return
            elif not pw:
                messagebox.showwarning("39Vault", "Vui lòng nhập mật khẩu chính.")
                return
            try:
                if os.path.exists(self.vault_path):
                    with open(self.vault_path, "r", encoding="utf-8") as f:
                        env = json.load(f)
                    loaded, migrated_from = decrypt_vault(env, pw)
                    loaded.setdefault("settings", {"autoLockMinutes": 5, "clipboardClearSeconds": 20})
                    loaded.setdefault("items", [])
                    self.payload = loaded
                    self.legacy_migrated_from = migrated_from
                    self.master_password = pw
                else:
                    self.payload = self._empty_payload()
                    self.legacy_migrated_from = None
                    self.master_password = pw
                    self._save_vault()
                self._last_activity_ts = time.monotonic()
                self._show_main_workspace()
            except Exception as exc:
                messagebox.showerror(
                    "Không thể mở két",
                    f"Mật khẩu không đúng hoặc tệp két bị hỏng.\n({exc})",
                )

        def pick_file() -> None:
            path = filedialog.askopenfilename(
                title="Chọn file .evault (hoặc .vault cũ)",
                filetypes=[
                    ("39Vault Encrypted File", "*.evault"),
                    ("Legacy Vault File", "*.vault"),
                    ("JSON", "*.json"),
                    ("All files", "*.*"),
                ],
            )
            if path:
                self.vault_path = path
                lbl_path.configure(text=f"Tệp két: {os.path.basename(path)}")
                btn_action.configure(
                    text="Mở khóa két" if os.path.exists(path) else "Tạo két 39Vault mới"
                )
                update_pw_hint()

        btn_action.configure(command=handle_unlock)
        pw_entry.bind("<Return>", handle_unlock)
        btn_action.pack(fill="x")

        tk.Button(
            frame,
            text="Chọn file .evault khác (hỗ trợ cả .vault cũ)...",
            command=pick_file,
            bg=t["subtle"],
            fg=t["fg"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            font=("Segoe UI", 9),
            relief="flat",
            pady=6,
            cursor="hand2",
        ).pack(fill="x", pady=(8, 0))

    # --- Storage & Clipboard ---
    def _save_vault(self) -> None:
        if not self.master_password:
            return
        self.payload["schemaVersion"] = 2
        self.payload["updatedAt"] = int(time.time() * 1000)
        envelope = encrypt_vault(self.payload, self.master_password)
        atomic_write_json(self.vault_path, envelope)
        if self.legacy_migrated_from:
            self.legacy_migrated_from = None

    def _has_eotp(self) -> bool:
        cfg = self.payload.get("settings", {}).get("eotp")
        return isinstance(cfg, dict) and bool(cfg.get("enabled")) and bool(cfg.get("hash"))

    def _require_eotp(self, reason: str, on_verified: Callable[[], None]) -> None:
        if not self._has_eotp():
            def on_setup(code: str) -> Optional[str]:
                try:
                    settings = self.payload.setdefault(
                        "settings", {"autoLockMinutes": 5, "clipboardClearSeconds": 20}
                    )
                    settings["eotp"] = hash_eotp(code)
                    self._save_vault()
                    self.status_var.set("Đã thiết lập mã eOTP 6 chữ số (lưu mã hóa trong tệp .evault).")
                    self.after(20, on_verified)
                    return None
                except Exception as exc:
                    return str(exc)

            EotpDialog(
                self,
                mode="setup",
                reason=f"Chưa có mã eOTP bảo vệ. Hãy tạo mã 6 chữ số để: {reason}.",
                on_submit=on_setup,
            )
            return

        def on_verify(code: str) -> Optional[str]:
            cfg = self.payload.get("settings", {}).get("eotp")
            if not verify_eotp(code, cfg):
                max_tries = int(self.payload.get("settings", {}).get("eotpMaxAttempts", 5) or 0)
                if max_tries > 0:
                    self._eotp_fail_count += 1
                    rem = max(0, max_tries - self._eotp_fail_count)
                    if rem == 0:
                        self.after(20, lambda: self._lock_vault(
                            notice=f"Đã tự khóa két sau {max_tries} lần nhập sai eOTP."
                        ))
                        return None
                    return f"Mã eOTP không đúng. Còn {rem} lần thử trước khi khóa két."
                return "Mã eOTP không đúng. Vui lòng thử lại."
            self._eotp_fail_count = 0
            self.after(20, on_verified)
            return None

        EotpDialog(
            self,
            mode="verify",
            reason=f"Yêu cầu xác thực mỗi lần — {reason}.",
            on_submit=on_verify,
        )

    def _copy_secret(self, value: str, label: str = "dữ liệu") -> None:
        self.clipboard_clear()
        self.clipboard_append(value)
        self._cancel_timer("_clip_timer_id")
        seconds = int(self.payload.get("settings", {}).get("clipboardClearSeconds", 20))
        if seconds > 0:
            self.status_var.set(f"Đã sao chép {label} (tự xóa bộ nhớ tạm sau {seconds}s)")
            self._clip_timer_id = self.after(seconds * 1000, self._clear_clipboard_safe)
        else:
            self.status_var.set(f"Đã sao chép {label}")

    def _clear_clipboard_safe(self) -> None:
        self._clip_timer_id = None
        try:
            self.clipboard_clear()
            if hasattr(self, "status_var"):
                self.status_var.set("Đã tự động xóa bộ nhớ tạm.")
        except tk.TclError:
            pass

    # --- Main Workspace ---
    def _show_main_workspace(self) -> None:
        self._clear_root()
        t = self._apply_theme_colors()
        self._apply_background_image()
        self._bind_activity()

        # Header
        top = tk.Frame(self, bg=t["surface"], padx=16, pady=10, highlightthickness=0)
        top.pack(fill="x")
        tk.Label(top, text="39Vault", font=("Segoe UI", 15, "bold"), bg=t["surface"], fg=t["fg"]).pack(
            side="left"
        )

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._refresh_list())
        search_entry = ttk.Entry(top, textvariable=self.search_var, width=32)
        search_entry.pack(side="left", padx=(20, 8))
        tk.Button(
            top,
            text="Xóa lọc",
            command=lambda: (self.search_var.set(""), self._set_filter("all")),
            bg=t["subtle"],
            fg=t["muted"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            relief="flat",
            padx=8,
            pady=4,
            font=("Segoe UI", 8),
            cursor="hand2",
        ).pack(side="left")

        tk.Button(
            top,
            text="Khóa két",
            command=lambda: self._lock_vault(),
            bg=t["subtle"],
            fg=t["fg"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            relief="flat",
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side="right", padx=(6, 0))
        tk.Button(
            top,
            text="Cài đặt",
            command=self._open_settings_dialog,
            bg=t["subtle"],
            fg=t["fg"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            relief="flat",
            padx=10,
            pady=5,
            cursor="hand2",
        ).pack(side="right", padx=(6, 0))
        tk.Button(
            top,
            text="+ Thêm mục",
            command=self._add_item_dialog,
            bg=t["accent"],
            fg=t["accent_fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            relief="flat",
            padx=14,
            pady=5,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="right")

        # Category Filter Bar
        self.filter_bar = tk.Frame(self, bg=t["filter_bg"], padx=12, pady=6)
        self.filter_bar.pack(fill="x")
        self.filter_buttons: Dict[str, tk.Button] = {}
        for label, key in (("All", "all"),) + CATEGORIES:
            btn = tk.Button(
                self.filter_bar,
                text=label,
                command=lambda k=key: self._set_filter(k),
                relief="flat",
                padx=10,
                pady=3,
                font=("Segoe UI", 9),
                cursor="hand2",
            )
            btn.pack(side="left", padx=(0, 6))
            self.filter_buttons[key] = btn

        # Body split
        body = tk.Frame(self, bg=t["bg"])
        body.pack(fill="both", expand=True, padx=12, pady=10)

        # Left list pane
        left = tk.Frame(
            body,
            bg=t["surface"],
            bd=0,
            highlightthickness=1,
            highlightbackground=t["border"],
            width=330,
        )
        left.pack(side="left", fill="y", padx=(0, 10))
        left.pack_propagate(False)

        list_scroll = ttk.Scrollbar(left, orient="vertical")
        self.listbox = tk.Listbox(
            left,
            font=("Segoe UI", 10),
            bg=t["surface"],
            fg=t["fg"],
            bd=0,
            highlightthickness=0,
            activestyle="none",
            selectbackground=t["select_bg"],
            selectforeground=t["select_fg"],
            yscrollcommand=list_scroll.set,
        )
        list_scroll.configure(command=self.listbox.yview)
        list_scroll.pack(side="right", fill="y")
        self.listbox.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=6)
        self.listbox.bind("<<ListboxSelect>>", self._on_select_item)
        self.listbox.bind("<Double-Button-1>", lambda _e: self._edit_selected_item())

        # Right detail pane (scrollable)
        self.detail_container = tk.Frame(
            body,
            bg=t["surface"],
            bd=0,
            highlightthickness=1,
            highlightbackground=t["border"],
        )
        self.detail_container.pack(side="right", fill="both", expand=True)

        self.detail_canvas = tk.Canvas(self.detail_container, bg=t["surface"], highlightthickness=0)
        detail_vsb = ttk.Scrollbar(self.detail_container, orient="vertical", command=self.detail_canvas.yview)
        self.detail_frame = tk.Frame(self.detail_canvas, bg=t["surface"], padx=24, pady=20)
        self._detail_win = self.detail_canvas.create_window((0, 0), window=self.detail_frame, anchor="nw")
        self.detail_canvas.configure(yscrollcommand=detail_vsb.set)
        self.detail_frame.bind(
            "<Configure>",
            lambda _e: self.detail_canvas.configure(scrollregion=self.detail_canvas.bbox("all")),
        )
        self.detail_canvas.bind(
            "<Configure>",
            lambda e: self.detail_canvas.itemconfigure(self._detail_win, width=e.width),
        )
        detail_vsb.pack(side="right", fill="y")
        self.detail_canvas.pack(side="left", fill="both", expand=True)

        # Footer status bar
        status_msg = f"Đã mở: {self.vault_path} · AES-256-GCM"
        if self.legacy_migrated_from:
            status_msg += f" · Tương thích tệp {self.legacy_migrated_from} (sẽ nâng cấp lên 39Vault khi lưu)"
        self.status_var = tk.StringVar(value=status_msg)
        footer = tk.Label(
            self,
            textvariable=self.status_var,
            font=("Segoe UI", 9),
            bg=t["status_bg"],
            fg=t["status_fg"],
            anchor="w",
            padx=12,
            pady=4,
        )
        footer.pack(fill="x", side="bottom")

        self._refresh_list()
        if self.selected_id:
            sel_item = next(
                (x for x in self.payload.get("items", []) if x.get("id") == self.selected_id),
                None,
            )
            if sel_item is not None:
                self._render_detail(sel_item)
            else:
                self._render_empty_detail()
        else:
            self._render_empty_detail()
        self._tick_totp()
        self._schedule_idle_check()

    def _set_filter(self, key: str) -> None:
        self.active_filter = key
        self._refresh_list()

    def _update_filter_buttons(self) -> None:
        t = get_theme(self.ui_config)
        items = self.payload.get("items", [])
        counts: Dict[str, int] = {"all": len(items)}
        for _, key in CATEGORIES:
            counts[key] = 0
        for it in items:
            ck = normalize_category(it.get("category"))
            counts[ck] = counts.get(ck, 0) + 1

        for label, key in (("All", "all"),) + CATEGORIES:
            btn = self.filter_buttons.get(key)
            if not btn:
                continue
            active = self.active_filter == key
            btn.configure(
                text=f"{label} ({counts.get(key, 0)})",
                bg=t["accent"] if active else t["surface"],
                fg=t["accent_fg"] if active else t["muted"],
                activebackground=t["accent"] if active else t["subtle"],
                activeforeground=t["accent_fg"] if active else t["fg"],
                font=("Segoe UI", 9, "bold") if active else ("Segoe UI", 9),
            )

    def _refresh_list(self) -> None:
        self._update_filter_buttons()
        q = self.search_var.get().strip().lower()
        items = self.payload.get("items", [])
        filtered: List[Dict[str, Any]] = []
        for it in items:
            cat_key = normalize_category(it.get("category"))
            if self.active_filter != "all" and cat_key != self.active_filter:
                continue
            if q:
                haystack = " ".join(
                    str(v)
                    for v in (
                        it.get("title", ""),
                        it.get("username", ""),
                        it.get("url", ""),
                        it.get("sshHost", ""),
                        it.get("sshUser", ""),
                        it.get("apiBaseUrl", ""),
                        it.get("passkeyDomain", ""),
                        it.get("passkeyUser", ""),
                        it.get("notes", ""),
                        CATEGORY_BADGE.get(cat_key, ""),
                    )
                    if v
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(it)

        self.filtered_items = filtered
        self.listbox.delete(0, tk.END)
        selected_idx = None
        for idx, it in enumerate(filtered):
            cat_key = normalize_category(it.get("category"))
            badge = CATEGORY_BADGE.get(cat_key, "OTHER")
            self.listbox.insert(tk.END, f"[{badge}]  {it.get('title', 'Không tên')}")
            if self.selected_id and it.get("id") == self.selected_id:
                selected_idx = idx
        if selected_idx is not None:
            self.listbox.selection_set(selected_idx)
            self.listbox.see(selected_idx)

    def _on_select_item(self, _event=None) -> None:
        sel = self.listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        if idx >= len(self.filtered_items):
            return
        item = self.filtered_items[idx]
        self.selected_id = item.get("id")
        self._render_detail(item)

    def _render_empty_detail(self) -> None:
        t = get_theme(self.ui_config)
        self.totp_label = None
        for w in self.detail_frame.winfo_children():
            w.destroy()
        tk.Label(
            self.detail_frame,
            text="Chọn một mục để xem chi tiết hoặc nhấn '+ Thêm mục'.",
            font=("Segoe UI", 10),
            bg=t["surface"],
            fg=t["muted"],
            pady=40,
        ).pack(anchor="center")

    def _render_detail(self, item: Dict[str, Any]) -> None:
        t = get_theme(self.ui_config)
        self.totp_label = None
        for w in self.detail_frame.winfo_children():
            w.destroy()

        cat_key = normalize_category(item.get("category"))
        badge = CATEGORY_BADGE.get(cat_key, "OTHER")

        # Title + badge header
        hdr = tk.Frame(self.detail_frame, bg=t["surface"])
        hdr.pack(fill="x", pady=(0, 12))
        tk.Label(
            hdr,
            text=badge,
            font=("Segoe UI", 8, "bold"),
            bg=t["accent_soft"],
            fg=t["accent_text"],
            padx=8,
            pady=3,
        ).pack(anchor="w")
        tk.Label(
            hdr,
            text=item.get("title", ""),
            font=("Segoe UI", 17, "bold"),
            bg=t["surface"],
            fg=t["fg"],
            wraplength=560,
            justify="left",
        ).pack(anchor="w", pady=(6, 0))

        # Action toolbar
        actions = tk.Frame(self.detail_frame, bg=t["surface"])
        actions.pack(fill="x", pady=(0, 14))
        tk.Button(
            actions,
            text="Sửa mục",
            command=lambda i=item: self._edit_item_dialog(i),
            bg=t["accent"],
            fg=t["accent_fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            relief="flat",
            padx=12,
            pady=5,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="left", padx=(0, 8))
        tk.Button(
            actions,
            text="Xóa mục",
            command=lambda i_id=item.get("id"): self._delete_item(i_id),
            bg=t["danger_bg"],
            fg=t["danger_fg"],
            activebackground=t["danger_bg"],
            activeforeground=t["danger_fg"],
            relief="flat",
            padx=12,
            pady=5,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="left")

        # TOTP Live Code Box (standalone or attached)
        totp = item.get("totp")
        if isinstance(totp, dict) and totp.get("secret"):
            box = tk.Frame(
                self.detail_frame,
                bg=t["totp_bg"],
                bd=0,
                highlightthickness=1,
                highlightbackground=t["border"],
                padx=14,
                pady=10,
            )
            box.pack(fill="x", pady=(0, 12))
            tk.Label(
                box,
                text=f"Mã 2FA Authenticator (TOTP · {totp.get('algorithm', 'SHA1')} · {totp.get('period', 30)}s)",
                font=("Segoe UI", 9, "bold"),
                bg=t["totp_bg"],
                fg=t["accent_text"],
            ).pack(anchor="w")
            code_row = tk.Frame(box, bg=t["totp_bg"])
            code_row.pack(fill="x", pady=(4, 0))
            self.totp_label = tk.Label(
                code_row,
                text="------",
                font=("Consolas", 20, "bold"),
                bg=t["totp_bg"],
                fg=t["fg"],
            )
            self.totp_label.pack(side="left")
            tk.Button(
                code_row,
                text="Sao chép 2FA",
                command=lambda cfg=totp: self._copy_totp(cfg),
                bg=t["accent"],
                fg=t["accent_fg"],
                relief="flat",
                padx=12,
                pady=6,
                cursor="hand2",
            ).pack(side="right")
            self._update_totp_label_now(item)

        def add_field(label: str, value: str, secret: bool = False) -> None:
            if not value:
                return
            is_multiline = ("\n" in value) or len(value) > 76
            block = tk.Frame(self.detail_frame, bg=t["surface"], pady=5)
            block.pack(fill="x")

            top_row = tk.Frame(block, bg=t["surface"])
            top_row.pack(fill="x")
            tk.Label(
                top_row,
                text=label,
                font=("Segoe UI", 9, "bold"),
                bg=t["surface"],
                fg=t["muted"],
            ).pack(side="left")

            def handle_copy(v: str = value, l: str = label, is_sec: bool = secret) -> None:
                if is_sec:
                    self._require_eotp(f"Sao chép {l}", lambda: self._copy_secret(v, l))
                else:
                    self._copy_secret(v, l)

            tk.Button(
                top_row,
                text="Sao chép",
                command=handle_copy,
                relief="flat",
                bg=t["subtle"],
                fg=t["fg"],
                activebackground=t["border"],
                activeforeground=t["fg"],
                padx=8,
                pady=2,
                font=("Segoe UI", 8),
                cursor="hand2",
            ).pack(side="right", padx=(6, 0))

            if is_multiline:
                lines = min(max(value.count("\n") + 1, 2), 8)
                txt = tk.Text(
                    block,
                    height=lines,
                    font=("Consolas", 9),
                    bg=t["field_bg"],
                    fg=t["fg"],
                    relief="flat",
                    bd=0,
                    highlightthickness=1,
                    highlightbackground=t["border"],
                    wrap="word",
                    padx=8,
                    pady=6,
                )
                shown = [not secret]

                def render_txt() -> None:
                    txt.configure(state="normal")
                    txt.delete("1.0", "end")
                    txt.insert(
                        "1.0",
                        value if shown[0] else "•" * min(max(len(value), 16), 48),
                    )
                    txt.configure(state="disabled")

                render_txt()
                txt.pack(fill="x", pady=(4, 0))
                if secret:
                    toggle_btn = tk.Button(
                        top_row,
                        text="Hiện",
                        relief="flat",
                        bg=t["subtle"],
                        fg=t["muted"],
                        activebackground=t["border"],
                        activeforeground=t["fg"],
                        padx=8,
                        pady=2,
                        font=("Segoe UI", 8),
                        cursor="hand2",
                    )

                    def do_toggle() -> None:
                        if shown[0]:
                            shown[0] = False
                            render_txt()
                            toggle_btn.configure(text="Hiện")
                            return

                        def reveal_txt() -> None:
                            if not txt.winfo_exists() or not toggle_btn.winfo_exists():
                                return
                            shown[0] = True
                            render_txt()
                            toggle_btn.configure(text="Ẩn")

                        self._require_eotp(f"Xem {label}", reveal_txt)

                    toggle_btn.configure(command=do_toggle)
                    toggle_btn.pack(side="right")
            else:
                display = "•" * min(max(len(value), 10), 24) if secret else value
                val_lbl = tk.Label(
                    block,
                    text=display,
                    anchor="w",
                    font=("Consolas", 10),
                    bg=t["field_bg"],
                    fg=t["fg"],
                    highlightthickness=1,
                    highlightbackground=t["border"],
                    padx=10,
                    pady=6,
                )
                val_lbl.pack(fill="x", pady=(4, 0))
                if secret:
                    shown = [False]
                    toggle_btn = tk.Button(
                        top_row,
                        text="Hiện",
                        relief="flat",
                        bg=t["subtle"],
                        fg=t["muted"],
                        activebackground=t["border"],
                        activeforeground=t["fg"],
                        padx=8,
                        pady=2,
                        font=("Segoe UI", 8),
                        cursor="hand2",
                    )

                    def do_toggle_line() -> None:
                        if shown[0]:
                            shown[0] = False
                            val_lbl.configure(text=display)
                            toggle_btn.configure(text="Hiện")
                            return

                        def reveal_line() -> None:
                            if not val_lbl.winfo_exists() or not toggle_btn.winfo_exists():
                                return
                            shown[0] = True
                            val_lbl.configure(text=value)
                            toggle_btn.configure(text="Ẩn")

                        self._require_eotp(f"Xem {label}", reveal_line)

                    toggle_btn.configure(command=do_toggle_line)
                    toggle_btn.pack(side="right")

        # Structured field rendering per category
        if cat_key == "api":
            add_field("Seed / API Key", str(item.get("apiKey") or item.get("seedPhrase") or ""), secret=True)
            add_field("API Secret", str(item.get("apiSecret", "")), secret=True)
            add_field("Endpoint / Base URL", str(item.get("apiBaseUrl", "")))
            add_field("Environment", str(item.get("apiEnvironment", "")))
        elif cat_key == "passkey":
            add_field("RP Domain", str(item.get("passkeyDomain", "")))
            add_field("Username / Email", str(item.get("passkeyUser", "")))
            add_field("Thiết bị lưu", str(item.get("passkeyDevice", "")))
            add_field("Credential ID", str(item.get("passkeyCredentialId", "")), secret=True)
            add_field("Seed / Recovery Seed", str(item.get("passkeyRecoveryCodes") or item.get("seedPhrase") or ""), secret=True)
        elif cat_key == "totp":
            if isinstance(totp, dict):
                add_field("Base32 Seed", str(totp.get("secret", "")), secret=True)
                add_field("Issuer", str(totp.get("issuer", "")))
                add_field("Account", str(totp.get("account", "")))
        elif cat_key == "password":
            add_field("Username / Email", str(item.get("username", "")))
            add_field("Seed / Password", str(item.get("password") or item.get("seedPhrase") or ""), secret=True)
            add_field("URL", str(item.get("url", "")))
        elif cat_key == "ssh":
            host = str(item.get("sshHost", ""))
            user = str(item.get("sshUser", ""))
            port = str(item.get("sshPort", "22") or "22")
            if host:
                cmd = f"ssh {user + '@' if user else ''}{host}" + (f" -p {port}" if port != "22" else "")
                add_field("Lệnh SSH nhanh", cmd)
            add_field("SSH Host", host)
            add_field("SSH User / Port", f"{user} : {port}" if (user or host) else "")
            add_field("Passphrase", str(item.get("sshPassphrase", "")), secret=True)
            add_field("Public Key (.pub)", str(item.get("sshPublicKey", "")))
            add_field("Private / Seed Key", str(item.get("sshPrivateKey") or item.get("seedPhrase") or ""), secret=True)
        else:
            add_field("Seed / Giá trị", str(item.get("seedValue") or item.get("seedPhrase") or ""), secret=True)

        if item.get("notes"):
            add_field("Ghi chú (Notes)", str(item.get("notes", "")))

    def _copy_totp(self, cfg: Dict[str, Any]) -> None:
        try:
            code, _rem = generate_totp(
                str(cfg["secret"]),
                int(cfg.get("digits", 6)),
                int(cfg.get("period", 30)),
                str(cfg.get("algorithm", "SHA1")),
            )
            self._copy_secret(code, "mã 2FA")
        except Exception as exc:
            messagebox.showerror("Lỗi TOTP", f"Không thể tạo mã 2FA: {exc}")

    def _update_totp_label_now(self, item: Dict[str, Any]) -> None:
        lbl = self.totp_label
        if lbl is None or not lbl.winfo_exists():
            return
        totp = item.get("totp")
        if not isinstance(totp, dict) or not totp.get("secret"):
            return
        try:
            code, rem = generate_totp(
                str(totp["secret"]),
                int(totp.get("digits", 6)),
                int(totp.get("period", 30)),
                str(totp.get("algorithm", "SHA1")),
            )
            formatted = f"{code[:3]} {code[3:]}" if len(code) == 6 else f"{code[:4]} {code[4:]}"
            lbl.configure(text=f"{formatted}   ({rem}s)")
        except Exception:
            lbl.configure(text="Khóa 2FA lỗi")

    def _tick_totp(self) -> None:
        self._cancel_timer("_totp_timer_id")
        if not self.master_password:
            return
        if self.selected_id and self.totp_label is not None and self.totp_label.winfo_exists():
            item = next(
                (x for x in self.payload.get("items", []) if x.get("id") == self.selected_id),
                None,
            )
            if item is not None:
                self._update_totp_label_now(item)
        self._totp_timer_id = self.after(1000, self._tick_totp)

    # --- CRUD & Settings Dialogs ---
    def _add_item_dialog(self) -> None:
        default_cat = self.active_filter if self.active_filter in VALID_CATEGORY_KEYS else "api"

        def on_save(new_item: Dict[str, Any]) -> None:
            self.payload.setdefault("items", []).insert(0, new_item)
            self.selected_id = new_item["id"]
            self._save_vault()
            self._refresh_list()
            self._render_detail(new_item)
            self.status_var.set(f"Đã thêm '{new_item['title']}' vào két (mã hóa AES-256-GCM).")

        ItemDialog(self, on_save=on_save, default_category=default_cat)

    def _edit_selected_item(self) -> None:
        if not self.selected_id:
            return
        item = next(
            (x for x in self.payload.get("items", []) if x.get("id") == self.selected_id),
            None,
        )
        if item:
            self._edit_item_dialog(item)

    def _edit_item_dialog(self, target_item: Dict[str, Any]) -> None:
        def on_save(updated: Dict[str, Any]) -> None:
            items = self.payload.get("items", [])
            self.payload["items"] = [updated if x.get("id") == updated["id"] else x for x in items]
            self.selected_id = updated["id"]
            self._save_vault()
            self._refresh_list()
            self._render_detail(updated)
            self.status_var.set(f"Đã cập nhật '{updated['title']}' (mã hóa lại cục bộ).")

        ItemDialog(self, on_save=on_save, initial_item=target_item)

    def _delete_item(self, item_id: Optional[str]) -> None:
        if not item_id:
            return
        if not messagebox.askyesno("Xác nhận xóa", "Bạn chắc chắn muốn xóa mục này khỏi két?"):
            return
        self.payload["items"] = [x for x in self.payload.get("items", []) if x.get("id") != item_id]
        self.selected_id = None
        self.totp_label = None
        self._save_vault()
        self._refresh_list()
        self._render_empty_detail()
        self.status_var.set("Đã xóa mục khỏi két và cập nhật tệp mã hóa.")

    def _open_settings_dialog(self) -> None:
        t = self._apply_theme_colors()
        dlg = tk.Toplevel(self)
        dlg.title("Cài đặt — 39Vault")
        dlg.resizable(False, False)
        dlg.configure(bg=t["surface"])
        dlg.transient(self)
        dlg.grab_set()
        center_window(dlg, 460, 420, parent=self)
        apply_window_alpha(
            dlg,
            bool(self.ui_config.get("modalBlur", True)),
            float(self.ui_config.get("modalAlpha", 0.94)),
        )
        dlg.bind("<Escape>", lambda _e: dlg.destroy())

        settings = self.payload.setdefault("settings", {"autoLockMinutes": 5, "clipboardClearSeconds": 20})
        auto_var = tk.StringVar(value=str(settings.get("autoLockMinutes", 5)))
        clip_var = tk.StringVar(value=str(settings.get("clipboardClearSeconds", 20)))
        eotp_max_var = tk.StringVar(value=str(settings.get("eotpMaxAttempts", 5)))
        lock_min_var = tk.BooleanVar(value=bool(settings.get("lockOnHidden", False)))

        theme_var = tk.StringVar(value=str(self.ui_config.get("theme", "light")))
        blur_var = tk.BooleanVar(value=bool(self.ui_config.get("modalBlur", True)))
        alpha_var = tk.DoubleVar(value=float(self.ui_config.get("modalAlpha", 0.94)))
        alpha_lbl_var = tk.StringVar(value=f"{int(round(alpha_var.get() * 100))}%")
        bg_img_var = tk.StringVar(value=str(self.ui_config.get("backgroundImage", "") or ""))
        bg_name_var = tk.StringVar(
            value=os.path.basename(bg_img_var.get()) if bg_img_var.get() else "Chưa chọn ảnh"
        )

        # Notebook with 2 clean tabs: Giao diện & Bảo mật
        nb = ttk.Notebook(dlg)
        nb.pack(fill="both", expand=True, padx=16, pady=(14, 8))

        tab_ui = tk.Frame(nb, bg=t["surface"], padx=18, pady=16)
        tab_sec = tk.Frame(nb, bg=t["surface"], padx=18, pady=16)
        nb.add(tab_ui, text="  Giao diện  ")
        nb.add(tab_sec, text="  Bảo mật  ")

        # --- Tab 1: Giao diện ---
        tk.Label(
            tab_ui, text="Chế độ màu", font=("Segoe UI", 9, "bold"), bg=t["surface"], fg=t["fg"]
        ).pack(anchor="w")
        theme_row = tk.Frame(tab_ui, bg=t["surface"])
        theme_row.pack(fill="x", pady=(6, 14))
        ttk.Radiobutton(theme_row, text="Sáng (Light)", variable=theme_var, value="light").pack(
            side="left", padx=(0, 18)
        )
        ttk.Radiobutton(theme_row, text="Tối (Dark)", variable=theme_var, value="dark").pack(
            side="left"
        )

        def preview_alpha(*_args) -> None:
            pct = int(round(alpha_var.get() * 100))
            alpha_lbl_var.set(f"{pct}%")
            if dlg.winfo_exists():
                apply_window_alpha(dlg, bool(blur_var.get()), float(alpha_var.get()))

        ttk.Checkbutton(
            tab_ui,
            text="Làm mờ / trong suốt cửa sổ nổi (popup)",
            variable=blur_var,
            command=preview_alpha,
        ).pack(anchor="w", pady=(0, 6))

        alpha_row = tk.Frame(tab_ui, bg=t["surface"])
        alpha_row.pack(fill="x", pady=(0, 16))
        tk.Label(alpha_row, text="Độ mờ popup:", font=("Segoe UI", 9), bg=t["surface"], fg=t["muted"]).pack(
            side="left"
        )
        ttk.Scale(
            alpha_row,
            from_=0.78,
            to=1.0,
            variable=alpha_var,
            orient="horizontal",
            command=preview_alpha,
        ).pack(side="left", fill="x", expand=True, padx=10)
        tk.Label(
            alpha_row,
            textvariable=alpha_lbl_var,
            font=("Consolas", 9, "bold"),
            width=5,
            anchor="e",
            bg=t["surface"],
            fg=t["fg"],
        ).pack(side="right")

        tk.Label(
            tab_ui, text="Ảnh nền tùy chỉnh", font=("Segoe UI", 9, "bold"), bg=t["surface"], fg=t["fg"]
        ).pack(anchor="w")
        bg_row = tk.Frame(tab_ui, bg=t["surface"])
        bg_row.pack(fill="x", pady=(6, 4))

        def choose_bg_image() -> None:
            path = filedialog.askopenfilename(
                title="Chọn ảnh nền (PNG / GIF / JPG)",
                filetypes=[("Hình ảnh", "*.png *.gif *.jpg *.jpeg *.webp"), ("All files", "*.*")],
                parent=dlg,
            )
            if path:
                _photo, err = load_background_photo(path, 800, 500)
                if err:
                    messagebox.showwarning("Ảnh nền", err, parent=dlg)
                    return
                bg_img_var.set(path)
                bg_name_var.set(os.path.basename(path))

        def clear_bg_image() -> None:
            bg_img_var.set("")
            bg_name_var.set("Chưa chọn ảnh")

        tk.Button(
            bg_row,
            text="Chọn ảnh...",
            command=choose_bg_image,
            bg=t["subtle"],
            fg=t["fg"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            relief="flat",
            padx=10,
            pady=4,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            bg_row,
            text="Xóa",
            command=clear_bg_image,
            bg=t["subtle"],
            fg=t["muted"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            relief="flat",
            padx=10,
            pady=4,
            font=("Segoe UI", 8),
            cursor="hand2",
        ).pack(side="left")
        tk.Label(
            tab_ui,
            textvariable=bg_name_var,
            font=("Segoe UI", 8),
            bg=t["surface"],
            fg=t["muted"],
        ).pack(anchor="w", pady=(2, 0))

        # --- Tab 2: Bảo mật ---
        grid = tk.Frame(tab_sec, bg=t["surface"])
        grid.pack(fill="x", pady=(0, 8))

        def add_sec_row(label: str, var: tk.StringVar, pady_b: int = 8) -> None:
            tk.Label(grid, text=label, font=("Segoe UI", 9, "bold"), bg=t["surface"], fg=t["fg"]).pack(
                anchor="w"
            )
            ttk.Entry(grid, textvariable=var).pack(fill="x", pady=(3, pady_b))

        add_sec_row("Tự động khóa sau (phút, 0 = tắt):", auto_var)
        add_sec_row("Tự xóa clipboard sau (giây, 0 = tắt):", clip_var)
        add_sec_row("Tự khóa nếu nhập sai eOTP quá N lần (0 = tắt):", eotp_max_var, pady_b=6)

        ttk.Checkbutton(
            tab_sec, text="Khóa két ngay khi thu nhỏ cửa sổ", variable=lock_min_var
        ).pack(anchor="w", pady=(2, 12))

        eotp_box = tk.Frame(
            tab_sec,
            bg=t["field_bg"],
            bd=0,
            highlightthickness=1,
            highlightbackground=t["border"],
            padx=12,
            pady=10,
        )
        eotp_box.pack(fill="x")
        eotp_status = tk.StringVar(
            value="Mã eOTP (6 số): Đã bật" if self._has_eotp() else "Mã eOTP (6 số): Chưa thiết lập"
        )
        tk.Label(
            eotp_box,
            textvariable=eotp_status,
            font=("Segoe UI", 9, "bold"),
            bg=t["field_bg"],
            fg=t["fg"],
        ).pack(side="left")

        def configure_eotp() -> None:
            def open_new_eotp() -> None:
                def on_new(code: str) -> Optional[str]:
                    try:
                        cur = self.payload.setdefault(
                            "settings", {"autoLockMinutes": 5, "clipboardClearSeconds": 20}
                        )
                        cur["eotp"] = hash_eotp(code)
                        self._save_vault()
                        if dlg.winfo_exists():
                            eotp_status.set("Mã eOTP (6 số): Đã bật")
                            eotp_btn.configure(text="Đổi eOTP")
                        self.status_var.set("Đã cập nhật mã eOTP 6 chữ số trong tệp .evault.")
                        return None
                    except Exception as exc:
                        return str(exc)

                EotpDialog(
                    dlg if dlg.winfo_exists() else self,
                    mode="setup",
                    reason="Nhập mã eOTP 6 chữ số mới để bảo vệ thao tác xem/sao chép.",
                    on_submit=on_new,
                )

            if self._has_eotp():
                def on_verify_old(code: str) -> Optional[str]:
                    cfg = self.payload.get("settings", {}).get("eotp")
                    if not verify_eotp(code, cfg):
                        return "Mã eOTP hiện tại không đúng."
                    self.after(20, open_new_eotp)
                    return None

                EotpDialog(
                    dlg,
                    mode="verify",
                    reason="Xác nhận mã eOTP hiện tại trước khi đổi mã mới.",
                    on_submit=on_verify_old,
                )
            else:
                open_new_eotp()

        eotp_btn = tk.Button(
            eotp_box,
            text="Đổi eOTP" if self._has_eotp() else "Thiết lập",
            command=configure_eotp,
            bg=t["subtle"],
            fg=t["fg"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            relief="flat",
            padx=12,
            pady=4,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        )
        eotp_btn.pack(side="right")

        # Bottom action footer
        footer = tk.Frame(dlg, bg=t["surface"], padx=16, pady=12)
        footer.pack(fill="x", side="bottom")

        def save_settings() -> None:
            try:
                auto_m = max(0, int(auto_var.get().strip() or "0"))
                clip_s = max(0, int(clip_var.get().strip() or "0"))
                eotp_max = max(0, int(eotp_max_var.get().strip() or "0"))
            except ValueError:
                messagebox.showwarning("Giá trị lỗi", "Vui lòng nhập số nguyên hợp lệ.", parent=dlg)
                return

            self.ui_config["theme"] = theme_var.get()
            self.ui_config["modalBlur"] = bool(blur_var.get())
            self.ui_config["modalAlpha"] = round(float(alpha_var.get()), 2)
            self.ui_config["backgroundImage"] = bg_img_var.get().strip()
            save_ui_config(self.ui_config)

            current_settings = dict(self.payload.get("settings", {}))
            current_settings["autoLockMinutes"] = auto_m
            current_settings["clipboardClearSeconds"] = clip_s
            current_settings["eotpMaxAttempts"] = eotp_max
            current_settings["lockOnHidden"] = bool(lock_min_var.get())
            self.payload["settings"] = current_settings
            self._save_vault()
            self._last_activity_ts = time.monotonic()
            self._schedule_idle_check()
            dlg.destroy()
            # Re-render entire workspace so theme & wallpaper apply immediately everywhere
            self._show_main_workspace()
            self.status_var.set(f"Đã lưu cài đặt · giao diện {self.ui_config['theme']} · tự khóa {auto_m}p.")

        tk.Button(
            footer,
            text="Đóng",
            command=dlg.destroy,
            bg=t["subtle"],
            fg=t["fg"],
            activebackground=t["border"],
            activeforeground=t["fg"],
            relief="flat",
            padx=14,
            pady=7,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="right", padx=(8, 0))
        tk.Button(
            footer,
            text="Lưu cài đặt",
            command=save_settings,
            bg=t["accent"],
            fg=t["accent_fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            relief="flat",
            padx=18,
            pady=7,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="right")


if __name__ == "__main__":
    app = Vault39App()
    app.mainloop()
