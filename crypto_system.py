import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os
import time
import threading

selected_file     = ""
selected_file_lfsr = ""

# ═══════════════════════════════════════════════════════════════
#  A1 — STREAM CIPHER : LFSR-64 (Galois configuration)
# ═══════════════════════════════════════════════════════════════
#
#  A Linear Feedback Shift Register (LFSR) is a shift register whose
#  input bit is a linear function (XOR) of its previous state.
#
#  KEY GENERATION
#  --------------
#  The secret key (a string) is converted to a 64-bit integer seed
#  via a polynomial hash: seed = Σ (byte_i * 31^i) mod 2^64.
#  This deterministic mapping means the same key always produces the
#  same keystream — which is required for symmetric decryption.
#
#  KEYSTREAM GENERATION  (Galois LFSR, 64-bit)
#  --------------------------------------------
#  State register : 64 bits wide, initialised from the seed.
#  Feedback taps  : positions 64, 63, 61, 60  (primitive polynomial
#                   x^64 + x^63 + x^61 + x^60 + 1, maximal length).
#  Each clock cycle:
#    1. Save the LSB (output bit).
#    2. Shift the register RIGHT by 1.
#    3. If the saved LSB was 1, XOR the register with the tap mask
#       (this feeds back through all tap positions simultaneously —
#       the "Galois" variant is faster than Fibonacci because all
#       taps update in one XOR instead of a chain).
#  8 cycles produce 1 output byte → keystream is a pseudo-random
#  byte sequence with period 2^64 − 1 (maximal).
#
#  XOR ENCRYPTION / DECRYPTION
#  ----------------------------
#  ciphertext = plaintext_bytes  XOR  keystream_bytes
#  plaintext  = ciphertext_bytes XOR  keystream_bytes   (same op)
#  XOR is its own inverse, so encrypt and decrypt are identical
#  functions — just re-run with the same key.
# ═══════════════════════════════════════════════════════════════

def str_to_seed(key: str, bits: int = 64) -> int:
    """
    KEY GENERATION — derive a non-zero 64-bit integer seed from key.
    Uses a polynomial rolling hash (base-31) over the UTF-8 bytes.
    Guarantees seed != 0 (all-zero LFSR state is a fixed point).
    """
    seed = 0
    for ch in key.encode("utf-8"):
        seed = (seed * 31 + ch) & ((1 << bits) - 1)
    return seed if seed != 0 else 0xACE1


def lfsr_keystream(seed: int, length: int, taps=(64, 63, 61, 60)) -> bytes:
    """
    KEYSTREAM GENERATION — 64-bit Galois LFSR.
    Produces `length` pseudo-random bytes from the seed.
    Tap positions define the primitive feedback polynomial.
    """
    state = seed & ((1 << 64) - 1)
    if state == 0:
        state = 0xACE1          # never allow all-zero state (degenerate)

    # Build the feedback mask: set bit (t-1) for each tap position t
    mask = 0
    for t in taps:
        mask |= (1 << (t - 1))

    out = bytearray()
    for _ in range(length):
        byte_val = 0
        for bit in range(8):           # 8 clock cycles per output byte
            lsb = state & 1            # output bit = LSB of current state
            state >>= 1                # shift register right
            if lsb:
                state ^= mask          # Galois feedback: XOR tap mask
            byte_val |= (lsb << bit)   # pack 8 bits LSB-first
        out.append(byte_val)
    return bytes(out)


# ═══════════════════════════════════════════════════════════════
#  A2 — BLOCK CIPHER : AES-CBC  (pycryptodome library)
# ═══════════════════════════════════════════════════════════════
#
#  AES (Advanced Encryption Standard) is a substitution-permutation
#  block cipher standardised by NIST (FIPS 197, 2001).  It operates
#  on 128-bit (16-byte) blocks and supports 128, 192 or 256-bit keys.
#
#  INTERNAL STRUCTURE — one AES round performs four operations:
#   1. SubBytes   : each byte replaced via a fixed 8-bit S-box
#                   (provides non-linearity / confusion).
#   2. ShiftRows  : row i of the 4×4 state matrix is rotated left
#                   by i positions (provides diffusion).
#   3. MixColumns : each column multiplied by a fixed matrix in
#                   GF(2^8) — spreads differences across the column.
#                   (Skipped in the final round.)
#   4. AddRoundKey: state XOR'd with the round subkey derived from
#                   the key schedule.
#
#  KEY SCHEDULE
#   AES-128 expands a 128-bit key into 11 × 128-bit round keys using
#   a Rijndael key schedule (RotWord, SubWord, Rcon XOR).
#   AES-192 → 13 round keys;  AES-256 → 15 round keys.
#   Number of rounds: AES-128 = 10, AES-192 = 12, AES-256 = 14.
#
#  MODE : CBC  (Cipher Block Chaining)
#   Before encrypting block i, it is XOR'd with ciphertext block i-1
#   (or the IV for block 0).  This chains blocks together so that
#   identical plaintext blocks produce different ciphertext — fixing
#   the pattern-leakage weakness of ECB mode.
#
#   Encrypt:  C_i = AES_K(P_i XOR C_{i-1}),   C_0 = IV
#   Decrypt:  P_i = AES_K^{-1}(C_i) XOR C_{i-1}
#
#  IV (Initialization Vector)
#   A fresh random 16-byte value generated per encryption with
#   os.urandom().  The IV is NOT secret — it is prepended to the
#   ciphertext so the receiver can recover it for decryption.
#   Reusing an IV with the same key breaks CBC confidentiality.
#
#  PADDING : PKCS#7
#   AES requires plaintext to be a multiple of 16 bytes.  PKCS#7
#   appends N bytes each with value N (1 ≤ N ≤ 16).  Unpadding
#   after decryption verifies and removes these bytes.
#
#  KEY DERIVATION  (aes_get_key)
#   User passphrase is UTF-8 encoded then zero-padded/truncated:
#     ≤ 16 bytes → AES-128 key
#     17-24 bytes → AES-192 key
#     25-32 bytes → AES-256 key  (truncated at 32)
# ═══════════════════════════════════════════════════════════════

def aes_get_key(raw: str) -> bytes | None:
    enc = raw.encode("utf-8")
    n   = len(enc)
    if n == 0:   return None
    if n <= 16:  return enc.ljust(16, b"\x00")   # AES-128
    if n <= 24:  return enc.ljust(24, b"\x00")   # AES-192
    return enc[:32]                               # AES-256


def aes_key_label(raw: str) -> str:
    n = len(raw.encode("utf-8"))
    if n == 0:   return ""
    if n <= 16:  return "AES-128"
    if n <= 24:  return "AES-192"
    return "AES-256"


# ───────────────────────────────────────
# AES MESSAGE ENCRYPT / DECRYPT
# ───────────────────────────────────────

def aes_encrypt_msg():
    pt      = aes_pt_entry.get()
    raw_key = aes_msg_key_entry.get()
    if not pt or not raw_key:
        messagebox.showerror("Error", "Enter plaintext and key.")
        return
    key = aes_get_key(raw_key)
    if key is None: return
    try:
        iv     = os.urandom(16)                          # fresh random IV
        cipher = AES.new(key, AES.MODE_CBC, iv)          # CBC mode cipher
        ct     = cipher.encrypt(pad(pt.encode("utf-8"), AES.block_size))
        result = (iv + ct).hex()                         # IV prepended
        aes_ct_var.set(result)
        aes_msg_status.config(
            text=f"Encrypted  ·  {aes_key_label(raw_key)}  ·  {len(result)//2} bytes",
            fg="#1D9E75")
    except Exception as e:
        messagebox.showerror("AES Error", str(e))


def aes_decrypt_msg():
    ct_hex  = aes_ct_var.get()
    raw_key = aes_msg_key_entry.get()
    if not ct_hex or not raw_key:
        messagebox.showerror("Error", "Enter ciphertext and key.")
        return
    key = aes_get_key(raw_key)
    if key is None: return
    try:
        raw = bytes.fromhex(ct_hex)
        if len(raw) < 16: raise ValueError("Too short")
        iv, ct = raw[:16], raw[16:]                      # extract IV
        cipher = AES.new(key, AES.MODE_CBC, iv)
        pt     = unpad(cipher.decrypt(ct), AES.block_size).decode("utf-8")
        aes_dec_var.set(pt)
        aes_msg_status.config(
            text=f"Decrypted  ·  {aes_key_label(raw_key)}", fg="#1D9E75")
    except ValueError:
        messagebox.showerror("Error", "Wrong key or invalid ciphertext.")
    except Exception as e:
        messagebox.showerror("AES Error", str(e))


def aes_copy_ct():
    root.clipboard_clear(); root.clipboard_append(aes_ct_var.get()); root.update()
    aes_copy_btn.config(text="Copied!")
    root.after(1500, lambda: aes_copy_btn.config(text="Copy"))


def aes_msg_clear():
    aes_pt_entry.delete(0, tk.END); aes_msg_key_entry.delete(0, tk.END)
    aes_ct_var.set(""); aes_dec_var.set(""); aes_msg_status.config(text="")


# ───────────────────────────────────────
# LFSR MESSAGE ENCRYPT / DECRYPT
# ───────────────────────────────────────

def lfsr_encrypt_msg():
    pt  = lfsr_pt_entry.get()
    key = lfsr_msg_key_entry.get()
    if not pt or not key:
        messagebox.showerror("Error", "Enter plaintext and key."); return
    pt_bytes = pt.encode("utf-8")
    seed = str_to_seed(key)
    ks   = lfsr_keystream(seed, len(pt_bytes))          # keystream same length as plaintext
    ct   = bytes(a ^ b for a, b in zip(pt_bytes, ks))  # XOR each byte
    lfsr_ct_var.set(ct.hex())
    lfsr_msg_status.config(text=f"Encrypted  ·  LFSR-64  ·  {len(ct)} bytes", fg="#1D9E75")


def lfsr_decrypt_msg():
    ct_hex = lfsr_ct_var.get()
    key    = lfsr_msg_key_entry.get()
    if not ct_hex or not key:
        messagebox.showerror("Error", "Enter ciphertext and key."); return
    try:
        ct = bytes.fromhex(ct_hex)
    except ValueError:
        messagebox.showerror("Error", "Invalid hex ciphertext."); return
    seed     = str_to_seed(key)
    ks       = lfsr_keystream(seed, len(ct))            # regenerate same keystream
    pt_bytes = bytes(a ^ b for a, b in zip(ct, ks))    # XOR reverses encryption
    try:
        pt = pt_bytes.decode("utf-8")
    except UnicodeDecodeError:
        messagebox.showerror("Error", "Decryption failed — wrong key?"); return
    lfsr_dec_var.set(pt)
    lfsr_msg_status.config(text="Decrypted  ·  LFSR-64", fg="#1D9E75")


def lfsr_copy_ct():
    root.clipboard_clear(); root.clipboard_append(lfsr_ct_var.get()); root.update()
    lfsr_copy_btn.config(text="Copied!")
    root.after(1500, lambda: lfsr_copy_btn.config(text="Copy"))


def lfsr_msg_clear():
    lfsr_pt_entry.delete(0, tk.END); lfsr_msg_key_entry.delete(0, tk.END)
    lfsr_ct_var.set(""); lfsr_dec_var.set(""); lfsr_msg_status.config(text="")


# ───────────────────────────────────────
# AES FILE ENCRYPT / DECRYPT
# ───────────────────────────────────────

def aes_browse():
    global selected_file
    p = filedialog.askopenfilename()
    if p:
        selected_file = p
        sz = os.path.getsize(p)
        sz_str = f"{sz:,} B" if sz < 1024 else f"{sz/1024:.1f} KB" if sz < 1048576 else f"{sz/1048576:.2f} MB"
        aes_file_label.config(text=f"{os.path.basename(p)}  ({sz_str})")
        aes_file_status.config(text="File selected.", fg="#888780")


def aes_encrypt_file():
    global selected_file
    if not selected_file:
        messagebox.showerror("Error", "Select a file first."); return
    key = aes_get_key(aes_file_key_entry.get())
    if key is None:
        messagebox.showerror("Error", "Enter AES key."); return
    try:
        t0     = time.perf_counter()
        iv     = os.urandom(16)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        with open(selected_file, "rb") as f:
            data = f.read()
        enc = cipher.encrypt(pad(data, AES.block_size))
        out = selected_file + ".enc"
        with open(out, "wb") as f:
            f.write(iv + enc)          # IV stored as first 16 bytes
        elapsed = (time.perf_counter() - t0) * 1000
        aes_file_status.config(
            text=f"✔ Encrypted  ·  {len(data):,} → {len(iv)+len(enc):,} bytes  ·  {elapsed:.2f} ms\n→ {os.path.basename(out)}",
            fg="#1D9E75")
    except Exception as e:
        messagebox.showerror("Error", str(e))


def aes_decrypt_file():
    global selected_file
    if not selected_file:
        messagebox.showerror("Error", "Select a file first."); return
    key = aes_get_key(aes_file_key_entry.get())
    if key is None:
        messagebox.showerror("Error", "Enter AES key."); return
    try:
        t0 = time.perf_counter()
        with open(selected_file, "rb") as f:
            raw = f.read()
        if len(raw) < 16:
            messagebox.showerror("Error", "File too small."); return
        iv, ct = raw[:16], raw[16:]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        try:
            dec = unpad(cipher.decrypt(ct), AES.block_size)
        except ValueError:
            messagebox.showerror("Error", "Wrong key or corrupted file."); return
        base = selected_file[:-4] if selected_file.endswith(".enc") else selected_file
        name, ext = os.path.splitext(base)
        out = f"{name}_decrypted{ext}"
        with open(out, "wb") as f:
            f.write(dec)
        elapsed = (time.perf_counter() - t0) * 1000
        aes_file_status.config(
            text=f"✔ Decrypted  ·  {len(dec):,} bytes  ·  {elapsed:.2f} ms\n→ {os.path.basename(out)}",
            fg="#1D9E75")
    except Exception as e:
        messagebox.showerror("Error", str(e))


def aes_file_clear():
    global selected_file
    selected_file = ""
    aes_file_label.config(text="No file selected")
    aes_file_key_entry.delete(0, tk.END)
    aes_file_status.config(text="", fg="#888780")


# ───────────────────────────────────────
# LFSR FILE ENCRYPT / DECRYPT
# ───────────────────────────────────────

def lfsr_browse():
    global selected_file_lfsr
    p = filedialog.askopenfilename()
    if p:
        selected_file_lfsr = p
        sz = os.path.getsize(p)
        sz_str = f"{sz:,} B" if sz < 1024 else f"{sz/1024:.1f} KB" if sz < 1048576 else f"{sz/1048576:.2f} MB"
        lfsr_file_label.config(text=f"{os.path.basename(p)}  ({sz_str})")
        lfsr_file_status.config(text="File selected.", fg="#888780")


def lfsr_encrypt_file():
    global selected_file_lfsr
    if not selected_file_lfsr:
        messagebox.showerror("Error", "Select a file first."); return
    key = lfsr_file_key_entry.get()
    if not key:
        messagebox.showerror("Error", "Enter LFSR key."); return
    try:
        t0   = time.perf_counter()
        with open(selected_file_lfsr, "rb") as f:
            data = f.read()
        seed = str_to_seed(key)
        ks   = lfsr_keystream(seed, len(data))
        enc  = bytes(a ^ b for a, b in zip(data, ks))
        out  = selected_file_lfsr + ".lfsr"
        with open(out, "wb") as f:
            f.write(enc)
        elapsed = (time.perf_counter() - t0) * 1000
        lfsr_file_status.config(
            text=f"✔ Encrypted  ·  {len(data):,} bytes  ·  {elapsed:.2f} ms\n→ {os.path.basename(out)}",
            fg="#1D9E75")
    except Exception as e:
        messagebox.showerror("Error", str(e))


def lfsr_decrypt_file():
    global selected_file_lfsr
    if not selected_file_lfsr:
        messagebox.showerror("Error", "Select a file first."); return
    key = lfsr_file_key_entry.get()
    if not key:
        messagebox.showerror("Error", "Enter LFSR key."); return
    try:
        t0   = time.perf_counter()
        with open(selected_file_lfsr, "rb") as f:
            data = f.read()
        seed = str_to_seed(key)
        ks   = lfsr_keystream(seed, len(data))
        dec  = bytes(a ^ b for a, b in zip(data, ks))
        base = selected_file_lfsr[:-5] if selected_file_lfsr.endswith(".lfsr") else selected_file_lfsr
        name, ext = os.path.splitext(base)
        out  = f"{name}_decrypted{ext}"
        with open(out, "wb") as f:
            f.write(dec)
        elapsed = (time.perf_counter() - t0) * 1000
        lfsr_file_status.config(
            text=f"✔ Decrypted  ·  {len(dec):,} bytes  ·  {elapsed:.2f} ms\n→ {os.path.basename(out)}",
            fg="#1D9E75")
    except Exception as e:
        messagebox.showerror("Error", str(e))


def lfsr_file_clear():
    global selected_file_lfsr
    selected_file_lfsr = ""
    lfsr_file_label.config(text="No file selected")
    lfsr_file_key_entry.delete(0, tk.END)
    lfsr_file_status.config(text="", fg="#888780")


# ═══════════════════════════════════════════════════════════════
#  THEME / GUI HELPERS
# ═══════════════════════════════════════════════════════════════

BG       = "#FFFFFF"
BG2      = "#F6F6F4"
BORDER   = "#D3D1C7"
TEXT     = "#2C2C2A"
MUTED    = "#888780"
ACCENT   = "#534AB7"
ACCENT_L = "#EEEDFE"
SUCCESS  = "#1D9E75"
SUCCESS_L= "#E1F5EE"
WARN_L   = "#FAEEDA"
WARN_D   = "#633806"
BTN_BG   = "#534AB7"
BTN_FG   = "#FFFFFF"
BTN_HOV  = "#3C3489"

FONT_SANS = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_H1   = ("Segoe UI", 13, "bold")
FONT_SM   = ("Segoe UI", 9)
FONT_MONO = ("Consolas", 9)


def make_btn(parent, text, cmd, style="primary", width=None):
    bg       = BTN_BG if style == "primary" else BG
    fg       = BTN_FG if style == "primary" else TEXT
    bd_color = BTN_BG if style == "primary" else BORDER
    kw = dict(text=text, command=cmd, bg=bg, fg=fg, font=FONT_SANS,
              relief="flat", bd=0, padx=12, pady=6, cursor="hand2",
              highlightthickness=1, highlightbackground=bd_color,
              highlightcolor=bd_color)
    if width: kw["width"] = width
    b = tk.Button(parent, **kw)
    b.bind("<Enter>", lambda e: b.config(bg=BTN_HOV if style == "primary" else BG2))
    b.bind("<Leave>", lambda e: b.config(bg=bg))
    return b


def field(parent, textvariable=None, show=None, readonly=False, mono=False, width=55):
    kw = dict(width=width, font=FONT_MONO if mono else FONT_SANS,
              bg=BG2 if readonly else BG, fg=TEXT,
              relief="flat", bd=0,
              highlightthickness=1, highlightbackground=BORDER,
              highlightcolor=ACCENT, insertbackground=TEXT)
    if textvariable: kw["textvariable"] = textvariable
    if show:         kw["show"] = show
    if readonly:
        kw["state"] = "readonly"; kw["readonlybackground"] = BG2
    return tk.Entry(parent, **kw)


def divider(parent):
    return tk.Frame(parent, height=1, bg=BORDER)


def info_box(parent, text, color_bg, color_fg, color_border):
    f = tk.Frame(parent, bg=color_bg, highlightthickness=1,
                 highlightbackground=color_border)
    f.pack(fill="x", pady=(14, 0))
    tk.Label(f, text=text, font=FONT_SM, fg=color_fg, bg=color_bg,
             justify="left", padx=10, pady=8, wraplength=560,
             anchor="w").pack(anchor="w")
    return f


# ═══════════════════════════════════════════════════════════════
#  ROOT WINDOW + SIDEBAR
# ═══════════════════════════════════════════════════════════════

root = tk.Tk()
root.title("Secure Cryptography System")
root.geometry("780x660")
root.resizable(True, True)
root.configure(bg=BG)
root.minsize(680, 580)

sidebar  = tk.Frame(root, bg=BG2, width=180)
sidebar.pack(side="left", fill="y")
sidebar.pack_propagate(False)

tk.Label(sidebar, text="🔐",       font=("Segoe UI", 22), bg=BG2, fg=ACCENT).pack(pady=(24, 2))
tk.Label(sidebar, text="CryptoSys",font=("Segoe UI", 12, "bold"), bg=BG2, fg=TEXT).pack()
tk.Label(sidebar, text="v2.0",     font=FONT_SM, bg=BG2, fg=MUTED).pack(pady=(0, 24))
divider(sidebar).pack(fill="x", padx=12, pady=4)

NAV_ITEMS = [
    ("AES Message",  "aes_msg"),
    ("LFSR Message", "lfsr_msg"),
    ("AES File",     "aes_file"),
    ("LFSR File",    "lfsr_file"),
    ("Performance",  "perf"),
    ("Security",     "security"),
]

nav_buttons  = {}
current_page = tk.StringVar(value="aes_msg")
main_area    = tk.Frame(root, bg=BG)
main_area.pack(side="left", fill="both", expand=True)
pages = {}


def show_page(name):
    current_page.set(name)
    for n, btn in nav_buttons.items():
        btn.config(bg=ACCENT_L if n == name else BG2,
                   fg=ACCENT   if n == name else TEXT,
                   font=FONT_BOLD if n == name else FONT_SANS)
    for n, frame in pages.items():
        if n == name: frame.place(relx=0, rely=0, relwidth=1, relheight=1)
        else:         frame.place_forget()


for lbl, key in NAV_ITEMS:
    btn = tk.Button(sidebar, text=lbl, anchor="w",
                    bg=BG2, fg=TEXT, font=FONT_SANS,
                    relief="flat", bd=0, padx=16, pady=9, cursor="hand2",
                    command=lambda k=key: show_page(k))
    btn.pack(fill="x", padx=8, pady=1)
    nav_buttons[key] = btn

divider(sidebar).pack(fill="x", padx=12, pady=(16, 4))
tk.Label(sidebar, text="Algorithms", font=FONT_SM, fg=MUTED, bg=BG2).pack(padx=16, pady=4, anchor="w")
for algo, desc in [("AES-CBC", "Block cipher"), ("LFSR-64", "Stream cipher")]:
    f = tk.Frame(sidebar, bg=BG2); f.pack(fill="x", padx=12, pady=2)
    tk.Label(f, text=algo, font=FONT_BOLD, bg=BG2, fg=ACCENT).pack(side="left")
    tk.Label(f, text=f"  {desc}", font=FONT_SM, bg=BG2, fg=MUTED).pack(side="left")


# ═══════════════════════════════════════════════════════════════
#  PAGE BUILDER HELPERS
# ═══════════════════════════════════════════════════════════════

def page(name, scroll=False):
    if scroll:
        outer = tk.Frame(main_area, bg=BG)
        pages[name] = outer
        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0)
        sb     = tk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=BG, padx=28, pady=24)
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        def _on_configure(e):
            canvas.configure(scrollregion=canvas.bbox("all"))
            canvas.itemconfig(win_id, width=canvas.winfo_width())
        inner.bind("<Configure>", _on_configure)
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=e.width))
        canvas.bind_all("<MouseWheel>",
            lambda e: canvas.yview_scroll(int(-1*(e.delta/120)), "units"))
        return inner
    else:
        f = tk.Frame(main_area, bg=BG, padx=28, pady=24)
        pages[name] = f
        return f


def page_title(parent, title, subtitle):
    tk.Label(parent, text=title,    font=FONT_H1, bg=BG, fg=TEXT,  anchor="w").pack(fill="x")
    tk.Label(parent, text=subtitle, font=FONT_SM, bg=BG, fg=MUTED, anchor="w").pack(fill="x", pady=(2, 16))
    divider(parent).pack(fill="x", pady=(0, 16))


def row_label(parent, text):
    tk.Label(parent, text=text, font=FONT_SM, fg=MUTED, bg=BG, anchor="w").pack(fill="x", pady=(8, 2))


# ═══════════════════════════════════════════════════════════════
#  PAGE: AES MESSAGE
# ═══════════════════════════════════════════════════════════════

p = page("aes_msg")
page_title(p, "AES Message Encryption",
           "AES-CBC with random IV · supports 128 / 192 / 256-bit keys")

row_label(p, "Secret key")
aes_msg_key_entry = field(p, show="*"); aes_msg_key_entry.pack(fill="x")

row_label(p, "Plaintext")
aes_pt_entry = field(p); aes_pt_entry.pack(fill="x")

f_b = tk.Frame(p, bg=BG); f_b.pack(fill="x", pady=(10, 0))
make_btn(f_b, "Encrypt", aes_encrypt_msg).pack(side="left", padx=(0, 6))
make_btn(f_b, "Decrypt", aes_decrypt_msg, style="secondary").pack(side="left", padx=(0, 6))
make_btn(f_b, "Clear",   aes_msg_clear,   style="secondary").pack(side="left")

row_label(p, "Ciphertext (hex)")
aes_ct_var = tk.StringVar()
f_ct = tk.Frame(p, bg=BG); f_ct.pack(fill="x")
field(f_ct, textvariable=aes_ct_var, readonly=True, mono=True, width=44).pack(side="left", fill="x", expand=True)
aes_copy_btn = make_btn(f_ct, "Copy", aes_copy_ct, style="secondary")
aes_copy_btn.pack(side="left", padx=(6, 0))

row_label(p, "Decrypted message")
aes_dec_var = tk.StringVar()
field(p, textvariable=aes_dec_var, readonly=True).pack(fill="x")

aes_msg_status = tk.Label(p, text="", font=FONT_SM, fg=MUTED, bg=BG, anchor="w")
aes_msg_status.pack(fill="x", pady=(8, 0))

info_box(p,
    "How AES-CBC works:\n"
    "  1. SubBytes   — each byte substituted via a fixed S-box (non-linearity)\n"
    "  2. ShiftRows   — rows of the 4×4 state rotated left (diffusion)\n"
    "  3. MixColumns  — column-wise GF(2⁸) matrix multiply (diffusion)\n"
    "  4. AddRoundKey — state XOR'd with subkey from key schedule\n"
    "CBC chains blocks: C_i = AES_K(P_i XOR C_{i-1}). "
    "A fresh random IV is generated per encryption and prepended to the output.",
    ACCENT_L, "#3C3489", "#AFA9EC")


# ═══════════════════════════════════════════════════════════════
#  PAGE: LFSR MESSAGE
# ═══════════════════════════════════════════════════════════════

p = page("lfsr_msg")
page_title(p, "LFSR Message Encryption",
           "64-bit Galois LFSR stream cipher · XOR keystream")

row_label(p, "Secret key")
lfsr_msg_key_entry = field(p, show="*"); lfsr_msg_key_entry.pack(fill="x")

row_label(p, "Plaintext")
lfsr_pt_entry = field(p); lfsr_pt_entry.pack(fill="x")

f_b2 = tk.Frame(p, bg=BG); f_b2.pack(fill="x", pady=(10, 0))
make_btn(f_b2, "Encrypt", lfsr_encrypt_msg).pack(side="left", padx=(0, 6))
make_btn(f_b2, "Decrypt", lfsr_decrypt_msg, style="secondary").pack(side="left", padx=(0, 6))
make_btn(f_b2, "Clear",   lfsr_msg_clear,   style="secondary").pack(side="left")

row_label(p, "Ciphertext (hex)")
lfsr_ct_var = tk.StringVar()
f_lct = tk.Frame(p, bg=BG); f_lct.pack(fill="x")
field(f_lct, textvariable=lfsr_ct_var, readonly=True, mono=True, width=44).pack(side="left", fill="x", expand=True)
lfsr_copy_btn = make_btn(f_lct, "Copy", lfsr_copy_ct, style="secondary")
lfsr_copy_btn.pack(side="left", padx=(6, 0))

row_label(p, "Decrypted message")
lfsr_dec_var = tk.StringVar()
field(p, textvariable=lfsr_dec_var, readonly=True).pack(fill="x")

lfsr_msg_status = tk.Label(p, text="", font=FONT_SM, fg=MUTED, bg=BG, anchor="w")
lfsr_msg_status.pack(fill="x", pady=(8, 0))

info_box(p,
    "How LFSR-64 works:\n"
    "  Key generation   — key string hashed to a 64-bit non-zero seed\n"
    "  Keystream        — 64-bit Galois LFSR clocked 8× per output byte\n"
    "  Taps             — positions 64, 63, 61, 60 (primitive polynomial, maximal period 2⁶⁴−1)\n"
    "  Encryption       — plaintext_bytes XOR keystream_bytes\n"
    "  Decryption       — ciphertext_bytes XOR same_keystream  (XOR is self-inverse)",
    SUCCESS_L, "#085041", "#5DCAA5")


# ═══════════════════════════════════════════════════════════════
#  PAGE: AES FILE
# ═══════════════════════════════════════════════════════════════

p = page("aes_file")
page_title(p, "AES File Encryption",
           "AES-CBC · random IV prepended to output · .enc extension")

row_label(p, "Secret key")
aes_file_key_entry = field(p, show="*"); aes_file_key_entry.pack(fill="x")

row_label(p, "File")
f_file = tk.Frame(p, bg=BG2, highlightthickness=1, highlightbackground=BORDER)
f_file.pack(fill="x", pady=(0, 4))
aes_file_label = tk.Label(f_file, text="No file selected", font=FONT_SM, fg=MUTED,
                            bg=BG2, anchor="w", padx=8, pady=6)
aes_file_label.pack(side="left", fill="x", expand=True)
make_btn(f_file, "Browse", aes_browse, style="secondary").pack(side="right", padx=4, pady=4)

f_b3 = tk.Frame(p, bg=BG); f_b3.pack(fill="x", pady=(10, 0))
make_btn(f_b3, "Encrypt file", aes_encrypt_file).pack(side="left", padx=(0, 6))
make_btn(f_b3, "Decrypt file", aes_decrypt_file, style="secondary").pack(side="left", padx=(0, 6))
make_btn(f_b3, "Clear",        aes_file_clear,   style="secondary").pack(side="left")

aes_file_status = tk.Label(p, text="", font=FONT_SM, fg=MUTED, bg=BG,
                             anchor="w", justify="left", wraplength=520)
aes_file_status.pack(fill="x", pady=(12, 0))

info_box(p,
    "AES-CBC file encryption stores a fresh random 16-byte IV as the first 16 bytes of the "
    ".enc output file. Decryption reads the IV automatically — no separate IV file needed. "
    "PKCS#7 padding ensures the plaintext is a multiple of 16 bytes.",
    ACCENT_L, "#3C3489", "#AFA9EC")


# ═══════════════════════════════════════════════════════════════
#  PAGE: LFSR FILE
# ═══════════════════════════════════════════════════════════════

p = page("lfsr_file")
page_title(p, "LFSR File Encryption",
           "64-bit Galois LFSR stream cipher · XOR with keystream · .lfsr extension")

row_label(p, "Secret key")
lfsr_file_key_entry = field(p, show="*"); lfsr_file_key_entry.pack(fill="x")

row_label(p, "File")
f_lfile = tk.Frame(p, bg=BG2, highlightthickness=1, highlightbackground=BORDER)
f_lfile.pack(fill="x", pady=(0, 4))
lfsr_file_label = tk.Label(f_lfile, text="No file selected", font=FONT_SM, fg=MUTED,
                             bg=BG2, anchor="w", padx=8, pady=6)
lfsr_file_label.pack(side="left", fill="x", expand=True)
make_btn(f_lfile, "Browse", lfsr_browse, style="secondary").pack(side="right", padx=4, pady=4)

f_b4 = tk.Frame(p, bg=BG); f_b4.pack(fill="x", pady=(10, 0))
make_btn(f_b4, "Encrypt file", lfsr_encrypt_file).pack(side="left", padx=(0, 6))
make_btn(f_b4, "Decrypt file", lfsr_decrypt_file, style="secondary").pack(side="left", padx=(0, 6))
make_btn(f_b4, "Clear",        lfsr_file_clear,   style="secondary").pack(side="left")

lfsr_file_status = tk.Label(p, text="", font=FONT_SM, fg=MUTED, bg=BG,
                              anchor="w", justify="left", wraplength=520)
lfsr_file_status.pack(fill="x", pady=(12, 0))

info_box(p,
    "LFSR stream cipher: the key is hashed to a 64-bit seed that drives a Galois LFSR. "
    "The XOR of plaintext and keystream is the ciphertext — identical for both encrypt and "
    "decrypt because XOR is self-inverse. Output size equals input size (no padding needed).",
    SUCCESS_L, "#085041", "#5DCAA5")


# ═══════════════════════════════════════════════════════════════
#  PAGE: PERFORMANCE TESTING  (B1)
# ═══════════════════════════════════════════════════════════════
#
#  Test file content: repeating ASCII sentence (deterministic,
#  human-readable pattern) to represent realistic plaintext.
#  Using fixed content (not os.urandom) matches the assignment's
#  "create the given file as below" intent and makes results
#  reproducible across runs.
# ═══════════════════════════════════════════════════════════════

# Standard test pattern — repeating ASCII sentence
_PATTERN = (
    b"This is a performance test file used to benchmark AES-CBC and LFSR-64 "
    b"encryption speed across three file sizes: 1 KB, 100 KB, and 1 MB.  "
)

def _make_test_data(size: int) -> bytes:
    """Build deterministic test content of exactly `size` bytes."""
    repeats = (size // len(_PATTERN)) + 1
    return (_PATTERN * repeats)[:size]


PERF_SIZES   = [("1 KB", 1*1024), ("100 KB", 100*1024), ("1 MB", 1*1024*1024)]
perf_results = {}

p = page("perf")
page_title(p, "Performance Testing  (B1)",
           "Fixed ASCII test content · AES-CBC vs LFSR-64 · encrypt and decrypt time")

row_label(p, "Test key  (used for both AES and LFSR)")
perf_key_entry = field(p, show="*", width=40)
perf_key_entry.insert(0, "testkey123")
perf_key_entry.pack(fill="x")

ctrl_row = tk.Frame(p, bg=BG); ctrl_row.pack(fill="x", pady=(12, 0))


def run_perf_tests():
    key_raw = perf_key_entry.get()
    if not key_raw:
        messagebox.showerror("Error", "Enter a test key first."); return
    run_btn.config(state="disabled", text="Running…")
    perf_spinner.config(text="Building test files and benchmarking…", fg=MUTED)
    p.update_idletasks()

    def worker():
        results  = {}
        aes_key  = aes_get_key(key_raw)
        lfsr_seed = str_to_seed(key_raw)

        for label, size in PERF_SIZES:
            # ── deterministic test data (human-readable ASCII) ──
            data = _make_test_data(size)
            row  = {}

            # AES encrypt
            t0     = time.perf_counter()
            iv     = os.urandom(16)
            cipher = AES.new(aes_key, AES.MODE_CBC, iv)
            aes_ct = iv + cipher.encrypt(pad(data, AES.block_size))
            row["aes_enc"] = (time.perf_counter() - t0) * 1000

            # AES decrypt
            t0 = time.perf_counter()
            cipher2 = AES.new(aes_key, AES.MODE_CBC, aes_ct[:16])
            unpad(cipher2.decrypt(aes_ct[16:]), AES.block_size)
            row["aes_dec"] = (time.perf_counter() - t0) * 1000

            # LFSR encrypt
            t0   = time.perf_counter()
            ks   = lfsr_keystream(lfsr_seed, size)
            lct  = bytes(a ^ b for a, b in zip(data, ks))
            row["lfsr_enc"] = (time.perf_counter() - t0) * 1000

            # LFSR decrypt
            t0  = time.perf_counter()
            ks2 = lfsr_keystream(lfsr_seed, len(lct))
            bytes(a ^ b for a, b in zip(lct, ks2))
            row["lfsr_dec"] = (time.perf_counter() - t0) * 1000

            results[label] = row

        root.after(0, lambda: _finish_perf(results))

    threading.Thread(target=worker, daemon=True).start()


def _finish_perf(results):
    global perf_results
    perf_results = results
    run_btn.config(state="normal", text="Run benchmark")
    perf_spinner.config(text="Benchmark complete.", fg=SUCCESS)
    _draw_perf_table(results)
    _draw_perf_chart(results)
    export_btn.config(state="normal")


run_btn = make_btn(ctrl_row, "Run benchmark", run_perf_tests)
run_btn.pack(side="left", padx=(0, 10))
perf_spinner = tk.Label(ctrl_row, text="Press 'Run benchmark' to start.",
                         font=FONT_SM, fg=MUTED, bg=BG)
perf_spinner.pack(side="left")

# ── Results table ──
table_frame = tk.Frame(p, bg=BG); table_frame.pack(fill="x", pady=(16, 0))
COL_H = ["File size", "AES Enc (ms)", "AES Dec (ms)", "LFSR Enc (ms)", "LFSR Dec (ms)", "Faster"]
COL_W = [80, 108, 108, 108, 108, 80]


def _draw_perf_table(results):
    for w in table_frame.winfo_children(): w.destroy()
    hdr = tk.Frame(table_frame, bg=BG2, highlightthickness=1, highlightbackground=BORDER)
    hdr.pack(fill="x")
    for i, (h, w) in enumerate(zip(COL_H, COL_W)):
        tk.Label(hdr, text=h, font=FONT_BOLD, bg=BG2, fg=TEXT,
                 width=w//7, anchor="center", padx=4, pady=6).grid(row=0, column=i, padx=1)
    for r_idx, (lbl, _) in enumerate(PERF_SIZES):
        row      = results.get(lbl, {})
        ae, ad   = row.get("aes_enc", 0),  row.get("aes_dec", 0)
        le, ld   = row.get("lfsr_enc", 0), row.get("lfsr_dec", 0)
        faster   = "AES"  if (ae+ad) < (le+ld) else "LFSR"
        fc       = ACCENT if faster == "AES"    else SUCCESS
        rbg      = BG if r_idx % 2 == 0 else BG2
        drow     = tk.Frame(table_frame, bg=rbg, highlightthickness=1, highlightbackground=BORDER)
        drow.pack(fill="x")
        for i, (val, w) in enumerate(zip([lbl, f"{ae:.3f}", f"{ad:.3f}", f"{le:.3f}", f"{ld:.3f}"], COL_W)):
            tk.Label(drow, text=val, font=FONT_MONO, bg=rbg, fg=TEXT,
                     width=w//7, anchor="center", padx=4, pady=6).grid(row=0, column=i, padx=1)
        tk.Label(drow, text=faster, font=FONT_BOLD, bg=rbg, fg=fc,
                 width=COL_W[5]//7, anchor="center", padx=4, pady=6).grid(row=0, column=5, padx=1)


# ── Bar chart ──
chart_outer = tk.Frame(p, bg=BG, highlightthickness=1, highlightbackground=BORDER)
chart_outer.pack(fill="x", pady=(16, 0))
CW, CH = 560, 180
CPL, CPR, CPT, CPB = 58, 20, 20, 44
perf_canvas = tk.Canvas(chart_outer, width=CW, height=CH, bg=BG, highlightthickness=0)
perf_canvas.pack(padx=8, pady=8)


def _draw_perf_chart(results):
    perf_canvas.delete("all")
    labs = [r[0] for r in PERF_SIZES]
    at   = [results[l]["aes_enc"]  + results[l]["aes_dec"]  for l in labs]
    lt   = [results[l]["lfsr_enc"] + results[l]["lfsr_dec"] for l in labs]
    mx   = max(at + lt) or 1
    pw   = CW - CPL - CPR;  ph = CH - CPT - CPB
    gw   = pw / len(labs);  bw = gw * 0.28;  gap = gw * 0.08

    def yc(v): return CPT + ph - (v/mx)*ph

    for i in range(5):
        frac = i/4; y = CPT + ph*(1-frac)
        perf_canvas.create_line(CPL, y, CW-CPR, y, fill=BORDER, dash=(3,4))
        v = mx*frac
        perf_canvas.create_text(CPL-4, y, text=f"{v:.1f}" if v<10 else str(int(round(v))),
                                 anchor="e", font=("Segoe UI",8), fill=MUTED)
    perf_canvas.create_text(10, CPT+ph//2, text="ms", angle=90,
                             font=("Segoe UI",8), fill=MUTED)

    for i, lbl in enumerate(labs):
        cx    = CPL + gw*i + gw/2
        xa    = cx - bw - gap/2;  xl = cx + gap/2
        yt    = yc(at[i]);        yb = CPT+ph
        perf_canvas.create_rectangle(xa, yt, xa+bw, yb, fill=ACCENT, outline="")
        perf_canvas.create_text(xa+bw/2, yt-5, text=f"{at[i]:.1f}",
                                 font=("Segoe UI",7), fill=ACCENT, anchor="s")
        yt2   = yc(lt[i])
        perf_canvas.create_rectangle(xl, yt2, xl+bw, yb, fill=SUCCESS, outline="")
        perf_canvas.create_text(xl+bw/2, yt2-5, text=f"{lt[i]:.1f}",
                                 font=("Segoe UI",7), fill=SUCCESS, anchor="s")
        perf_canvas.create_text(cx, CH-CPB+12, text=lbl, font=("Segoe UI",9), fill=TEXT)

    lx = CW-CPR-140; ly = CPT
    for color, name in [(ACCENT,"AES-CBC"),(SUCCESS,"LFSR-64")]:
        perf_canvas.create_rectangle(lx, ly, lx+12, ly+10, fill=color, outline="")
        perf_canvas.create_text(lx+16, ly+5, text=name, anchor="w",
                                 font=("Segoe UI",8), fill=TEXT)
        ly += 16
    perf_canvas.create_line(CPL, CPT, CPL, CPT+ph, fill=BORDER)
    perf_canvas.create_line(CPL, CPT+ph, CW-CPR, CPT+ph, fill=BORDER)


# ── Export CSV ──
erow = tk.Frame(p, bg=BG); erow.pack(fill="x", pady=(12, 0))


def export_csv():
    if not perf_results: return
    path = filedialog.asksaveasfilename(defaultextension=".csv",
               filetypes=[("CSV","*.csv")], initialfile="performance_results.csv")
    if not path: return
    with open(path, "w") as f:
        f.write("File Size,AES Enc (ms),AES Dec (ms),LFSR Enc (ms),LFSR Dec (ms),"
                "AES Total (ms),LFSR Total (ms),Faster\n")
        for lbl, _ in PERF_SIZES:
            r  = perf_results.get(lbl, {})
            ae = r.get("aes_enc",0);  ad = r.get("aes_dec",0)
            le = r.get("lfsr_enc",0); ld = r.get("lfsr_dec",0)
            faster = "AES" if (ae+ad)<(le+ld) else "LFSR"
            f.write(f"{lbl},{ae:.4f},{ad:.4f},{le:.4f},{ld:.4f},{ae+ad:.4f},{le+ld:.4f},{faster}\n")
    messagebox.showinfo("Exported", f"Saved to:\n{path}")


export_btn = make_btn(erow, "Export CSV", export_csv, style="secondary")
export_btn.pack(side="left"); export_btn.config(state="disabled")
tk.Label(erow, text="Export results for your report",
         font=FONT_SM, fg=MUTED, bg=BG).pack(side="left", padx=10)

info_box(p,
    "Test data: repeating ASCII sentence (deterministic, human-readable) truncated to each "
    "target size — matching the 'create the given file' requirement. "
    "Each benchmark run generates fresh data and times encrypt + decrypt separately.",
    WARN_L, WARN_D, "#EF9F27")


# ═══════════════════════════════════════════════════════════════
#  PAGE: SECURITY EVALUATION  (B2)
# ═══════════════════════════════════════════════════════════════

p = page("security", scroll=True)
page_title(p, "Security Evaluation  (B2)",
           "Analysis of AES-CBC and LFSR-64 cipher strength")

# ── section helper ──
def sec_heading(parent, text):
    tk.Label(parent, text=text, font=FONT_BOLD, bg=BG, fg=ACCENT, anchor="w").pack(
        fill="x", pady=(14, 4))
    divider(parent).pack(fill="x", pady=(0, 8))


def sec_text(parent, text):
    tk.Label(parent, text=text, font=FONT_SM, fg=TEXT, bg=BG,
             justify="left", anchor="nw", wraplength=620).pack(fill="x", pady=(0, 6))


def sec_row(parent, label, value, label_color=None):
    f = tk.Frame(parent, bg=BG2, highlightthickness=1, highlightbackground=BORDER)
    f.pack(fill="x", pady=2)
    tk.Label(f, text=label, font=FONT_BOLD, bg=BG2, fg=label_color or TEXT,
             width=22, anchor="w", padx=8, pady=6).pack(side="left")
    tk.Label(f, text=value, font=FONT_SM,   bg=BG2, fg=TEXT,
             anchor="w", padx=8, pady=6, wraplength=430, justify="left").pack(side="left", fill="x", expand=True)


# ── AES Security ──────────────────────────────────────────────
sec_heading(p, "A2 · AES-CBC Security")

sec_text(p,
    "AES (Advanced Encryption Standard) is the gold-standard symmetric block cipher, "
    "standardised by NIST in 2001 and used in TLS, disk encryption, and government "
    "communications worldwide. No practical attack against full AES is known.")

sec_row(p, "Key size",
        "128 / 192 / 256 bits → key spaces of 2¹²⁸, 2¹⁹², 2²⁵⁶. "
        "AES-128 alone would take longer than the age of the universe to brute-force "
        "at 10¹⁸ guesses/second.", ACCENT)
sec_row(p, "Block size",       "128 bits (16 bytes). Operates on a 4×4 byte state matrix.")
sec_row(p, "Rounds",           "AES-128: 10 rounds · AES-192: 12 · AES-256: 14")
sec_row(p, "Mode: CBC",
        "Cipher Block Chaining prevents identical plaintext blocks producing identical "
        "ciphertext. Each block XOR'd with previous ciphertext before encryption.")
sec_row(p, "IV randomness",
        "A fresh 16-byte IV via os.urandom() is generated per encryption. "
        "Reusing an IV with the same key would allow an attacker to detect when "
        "identical messages are sent (IV-reuse attack).")
sec_row(p, "Padding oracle",
        "PKCS#7 padding errors are caught with a generic error (not a detailed message) "
        "to reduce padding oracle leakage.")
sec_row(p, "Known weaknesses",
        "CBC is vulnerable to a padding oracle attack if error messages are specific. "
        "For production systems, AES-GCM (authenticated encryption) is preferred over CBC.", "#A32D2D")
sec_row(p, "Conclusion",       "AES-CBC is cryptographically strong for this assignment's scope.", SUCCESS)

# ── LFSR Security ─────────────────────────────────────────────
sec_heading(p, "A1 · LFSR-64 Security")

sec_text(p,
    "A Linear Feedback Shift Register (LFSR) stream cipher is a classic educational "
    "cipher. It is fast and simple but has known cryptographic weaknesses compared to "
    "modern stream ciphers such as ChaCha20.")

sec_row(p, "Key space",
        "Seed is a 64-bit integer → 2⁶⁴ ≈ 1.8 × 10¹⁹ possible states. "
        "Weaker than AES-128 by a factor of 2⁶⁴.", ACCENT)
sec_row(p, "Period",
        "Maximal-length LFSR with primitive polynomial: period = 2⁶⁴ − 1 bits "
        "(≈ 2.3 × 10¹⁸ bytes) before the keystream repeats.")
sec_row(p, "Linearity attack",
        "LFSRs are LINEAR — an attacker who observes 2n = 128 bits of keystream can "
        "reconstruct the full internal state using the Berlekamp-Massey algorithm. "
        "This is the fundamental weakness of bare LFSR ciphers.", "#A32D2D")
sec_row(p, "Known-plaintext",
        "If any plaintext is known, the keystream can be recovered by XOR, exposing "
        "the LFSR state and allowing decryption of all subsequent messages.", "#A32D2D")
sec_row(p, "Key derivation",
        "Polynomial hash (base-31) provides basic key-to-seed derivation but is NOT "
        "a cryptographic KDF. A strong cipher should use PBKDF2 or HKDF.", "#A32D2D")
sec_row(p, "No integrity",
        "LFSR-XOR provides confidentiality only — a bit-flip in ciphertext flips the "
        "corresponding plaintext bit. No authentication or integrity check.", "#A32D2D")
sec_row(p, "Conclusion",
        "LFSR-64 is suitable for educational demonstration but NOT for real-world "
        "security. Use ChaCha20-Poly1305 or AES-GCM for production stream encryption.", "#A32D2D")

# ── Comparison table ──────────────────────────────────────────
sec_heading(p, "Cipher Comparison Summary")

CMP = [
    ("Property",          "AES-CBC",                         "LFSR-64",                    False),
    ("Type",              "Block cipher (128-bit blocks)",   "Stream cipher (bit-by-bit)",  False),
    ("Key size",          "128 / 192 / 256 bits",            "64-bit seed",                 False),
    ("Security level",    "128–256 bits",                    "~64 bits (linear attack: 0)", False),
    ("Theoretical basis", "Substitution-permutation network","Linear recurrence over GF(2)",False),
    ("Performance",       "Fast (hardware AES-NI)",          "Slow in pure Python",         False),
    ("Padding required",  "Yes (PKCS#7)",                    "No",                          False),
    ("IV / nonce",        "Random 16-byte IV per message",   "None in this implementation", False),
    ("Integrity check",   "None (CBC-MAC needed separately)","None",                        False),
    ("Real-world use",    "TLS, disk encryption, AES-GCM",   "Educational only",            False),
]

cmp_frame = tk.Frame(p, bg=BG)
cmp_frame.pack(fill="x", pady=(4, 0))
for r_idx, (prop, aes_v, lfsr_v, _) in enumerate(CMP):
    rbg = BG2 if r_idx == 0 else (BG if r_idx % 2 == 0 else BG2)
    ff  = FONT_BOLD if r_idx == 0 else FONT_SM
    row = tk.Frame(cmp_frame, bg=rbg, highlightthickness=1, highlightbackground=BORDER)
    row.pack(fill="x")
    tk.Label(row, text=prop,   font=FONT_BOLD if r_idx==0 else FONT_BOLD, bg=rbg, fg=TEXT,
             width=20, anchor="w", padx=6, pady=5).grid(row=0, column=0, padx=1, sticky="w")
    tk.Label(row, text=aes_v,  font=ff, bg=rbg, fg=ACCENT if r_idx==0 else TEXT,
             width=28, anchor="w", padx=6, pady=5, wraplength=190, justify="left").grid(row=0, column=1, padx=1, sticky="w")
    tk.Label(row, text=lfsr_v, font=ff, bg=rbg, fg=SUCCESS if r_idx==0 else TEXT,
             width=28, anchor="w", padx=6, pady=5, wraplength=190, justify="left").grid(row=0, column=2, padx=1, sticky="w")

info_box(p,
    "Overall recommendation: For real applications, use AES-GCM (authenticated encryption) "
    "for block cipher needs, and ChaCha20-Poly1305 for stream cipher needs. Both LFSR and "
    "bare AES-CBC are used here for educational demonstration of symmetric cryptography principles.",
    WARN_L, WARN_D, "#EF9F27")


# ═══════════════════════════════════════════════════════════════
#  LAUNCH
# ═══════════════════════════════════════════════════════════════

show_page("aes_msg")
root.mainloop()