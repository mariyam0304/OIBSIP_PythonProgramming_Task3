"""
Advanced Password Generator (Tkinter GUI)

Features:
- Choose length (8-128)
- Include uppercase, lowercase, digits, symbols
- Exclude specific characters
- Option to avoid ambiguous characters (O,0,I,1,l,etc.)
- Ensure generated password meets selected security rules
- Clipboard copy of generated password
- Entropy calculation and strength label
- Generate multiple passwords and keep history
- Basic error handling
"""

import tkinter as tk
from tkinter import ttk, messagebox
import secrets
import string
import math
from datetime import datetime

# ---------------------
# Character Sets
# ---------------------
UPPER = string.ascii_uppercase
LOWER = string.ascii_lowercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>/?`~"  # you can customize
AMBIGUOUS = "O0oIl1|"

# ---------------------
# Utility Functions
# ---------------------
def build_pool(use_upper, use_lower, use_digits, use_symbols, exclude_chars, avoid_ambiguous):
    """Construct the allowed character pool based on options."""
    pool = ""
    if use_upper:
        pool += UPPER
    if use_lower:
        pool += LOWER
    if use_digits:
        pool += DIGITS
    if use_symbols:
        pool += SYMBOLS

    # Remove ambiguous characters if requested
    if avoid_ambiguous:
        pool = "".join(ch for ch in pool if ch not in AMBIGUOUS)

    # Remove user-excluded characters
    if exclude_chars:
        pool = "".join(ch for ch in pool if ch not in exclude_chars)

    # Remove duplicates and return as list (secrets.choice uses sequence)
    pool = "".join(sorted(set(pool)))
    return pool

def password_meets_rules(pw, use_upper, use_lower, use_digits, use_symbols):
    """Check generated password meets at least one character from each selected category."""
    if use_upper and not any(c in UPPER for c in pw):
        return False
    if use_lower and not any(c in LOWER for c in pw):
        return False
    if use_digits and not any(c in DIGITS for c in pw):
        return False
    if use_symbols and not any(c in SYMBOLS for c in pw):
        return False
    return True

def estimate_entropy(pool_size, length):
    """Estimate password entropy in bits: length * log2(pool_size)."""
    if pool_size <= 0:
        return 0.0
    return length * math.log2(pool_size)

def strength_label(entropy_bits):
    """Return a strength label from estimated entropy."""
    if entropy_bits < 28:
        return "Very Weak"
    elif entropy_bits < 36:
        return "Weak"
    elif entropy_bits < 60:
        return "Moderate"
    elif entropy_bits < 80:
        return "Strong"
    else:
        return "Very Strong"

# ---------------------
# Password Generation
# ---------------------
def generate_password(length, use_upper, use_lower, use_digits, use_symbols, exclude_chars, avoid_ambiguous, max_attempts=5000):
    """Generate a password that adheres to rules. Raises ValueError if impossible."""
    pool = build_pool(use_upper, use_lower, use_digits, use_symbols, exclude_chars, avoid_ambiguous)
    if not pool:
        raise ValueError("Allowed character pool is empty. Enable at least one character type and avoid excluding all characters.")

    # Quick feasibility check:
    types_required = sum([use_upper, use_lower, use_digits, use_symbols])
    if types_required > length:
        # Not enough length to include at least one of each selected type
        raise ValueError("Password length too short for the selected complexity (need at least one character of each chosen type).")

    pool_size = len(pool)
    # Attempt generation repeated until the password meets the category rules
    for attempt in range(max_attempts):
        # Use secrets.choice for cryptographic randomness
        pw_chars = [secrets.choice(pool) for _ in range(length)]
        pw = "".join(pw_chars)

        if password_meets_rules(pw, use_upper, use_lower, use_digits, use_symbols):
            return pw, pool_size
    # If failed to generate a conforming password in given attempts
    raise RuntimeError("Unable to generate a password meeting all rules after many attempts. Try relaxing exclusions or increasing length.")

# ---------------------
# GUI
# ---------------------
class PasswordGeneratorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Advanced Password Generator")
        self.root.geometry("720x520")
        self.root.resizable(False, False)
        self.create_widgets()
        self.history = []  # list of (password, timestamp)

    def create_widgets(self):
        pad = 10
        frame = ttk.Frame(self.root, padding=pad)
        frame.pack(fill="both", expand=True)

        # Title
        title = ttk.Label(frame, text="Advanced Password Generator", font=("Helvetica", 18, "bold"))
        title.grid(row=0, column=0, columnspan=4, pady=(0, 12))

        # Length
        ttk.Label(frame, text="Password Length:").grid(row=1, column=0, sticky="w")
        self.length_var = tk.IntVar(value=16)
        self.length_spin = ttk.Spinbox(frame, from_=4, to=128, textvariable=self.length_var, width=6)
        self.length_spin.grid(row=1, column=1, sticky="w", padx=(0,10))

        # Complexity Checkbuttons
        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digit_var = tk.BooleanVar(value=True)
        self.symbol_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(frame, text="Include Uppercase (A-Z)", variable=self.upper_var).grid(row=2, column=0, columnspan=2, sticky="w")
        ttk.Checkbutton(frame, text="Include Lowercase (a-z)", variable=self.lower_var).grid(row=2, column=2, columnspan=2, sticky="w")
        ttk.Checkbutton(frame, text="Include Digits (0-9)", variable=self.digit_var).grid(row=3, column=0, columnspan=2, sticky="w")
        ttk.Checkbutton(frame, text="Include Symbols (!@#...)", variable=self.symbol_var).grid(row=3, column=2, columnspan=2, sticky="w")

        # Exclude characters
        ttk.Label(frame, text="Exclude Characters (optional):").grid(row=4, column=0, sticky="w", pady=(8,0))
        self.exclude_entry = ttk.Entry(frame, width=30)
        self.exclude_entry.grid(row=4, column=1, columnspan=3, sticky="w", pady=(8,0))

        # Avoid ambiguous characters
        self.ambig_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(frame, text="Avoid Ambiguous Characters (O,0,l,1, etc.)", variable=self.ambig_var).grid(row=5, column=0, columnspan=3, sticky="w", pady=(5,0))

        # Generate count (multiple)
        ttk.Label(frame, text="Number of Passwords:").grid(row=6, column=0, sticky="w", pady=(8,0))
        self.count_var = tk.IntVar(value=1)
        count_spin = ttk.Spinbox(frame, from_=1, to=10, textvariable=self.count_var, width=5)
        count_spin.grid(row=6, column=1, sticky="w", pady=(8,0))

        # Buttons: Generate, Copy, Clear
        gen_button = ttk.Button(frame, text="Generate Password(s)", command=self.on_generate)
        gen_button.grid(row=7, column=0, columnspan=1, pady=(12,0), sticky="w")

        copy_button = ttk.Button(frame, text="Copy Selected", command=self.copy_selected_to_clipboard)
        copy_button.grid(row=7, column=1, pady=(12,0), sticky="w", padx=(6,0))

        save_button = ttk.Button(frame, text="Save History", command=self.save_history)
        save_button.grid(row=7, column=2, pady=(12,0), sticky="w", padx=(6,0))

        clear_button = ttk.Button(frame, text="Clear History", command=self.clear_history)
        clear_button.grid(row=7, column=3, pady=(12,0), sticky="w", padx=(6,0))

        # Generated password display (listbox for multiple)
        ttk.Label(frame, text="Generated Password(s):").grid(row=8, column=0, sticky="w", pady=(12,0))
        self.pw_listbox = tk.Listbox(frame, height=8, width=70)
        self.pw_listbox.grid(row=9, column=0, columnspan=4, pady=(5,0))
        self.pw_listbox.bind("<Double-Button-1>", self.on_listbox_double_click)

        # Strength/Entropy display
        ttk.Label(frame, text="Estimated Entropy (bits):").grid(row=10, column=0, sticky="w", pady=(12,0))
        self.entropy_var = tk.StringVar(value="0")
        self.entropy_label = ttk.Label(frame, textvariable=self.entropy_var, font=("Helvetica", 10, "bold"))
        self.entropy_label.grid(row=10, column=1, sticky="w", pady=(12,0))

        ttk.Label(frame, text="Strength:").grid(row=10, column=2, sticky="w", pady=(12,0))
        self.strength_var = tk.StringVar(value="N/A")
        self.strength_label = ttk.Label(frame, textvariable=self.strength_var, font=("Helvetica", 10, "bold"))
        self.strength_label.grid(row=10, column=3, sticky="w", pady=(12,0))

        # Footer instructions
        instructions = ("Tip: Double-click a password to copy it to clipboard.\n"
                        "If generation fails, try increasing length or loosening exclusions.")
        ttk.Label(frame, text=instructions, foreground="gray").grid(row=11, column=0, columnspan=4, pady=(10,0))

    # ---------------------
    # Event handlers
    # ---------------------
    def on_generate(self):
        length = int(self.length_var.get())
        count = int(self.count_var.get())
        use_upper = bool(self.upper_var.get())
        use_lower = bool(self.lower_var.get())
        use_digits = bool(self.digit_var.get())
        use_symbols = bool(self.symbol_var.get())
        exclude_chars = self.exclude_entry.get().strip()
        avoid_ambiguous = bool(self.ambig_var.get())

        # Clear listbox for new results
        self.pw_listbox.delete(0, tk.END)

        try:
            # Build pool & estimate entropy using pool size from first attempt
            pool = build_pool(use_upper, use_lower, use_digits, use_symbols, exclude_chars, avoid_ambiguous)
            if not pool:
                messagebox.showerror("Invalid Configuration", "No characters available for password generation. Adjust your settings.")
                return
            pool_size = len(pool)
            ent = estimate_entropy(pool_size, length)
            self.entropy_var.set(f"{ent:.1f}")
            self.strength_var.set(strength_label(ent))

            # Generate multiple passwords
            for _ in range(count):
                pw, _ = generate_password(length, use_upper, use_lower, use_digits, use_symbols, exclude_chars, avoid_ambiguous)
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                display_text = f"{pw}    ({timestamp})"
                self.pw_listbox.insert(tk.END, display_text)
                # also add to history list (store only password & timestamp)
                self.history.append((pw, timestamp))

        except ValueError as ve:
            messagebox.showerror("Configuration Error", str(ve))
        except RuntimeError as re:
            messagebox.showerror("Generation Error", str(re))
        except Exception as e:
            messagebox.showerror("Unexpected Error", f"An unexpected error occurred:\n{e}")

    def on_listbox_double_click(self, event):
        # Copy the clicked item (password) to clipboard
        selection = self.pw_listbox.curselection()
        if not selection:
            return
        idx = selection[0]
        text = self.pw_listbox.get(idx)
        # password is before the first space-group; split by whitespace to be safe
        pw = text.split()[0]
        self.copy_to_clipboard(pw)
        messagebox.showinfo("Copied", "Password copied to clipboard.")

    def copy_to_clipboard(self, text):
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update()  # now it stays on the clipboard after the window is closed
        except Exception as e:
            messagebox.showerror("Clipboard Error", f"Unable to copy to clipboard:\n{e}")

    def copy_selected_to_clipboard(self):
        selection = self.pw_listbox.curselection()
        if not selection:
            messagebox.showwarning("No Selection", "Select a password in the list first (single or multiple).")
            return
        # Allow copying multiple selected items (join with newline)
        items = [self.pw_listbox.get(i).split()[0] for i in selection]
        tocopy = "\n".join(items)
        self.copy_to_clipboard(tocopy)
        messagebox.showinfo("Copied", "Selected password(s) copied to clipboard.")

    def save_history(self):
        if not self.history:
            messagebox.showinfo("No History", "No generated passwords to save.")
            return
        try:
            filename = f"password_history_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            with open(filename, "w", encoding="utf-8") as f:
                for pw, ts in self.history:
                    f.write(f"{ts}\t{pw}\n")
            messagebox.showinfo("Saved", f"History saved to {filename}")
        except Exception as e:
            messagebox.showerror("Save Error", f"Could not save history:\n{e}")

    def clear_history(self):
        if not self.history:
            messagebox.showinfo("No History", "History is already empty.")
            return
        if messagebox.askyesno("Confirm", "Clear generated password history? This cannot be undone."):
            self.history.clear()
            self.pw_listbox.delete(0, tk.END)
            messagebox.showinfo("Cleared", "History cleared.")

# ---------------------
# Run App
# ---------------------
def main():
    root = tk.Tk()
    style = ttk.Style(root)
    # optional: configure theme for nicer look if available
    try:
        style.theme_use("clam")
    except:
        pass
    app = PasswordGeneratorApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()

