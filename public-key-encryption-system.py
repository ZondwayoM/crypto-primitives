"""
Merkle-Hellman Knapsack Cryptosystem - Interactive GUI

Educational implementation of the 1978 Merkle-Hellman public-key cryptosystem.
This was one of the first practical asymmetric encryption schemes, predating RSA.
"""

import random
import math
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox


# Use cryptographically secure random number generator
rng = random.SystemRandom()


# =============================================================================
# CRYPTOGRAPHIC PRIMITIVES
# =============================================================================

def miller_rabin(n, k=10):
    """
    Miller-Rabin primality test.
    Returns True if n is probably prime, False if definitely composite.
    
    With k=10 rounds, probability of false positive is < 4^(-10)
    """
    if n < 2:
        return False
    
    # Handle small primes directly
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31]
    if n in small_primes:
        return True
    if any(n % p == 0 for p in small_primes):
        return False

    # Factor out powers of 2 from n-1
    # Write n-1 as 2^r * d where d is odd
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    # Witness loop
    for _ in range(k):
        a = rng.randint(2, n - 2)
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
            
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # composite
    
    return True  # probably prime


def find_next_prime(start):
    """Find the smallest prime >= start."""
    if start <= 2:
        return 2
    candidate = start if start % 2 == 1 else start + 1
    while not miller_rabin(candidate):
        candidate += 2
    return candidate


def generate_superincreasing_seq(length):
    """
    Generate a superincreasing sequence of given length.
    
    A sequence is superincreasing if each element is greater than
    the sum of all preceding elements. This property allows for
    efficient O(n) solution of the subset sum problem.
    """
    seq = []
    running_total = 0
    
    for i in range(length):
        if i == 0:
            val = rng.randint(1, 100)
        else:
            # Must be strictly greater than sum of all previous
            val = rng.randint(running_total + 1, running_total + 1000)
        seq.append(val)
        running_total += val
    
    return seq


def generate_keys(key_bits):
    """
    Generate a Merkle-Hellman keypair.
    
    Returns:
        public_key: list of integers (the knapsack)
        private_key: tuple (superincreasing_seq, modulus, multiplier)
    """
    # Private key: superincreasing sequence
    priv_seq = generate_superincreasing_seq(key_bits)
    
    # Choose modulus q > sum of sequence
    # Since sequence is superincreasing, last element > sum of others
    # So 2 * last_element > total sum
    q = find_next_prime(2 * priv_seq[-1] + 1)
    
    # Choose multiplier w coprime to q
    w = rng.randint(2, q - 1)
    while math.gcd(w, q) != 1:
        w = rng.randint(2, q - 1)
    
    # Public key: h_i = (w * e_i) mod q
    # This "hides" the superincreasing structure
    pub_key = [(w * e) % q for e in priv_seq]
    
    return pub_key, (priv_seq, q, w)


def string_to_bitblocks(text, block_size):
    """Convert UTF-8 string to list of bit blocks."""
    raw_bytes = text.encode('utf-8')
    
    # Convert bytes to bits
    bits = []
    for byte in raw_bytes:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    
    # Split into blocks, padding last block with zeros if needed
    blocks = []
    for i in range(0, len(bits), block_size):
        block = bits[i:i + block_size]
        if len(block) < block_size:
            block += [0] * (block_size - len(block))
        blocks.append(block)
    
    return blocks


def bitblocks_to_string(blocks):
    """Convert bit blocks back to UTF-8 string."""
    # Flatten all bits
    all_bits = []
    for block in blocks:
        all_bits.extend(block)
    
    # Convert bits to bytes
    result_bytes = []
    for i in range(0, len(all_bits) - 7, 8):
        byte_val = 0
        for j in range(8):
            byte_val = (byte_val << 1) | all_bits[i + j]
        result_bytes.append(byte_val)
    
    return bytes(result_bytes).decode('utf-8', errors='replace')


def encrypt_block(pub_key, bits):
    """
    Encrypt a single block of bits.
    Ciphertext c = sum of h_i where message bit m_i = 1
    """
    return sum(pub_key[i] * bits[i] for i in range(len(pub_key)))


def decrypt_block(priv_key, ciphertext):
    """
    Decrypt a single ciphertext value.
    
    1. Compute c' = c * w^(-1) mod q
    2. Solve subset sum on superincreasing sequence (greedy algorithm)
    """
    seq, q, w = priv_key
    
    # Undo the multiplication by w
    w_inverse = pow(w, -1, q)
    c_prime = (ciphertext * w_inverse) % q
    
    # Greedy subset sum - works because sequence is superincreasing
    bits = [0] * len(seq)
    remainder = c_prime
    
    for i in range(len(seq) - 1, -1, -1):
        if remainder >= seq[i]:
            bits[i] = 1
            remainder -= seq[i]
    
    return bits


# =============================================================================
# GUI APPLICATION
# =============================================================================

class MerkleHellmanGUI:
    
    def __init__(self, root):
        self.root = root
        self.root.title("Merkle-Hellman Cryptosystem")
        self.root.geometry("900x700")
        self.root.minsize(800, 600)
        
        # Application state
        self.public_key = None
        self.private_key = None
        self.ciphertext_blocks = None
        self.key_size = tk.IntVar(value=64)
        
        # Color scheme (dark theme)
        self.colors = {
            'bg': '#0f172a',
            'panel': '#1e293b',
            'border': '#334155',
            'accent': '#10b981',
            'accent_dark': '#059669',
            'text': '#f1f5f9',
            'text_muted': '#94a3b8',
            'error': '#ef4444',
            'warning': '#f59e0b',
            'input': '#0f172a',
        }
        
        self._setup_styles()
        self._build_interface()
    
    def _setup_styles(self):
        """Configure ttk widget styles."""
        self.root.configure(bg=self.colors['bg'])
        
        style = ttk.Style()
        style.theme_use('clam')
        
        # Frame styles
        style.configure('Panel.TFrame', background=self.colors['panel'])
        style.configure('Main.TFrame', background=self.colors['bg'])
        
        # Various label styles
        style.configure('Title.TLabel', 
                       background=self.colors['bg'],
                       foreground=self.colors['text'],
                       font=('Segoe UI', 24, 'bold'))
        
        style.configure('Subtitle.TLabel',
                       background=self.colors['bg'],
                       foreground=self.colors['text_muted'],
                       font=('Segoe UI', 11))
        
        style.configure('Heading.TLabel',
                       background=self.colors['panel'],
                       foreground=self.colors['text'],
                       font=('Segoe UI', 12, 'bold'))
        
        style.configure('Body.TLabel',
                       background=self.colors['panel'],
                       foreground=self.colors['text_muted'],
                       font=('Segoe UI', 10))
        
        style.configure('Mono.TLabel',
                       background=self.colors['panel'],
                       foreground=self.colors['accent'],
                       font=('Consolas', 9))
        
        style.configure('StepActive.TLabel',
                       background=self.colors['bg'],
                       foreground=self.colors['text'],
                       font=('Segoe UI', 10, 'bold'))
        
        style.configure('StepInactive.TLabel',
                       background=self.colors['bg'],
                       foreground=self.colors['text_muted'],
                       font=('Segoe UI', 10))

    def _build_interface(self):
        """Construct the main UI layout."""
        container = ttk.Frame(self.root, style='Main.TFrame')
        container.pack(fill=tk.BOTH, expand=True, padx=30, pady=20)
        
        self._build_header(container)
        self._build_progress_bar(container)
        
        # Two-column layout for main content
        content = ttk.Frame(container, style='Main.TFrame')
        content.pack(fill=tk.BOTH, expand=True, pady=(20, 0))
        content.columnconfigure(0, weight=1)
        content.columnconfigure(1, weight=2)
        content.rowconfigure(0, weight=1)
        
        self._build_config_panel(content)
        self._build_output_panel(content)

    def _build_header(self, parent):
        """Create the header with title and description."""
        header = ttk.Frame(parent, style='Main.TFrame')
        header.pack(fill=tk.X, pady=(0, 10))
        
        # Title badge
        badge = tk.Label(header, 
                        text="  Merkle-Hellman Knapsack Cryptosystem",
                        bg=self.colors['panel'],
                        fg=self.colors['accent'],
                        font=('Segoe UI', 10),
                        padx=15, pady=5)
        badge.pack(pady=(0, 10))
        
        ttk.Label(header, 
                 text="Public-Key Encryption",
                 style='Title.TLabel').pack()
        
        ttk.Label(header,
                 text="Interactive demonstration of asymmetric cryptography using superincreasing sequences",
                 style='Subtitle.TLabel').pack(pady=(5, 0))

    def _build_progress_bar(self, parent):
        """Create the 3-step progress indicator."""
        progress_frame = ttk.Frame(parent, style='Main.TFrame')
        progress_frame.pack(fill=tk.X, pady=20)
        
        self.step_widgets = []
        steps = ["Generate Keys", "Encrypt", "Decrypt"]
        
        center_frame = ttk.Frame(progress_frame, style='Main.TFrame')
        center_frame.pack()
        
        for idx, step_name in enumerate(steps):
            step_frame = ttk.Frame(center_frame, style='Main.TFrame')
            step_frame.pack(side=tk.LEFT, padx=10)
            
            # Circular step indicator
            canvas = tk.Canvas(step_frame, width=36, height=36,
                              bg=self.colors['bg'], highlightthickness=0)
            canvas.pack()
            
            circle_id = canvas.create_oval(2, 2, 34, 34,
                                          fill=self.colors['panel'],
                                          outline=self.colors['border'], width=2)
            text_id = canvas.create_text(18, 18, text=str(idx + 1),
                                        fill=self.colors['text_muted'],
                                        font=('Segoe UI', 11, 'bold'))
            
            label = ttk.Label(step_frame, text=step_name, style='StepInactive.TLabel')
            label.pack(pady=(5, 0))
            
            self.step_widgets.append((canvas, circle_id, text_id, label))
            
            # Arrow separator (except after last step)
            if idx < len(steps) - 1:
                arrow = ttk.Label(center_frame, text="->", style='StepInactive.TLabel')
                arrow.pack(side=tk.LEFT, padx=10)

    def _update_progress(self, current_step):
        """Update the progress indicator to reflect current step."""
        for i, (canvas, circle, text, label) in enumerate(self.step_widgets):
            if i < current_step:
                # Completed step
                canvas.itemconfig(circle, fill=self.colors['accent'],
                                 outline=self.colors['accent'])
                canvas.itemconfig(text, fill='white')
                label.configure(style='StepActive.TLabel')
            else:
                # Incomplete step
                canvas.itemconfig(circle, fill=self.colors['panel'],
                                 outline=self.colors['border'])
                canvas.itemconfig(text, fill=self.colors['text_muted'])
                label.configure(style='StepInactive.TLabel')

    def _build_config_panel(self, parent):
        """Build the left sidebar with configuration options."""
        panel = tk.Frame(parent, bg=self.colors['panel'],
                        highlightbackground=self.colors['border'],
                        highlightthickness=1)
        panel.grid(row=0, column=0, sticky='nsew', padx=(0, 15))
        
        inner = ttk.Frame(panel, style='Panel.TFrame')
        inner.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Section header
        ttk.Label(inner, text="Configuration", style='Heading.TLabel').pack(anchor='w')
        ttk.Label(inner, text="Set encryption parameters",
                 style='Body.TLabel').pack(anchor='w', pady=(2, 15))
        
        # Key size control
        ttk.Label(inner, text="Key Size", style='Body.TLabel').pack(anchor='w')
        
        size_display = ttk.Frame(inner, style='Panel.TFrame')
        size_display.pack(fill=tk.X, pady=(5, 0))
        
        self.key_size_display = ttk.Label(size_display,
                                          text=f"{self.key_size.get()} bits",
                                          style='Mono.TLabel')
        self.key_size_display.pack(side=tk.RIGHT)
        
        slider = ttk.Scale(inner, from_=16, to=128,
                          variable=self.key_size,
                          orient=tk.HORIZONTAL,
                          command=self._on_slider_change)
        slider.pack(fill=tk.X, pady=(5, 5))
        
        # Min/max labels
        range_labels = ttk.Frame(inner, style='Panel.TFrame')
        range_labels.pack(fill=tk.X)
        ttk.Label(range_labels, text="16", style='Body.TLabel').pack(side=tk.LEFT)
        ttk.Label(range_labels, text="128", style='Body.TLabel').pack(side=tk.RIGHT)
        
        # Message input
        ttk.Label(inner, text="Plaintext Message",
                 style='Body.TLabel').pack(anchor='w', pady=(20, 5))
        
        self.message_input = scrolledtext.ScrolledText(
            inner, height=6, width=30,
            bg=self.colors['input'],
            fg=self.colors['text'],
            insertbackground=self.colors['text'],
            font=('Consolas', 10),
            relief=tk.FLAT,
            padx=10, pady=10
        )
        self.message_input.pack(fill=tk.X)
        self.message_input.insert('1.0', 'Enter your secret message...')
        self.message_input.bind('<FocusIn>', self._clear_placeholder)
        
        # Action buttons
        button_frame = ttk.Frame(inner, style='Panel.TFrame')
        button_frame.pack(fill=tk.X, pady=(20, 0))
        
        self.keygen_btn = tk.Button(
            button_frame, text="Generate Keys",
            bg=self.colors['accent'],
            fg='white',
            font=('Segoe UI', 10, 'bold'),
            relief=tk.FLAT,
            padx=20, pady=10,
            cursor='hand2',
            command=self._generate_keys
        )
        self.keygen_btn.pack(fill=tk.X)
        
        self.reset_btn = tk.Button(
            button_frame, text="Reset",
            bg=self.colors['border'],
            fg=self.colors['text'],
            font=('Segoe UI', 10),
            relief=tk.FLAT,
            padx=20, pady=10,
            cursor='hand2',
            command=self._reset
        )
        self.reset_btn.pack(fill=tk.X, pady=(10, 0))

    def _build_output_panel(self, parent):
        """Build the right panel showing encryption pipeline."""
        panel = tk.Frame(parent, bg=self.colors['panel'],
                        highlightbackground=self.colors['border'],
                        highlightthickness=1)
        panel.grid(row=0, column=1, sticky='nsew')
        
        inner = ttk.Frame(panel, style='Panel.TFrame')
        inner.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Header row with title and action buttons
        header_row = ttk.Frame(inner, style='Panel.TFrame')
        header_row.pack(fill=tk.X)
        
        title_section = ttk.Frame(header_row, style='Panel.TFrame')
        title_section.pack(side=tk.LEFT)
        ttk.Label(title_section, text="Encryption Pipeline",
                 style='Heading.TLabel').pack(anchor='w')
        ttk.Label(title_section, text="Step-by-step cryptographic process",
                 style='Body.TLabel').pack(anchor='w')
        
        # Encrypt/Decrypt buttons
        actions = ttk.Frame(header_row, style='Panel.TFrame')
        actions.pack(side=tk.RIGHT)
        
        self.encrypt_btn = tk.Button(
            actions, text="Encrypt",
            bg=self.colors['border'],
            fg=self.colors['text_muted'],
            font=('Segoe UI', 10, 'bold'),
            relief=tk.FLAT,
            padx=20, pady=8,
            state=tk.DISABLED,
            cursor='hand2',
            command=self._encrypt
        )
        self.encrypt_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        self.decrypt_btn = tk.Button(
            actions, text="Decrypt",
            bg=self.colors['border'],
            fg=self.colors['text_muted'],
            font=('Segoe UI', 10, 'bold'),
            relief=tk.FLAT,
            padx=20, pady=8,
            state=tk.DISABLED,
            cursor='hand2',
            command=self._decrypt
        )
        self.decrypt_btn.pack(side=tk.LEFT)
        
        # Output log area
        self.output_log = scrolledtext.ScrolledText(
            inner, height=25,
            bg=self.colors['input'],
            fg=self.colors['text'],
            font=('Consolas', 10),
            relief=tk.FLAT,
            padx=15, pady=15,
            state=tk.DISABLED
        )
        self.output_log.pack(fill=tk.BOTH, expand=True, pady=(15, 0))
        
        # Configure text tags for syntax highlighting
        self.output_log.tag_configure('section', foreground=self.colors['accent'],
                                      font=('Consolas', 10, 'bold'))
        self.output_log.tag_configure('label', foreground='#60a5fa')
        self.output_log.tag_configure('value', foreground=self.colors['text'])
        self.output_log.tag_configure('success', foreground=self.colors['accent'])
        self.output_log.tag_configure('warn', foreground=self.colors['warning'])
        self.output_log.tag_configure('muted', foreground=self.colors['text_muted'])
        
        # Initial message
        self._log("Waiting for key generation...\n\n", 'muted')
        self._log("Configure your key size and click 'Generate Keys' to begin.", 'muted')

    def _log(self, text, tag=None):
        """Append text to the output log."""
        self.output_log.config(state=tk.NORMAL)
        if tag:
            self.output_log.insert(tk.END, text, tag)
        else:
            self.output_log.insert(tk.END, text)
        self.output_log.see(tk.END)
        self.output_log.config(state=tk.DISABLED)

    def _clear_log(self):
        """Clear the output log."""
        self.output_log.config(state=tk.NORMAL)
        self.output_log.delete('1.0', tk.END)
        self.output_log.config(state=tk.DISABLED)

    def _on_slider_change(self, value):
        """Handle key size slider changes - snap to multiples of 8."""
        snapped = round(float(value) / 8) * 8
        snapped = max(16, min(128, snapped))
        self.key_size.set(snapped)
        self.key_size_display.config(text=f"{snapped} bits")

    def _clear_placeholder(self, event):
        """Clear placeholder text when input receives focus."""
        current = self.message_input.get('1.0', tk.END).strip()
        if current == 'Enter your secret message...':
            self.message_input.delete('1.0', tk.END)

    def _generate_keys(self):
        """Generate new keypair and display results."""
        n = self.key_size.get()
        
        self._clear_log()
        self._log("GENERATING KEYS\n", 'section')
        self._log(f"Key size: {n} bits\n\n", 'muted')
        
        # Generate the keypair
        self.public_key, self.private_key = generate_keys(n)
        priv_seq, q, w = self.private_key
        
        # Display public key (truncated)
        self._log("Public Key (h):\n", 'label')
        if len(self.public_key) > 6:
            preview = str(self.public_key[:6])[:-1] + ", ...]"
        else:
            preview = str(self.public_key)
        self._log(f"  {preview}\n\n", 'value')
        
        # Display private key components
        self._log("Private Key:\n", 'label')
        if len(priv_seq) > 4:
            seq_preview = str(priv_seq[:4])[:-1] + ", ...]"
        else:
            seq_preview = str(priv_seq)
        self._log(f"  Sequence (e): {seq_preview}\n", 'value')
        self._log(f"  Prime (q):    {q}\n", 'value')
        self._log(f"  Multiplier:   {w}\n\n", 'value')
        
        # Brief explanation
        self._log("HOW IT WORKS\n", 'section')
        self._log("The private key contains a superincreasing sequence\n", 'muted')
        self._log("(each element > sum of all previous elements).\n", 'muted')
        self._log("The public key hides this structure via modular\n", 'muted')
        self._log("multiplication, making it appear random.\n\n", 'muted')
        
        self._log("Keys generated successfully\n", 'success')
        self._log("Ready to encrypt your message.", 'muted')
        
        # Update UI state
        self._update_progress(1)
        self.encrypt_btn.config(state=tk.NORMAL, bg=self.colors['accent'], fg='white')
        self.decrypt_btn.config(state=tk.DISABLED, bg=self.colors['border'],
                               fg=self.colors['text_muted'])

    def _encrypt(self):
        """Encrypt the plaintext message."""
        if self.public_key is None:
            messagebox.showwarning("Error", "Generate keys first!")
            return
        
        plaintext = self.message_input.get('1.0', tk.END).strip()
        if not plaintext or plaintext == 'Enter your secret message...':
            messagebox.showwarning("Error", "Enter a message to encrypt!")
            return
        
        n = len(self.public_key)
        
        self._clear_log()
        self._log("ENCRYPTING MESSAGE\n", 'section')
        
        # Truncate long messages in display
        display_text = plaintext[:50] + '...' if len(plaintext) > 50 else plaintext
        self._log(f"Plaintext: \"{display_text}\"\n\n", 'muted')
        
        # Convert to bits
        bit_blocks = string_to_bitblocks(plaintext, n)
        self._log(f"Converted to {len(bit_blocks)} block(s) of {n} bits each\n\n", 'muted')
        
        # Show first block's binary representation
        if bit_blocks:
            bits_preview = ''.join(str(b) for b in bit_blocks[0][:32])
            self._log("First block binary:\n", 'label')
            suffix = '...' if n > 32 else ''
            self._log(f"  {bits_preview}{suffix}\n\n", 'value')
        
        # Perform encryption
        self.ciphertext_blocks = [encrypt_block(self.public_key, block) 
                                  for block in bit_blocks]
        
        # Display ciphertext
        self._log("CIPHERTEXT BLOCKS\n", 'section')
        for i, c in enumerate(self.ciphertext_blocks[:5]):
            self._log(f"  Block {i+1}: ", 'muted')
            self._log(f"{c}\n", 'value')
        
        if len(self.ciphertext_blocks) > 5:
            remaining = len(self.ciphertext_blocks) - 5
            self._log(f"  ... and {remaining} more\n", 'muted')
        
        self._log("\n")
        self._log("ENCRYPTION FORMULA\n", 'section')
        self._log("c = sum(h_i * m_i) where m is message bits\n\n", 'muted')
        
        self._log("Encryption complete\n", 'success')
        self._log("Ready to decrypt.", 'muted')
        
        # Update UI
        self._update_progress(2)
        self.decrypt_btn.config(state=tk.NORMAL, bg=self.colors['accent'], fg='white')

    def _decrypt(self):
        """Decrypt the ciphertext blocks."""
        if self.private_key is None or self.ciphertext_blocks is None:
            messagebox.showwarning("Error", "Encrypt a message first!")
            return
        
        self._clear_log()
        self._log("DECRYPTING MESSAGE\n", 'section')
        self._log(f"Processing {len(self.ciphertext_blocks)} ciphertext block(s)\n\n", 'muted')
        
        # Perform decryption
        decrypted_blocks = [decrypt_block(self.private_key, c) 
                           for c in self.ciphertext_blocks]
        decrypted_text = bitblocks_to_string(decrypted_blocks).rstrip('\x00')
        
        # Explain the process
        self._log("DECRYPTION PROCESS\n", 'section')
        self._log("1. Compute c' = c * w^(-1) mod q\n", 'muted')
        self._log("2. Solve subset-sum using superincreasing property\n", 'muted')
        self._log("3. Greedy selection from largest to smallest\n\n", 'muted')
        
        # Show intermediate values for first block
        if self.ciphertext_blocks:
            priv_seq, q, w = self.private_key
            c = self.ciphertext_blocks[0]
            w_inv = pow(w, -1, q)
            c_prime = (c * w_inv) % q
            
            self._log("First block details:\n", 'label')
            self._log(f"  c = {c}\n", 'value')
            self._log(f"  c' = {c_prime}\n\n", 'value')
        
        # Show result
        self._log("DECRYPTED MESSAGE\n", 'section')
        self._log(f"{decrypted_text}\n\n", 'success')
        
        # Verify round-trip
        original = self.message_input.get('1.0', tk.END).strip()
        if decrypted_text == original:
            self._log("VERIFIED - Perfect round-trip encryption!\n", 'success')
        else:
            self._log("Message recovered (may have trailing padding)\n", 'warn')
        
        self._update_progress(3)

    def _reset(self):
        """Reset all state to initial conditions."""
        self.public_key = None
        self.private_key = None
        self.ciphertext_blocks = None
        
        self._clear_log()
        self._log("Waiting for key generation...\n\n", 'muted')
        self._log("Configure your key size and click 'Generate Keys' to begin.", 'muted')
        
        self._update_progress(0)
        self.encrypt_btn.config(state=tk.DISABLED, bg=self.colors['border'],
                               fg=self.colors['text_muted'])
        self.decrypt_btn.config(state=tk.DISABLED, bg=self.colors['border'],
                               fg=self.colors['text_muted'])


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    root = tk.Tk()
    app = MerkleHellmanGUI(root)
    root.mainloop() 