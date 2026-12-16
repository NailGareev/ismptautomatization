import ctypes
from ctypes import wintypes
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from signing import IsMpt, LocalSigner, SigningError, sign_batch


TITLE = "Подписание актов ИС МПТ"
BACKGROUND = "#edf2f5"
INK = "#182c39"
MUTED = "#405865"
ACCENT = "#006f80"


class SigningApp:
    def __init__(self, root):
        self.root = root
        self.events = Queue()
        self.running = False
        self.key = tk.StringVar(root)
        self.password = tk.StringVar(root)
        self.show_password = tk.BooleanVar(root)
        self.status = tk.StringVar(root, "Выберите файл .p12 и введите пароль ЭЦП.")
        self.progress_caption = tk.StringVar(root, "Готово к запуску")
        self.key_folder = Path.home() / "Documents" / "ЭЦП"
        root.title(TITLE)
        root.geometry("720x550")
        root.minsize(600, 500)
        root.configure(background=BACKGROUND)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        self.build()
        root.after(80, self.refresh)

    def build(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("TFrame", background=BACKGROUND)
        style.configure("TLabel", background=BACKGROUND, foreground=INK, font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=BACKGROUND, foreground=INK, font=("Segoe UI", 22, "bold"))
        style.configure("Muted.TLabel", background=BACKGROUND, foreground=MUTED, font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10), padding=(13, 8))
        style.configure("Sign.TButton", font=("Segoe UI", 11, "bold"), background=ACCENT,
                        foreground="white", padding=(18, 11), borderwidth=0)
        style.map("Sign.TButton", background=[("disabled", "#607983"), ("active", "#005766")],
                  foreground=[("disabled", "#f2f5f6")])
        style.configure("TCheckbutton", background=BACKGROUND, foreground=INK, font=("Segoe UI", 10))
        style.map("TCheckbutton", background=[("active", BACKGROUND)])
        style.configure("TEntry", padding=(8, 7))
        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor="#d7e3e8", borderwidth=0)

        panel = ttk.Frame(self.root, padding=(32, 25))
        panel.grid(sticky="nsew")
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(11, weight=1)
        ttk.Label(panel, text=TITLE, style="Title.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(panel, text="Входящие акты приёма-передачи со статусом «Ожидает подтверждения»",
                  style="Muted.TLabel", wraplength=530).grid(row=1, column=0, columnspan=2, sticky="w", pady=(5, 20))

        ttk.Label(panel, text="Файл ключа ЭЦП (.p12)").grid(row=2, column=0, sticky="w")
        self.key_entry = ttk.Entry(panel, textvariable=self.key, font=("Segoe UI", 10))
        self.key_entry.grid(row=3, column=0, sticky="ew", pady=(5, 13), padx=(0, 10))
        self.browse = ttk.Button(panel, text="Выбрать файл…", command=self.choose)
        self.browse.grid(row=3, column=1, sticky="ew", pady=(5, 13))

        ttk.Label(panel, text="Пароль ЭЦП").grid(row=4, column=0, sticky="w")
        self.password_entry = ttk.Entry(panel, textvariable=self.password, show="•", font=("Segoe UI", 10))
        self.password_entry.grid(row=5, column=0, sticky="ew", pady=(5, 0), padx=(0, 10))
        self.password_entry.bind("<Return>", self.start)
        self.reveal = ttk.Checkbutton(panel, text="Показать пароль", variable=self.show_password,
                                      command=self.toggle_password)
        self.reveal.grid(row=5, column=1, sticky="w")

        self.sign_button = ttk.Button(panel, text="Подписать документы", style="Sign.TButton", command=self.start)
        self.sign_button.grid(row=6, column=0, columnspan=2, sticky="w", pady=(18, 15))
        ttk.Separator(panel).grid(row=7, column=0, columnspan=2, sticky="ew", pady=(2, 14))
        ttk.Label(panel, textvariable=self.progress_caption).grid(row=8, column=0, columnspan=2, sticky="w")
        self.bar = ttk.Progressbar(panel, maximum=1)
        self.bar.grid(row=9, column=0, columnspan=2, sticky="ew", pady=(6, 10))
        ttk.Label(panel, textvariable=self.status, style="Muted.TLabel", wraplength=530).grid(
            row=10, column=0, columnspan=2, sticky="w",
        )
        self.detail = tk.Text(panel, height=4, wrap="word", state="disabled", font=("Segoe UI", 10),
                              background="#ffffff", foreground=INK, relief="flat", padx=10, pady=6)
        self.scroll = ttk.Scrollbar(panel, command=self.detail.yview)
        self.detail.configure(yscrollcommand=self.scroll.set)
        self.detail.grid(row=11, column=0, columnspan=2, sticky="nsew", pady=(8, 0), padx=(0, 15))
        self.scroll.grid(row=11, column=1, sticky="nse", pady=(8, 0))
        self.detail.grid_remove()
        self.scroll.grid_remove()
        self.browse.focus_set()

    def choose(self):
        initial = self.key_folder if self.key_folder.is_dir() else Path.home() / "Documents"
        filename = filedialog.askopenfilename(parent=self.root, title="Выберите файл ЭЦП",
                                              initialdir=str(initial), filetypes=[("Ключ ЭЦП", "*.p12")])
        if filename:
            self.key.set(filename)
            self.key_folder = Path(filename).parent
            self.password_entry.focus_set()

    def toggle_password(self):
        self.password_entry.configure(show="" if self.show_password.get() else "•")

    def start(self, event=None):
        if self.running:
            return
        key_path = Path(self.key.get().strip().strip('"')).expanduser()
        password = self.password.get()
        if key_path.suffix.lower() != ".p12" or not key_path.is_file():
            self.status.set("Укажите существующий файл ЭЦП с расширением .p12.")
            self.key_entry.focus_set()
            return
        if not password:
            self.status.set("Введите пароль ЭЦП.")
            self.password_entry.focus_set()
            return

        self.password.set("")
        self.show_password.set(False)
        self.toggle_password()
        self.running = True
        self.set_busy(True)
        self.status.set("Открываю ключ ЭЦП…")
        self.progress_caption.set("Подписание документов")
        self.bar.configure(value=0, maximum=1)
        self.detail.grid_remove()
        self.scroll.grid_remove()
        Thread(target=self.worker, args=(key_path.resolve(), password), daemon=True).start()

    def worker(self, key_path, password):
        signer = None
        try:
            signer = LocalSigner(key_path, password)
            password = None
            result = sign_batch(IsMpt(signer), lambda kind, value: self.events.put((kind, value)))
            event = ("done", result)
        except SigningError as error:
            event = ("error", str(error))
        except Exception:
            event = ("error", "Не удалось завершить проверку. Проверьте текущие статусы во входящих ИС МПТ.")
        finally:
            if signer is not None:
                try:
                    signer.close()
                except OSError:
                    pass
        self.events.put(event)

    def set_busy(self, busy):
        for widget in (self.key_entry, self.browse, self.password_entry, self.reveal, self.sign_button):
            widget.state(["disabled" if busy else "!disabled"])

    def refresh(self):
        while True:
            try:
                kind, value = self.events.get_nowait()
            except Empty:
                break
            if kind == "status":
                self.status.set(value)
            elif kind == "progress":
                processed, total, label = value
                self.bar.configure(value=processed, maximum=total)
                self.progress_caption.set(f"Обработано {processed} из {total}")
                self.status.set(label)
            else:
                self.finish(kind, value)
        self.root.after(80, self.refresh)

    def finish(self, kind, value):
        self.running = False
        self.set_busy(False)
        if kind == "error":
            self.progress_caption.set("Подписание остановлено")
            self.status.set(value)
            return
        if value.total == 0:
            self.progress_caption.set("Подписание не требуется")
            self.status.set("Входящих актов, ожидающих подтверждения, нет.")
            return
        self.bar.configure(value=value.confirmed, maximum=value.total)
        self.progress_caption.set(f"Подписано {value.confirmed} из {value.total}")
        if not value.errors:
            self.status.set("ИС МПТ подтвердила статус «Подписан получателем» для всех актов.")
            return
        self.status.set("Статус части актов не подтверждён. Подробности ниже.")
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join(value.errors))
        self.detail.configure(state="disabled")
        self.detail.grid()
        self.scroll.grid()

    def close(self):
        if self.running:
            messagebox.showinfo(TITLE, "Дождитесь проверки результатов подписания.", parent=self.root)
            return
        self.root.destroy()


def main():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.CreateMutexW(None, False, "Local\\IsMptDocumentSigning")
    already_running = ctypes.get_last_error() == 183
    root = tk.Tk()
    try:
        if not handle or already_running:
            root.withdraw()
            message = "Приложение уже открыто." if already_running else "Не удалось запустить приложение."
            messagebox.showinfo(TITLE, message, parent=root)
            root.destroy()
            return
        SigningApp(root)
        root.mainloop()
    finally:
        if handle:
            kernel.CloseHandle(handle)


if __name__ == "__main__":
    main()
