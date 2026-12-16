import ctypes
from ctypes import wintypes
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from profiles import ProfileError, ProfileStore
from signing_queue import SigningTask, run_signing_queue


TITLE = "Подписание актов ИС МПТ"
FONT = "Segoe UI"
BG = "#EDF2F7"
CARD = "#FFFFFF"
LINE = "#D6E1EA"
INK = "#15263A"
MUTED = "#53687D"
ACCENT = "#00736B"
NAV = "#142941"
NAV_TEXT = "#DFEAF5"
NAV_MUTED = "#A7BBD0"
ERROR = "#9D322D"


def label(parent, text="", *, bg=CARD, fg=INK, size=10, weight="normal", **kwargs):
    return tk.Label(parent, text=text, bg=bg, fg=fg, font=(FONT, size, weight),
                    anchor="w", justify="left", **kwargs)


def card(parent):
    return tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)


def configure_styles(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TButton", font=(FONT, 10, "bold"), padding=(13, 8),
                    background="#F1F5F9", foreground=INK, bordercolor=LINE,
                    lightcolor="#F1F5F9", darkcolor="#F1F5F9")
    style.map("TButton", background=[("disabled", "#F1F5F9"), ("active", "#E0EAF3")],
              foreground=[("disabled", "#75869A")])
    style.configure("Primary.TButton", font=(FONT, 11, "bold"), padding=(16, 11),
                    background=ACCENT, foreground="#FFFFFF", bordercolor=ACCENT,
                    lightcolor=ACCENT, darkcolor=ACCENT)
    style.map("Primary.TButton", background=[("disabled", "#E3E9EE"), ("active", "#005B55")],
              foreground=[("disabled", "#596D80")])
    style.configure("Nav.TButton", background="#24506D", foreground="#FFFFFF", bordercolor="#3A627E",
                    lightcolor="#24506D", darkcolor="#24506D")
    style.map("Nav.TButton", background=[("disabled", "#29445C"), ("active", "#326782")],
              foreground=[("disabled", NAV_MUTED)])
    style.configure("TEntry", padding=(9, 7), fieldbackground="#F7F9FC", bordercolor=LINE)
    style.configure("TCheckbutton", background=CARD, foreground=MUTED, font=(FONT, 10))
    style.map("TCheckbutton", background=[("active", CARD)])
    style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor="#E0EAF0",
                    bordercolor="#E0EAF0", lightcolor=ACCENT, darkcolor=ACCENT, thickness=9)
    style.configure("Nav.Vertical.TScrollbar", background="#36526C", troughcolor=NAV,
                    bordercolor=NAV, arrowcolor=NAV_TEXT, lightcolor="#36526C", darkcolor="#36526C")


class ProfileDialog:
    def __init__(self, app, profile, *, one_time=False):
        self.app = app
        self.profile = profile
        self.one_time = one_time
        self.window = window = tk.Toplevel(app.root)
        title = "Настройки профиля" if profile else "Новый профиль ЭЦП"
        window.title("Разовое подписание" if one_time else title)
        window.transient(app.root)
        window.resizable(False, False)
        window.configure(bg=CARD)
        window.protocol("WM_DELETE_WINDOW", self.close)

        self.name = tk.StringVar(window, profile.name if profile else "")
        self.path = tk.StringVar(window, profile.key_path if profile else "")
        self.password = tk.StringVar(window)
        self.reveal = tk.BooleanVar(window)
        self.error = tk.StringVar(window)
        panel = tk.Frame(window, bg=CARD, padx=26, pady=21)
        panel.pack(fill="both", expand=True)
        panel.columnconfigure(0, weight=1, minsize=360)
        label(panel, window.title(), size=18, weight="bold").grid(row=0, column=0, columnspan=2, sticky="w")

        if not one_time:
            label(panel, "Название профиля", fg=MUTED, weight="bold").grid(row=1, column=0, sticky="w", pady=(18, 3))
            name_entry = ttk.Entry(panel, textvariable=self.name, font=(FONT, 11))
            name_entry.grid(row=2, column=0, columnspan=2, sticky="ew")
        label(panel, "Файл ЭЦП (.p12)", fg=MUTED, weight="bold").grid(row=3, column=0, sticky="w", pady=(13, 3))
        path_entry = ttk.Entry(panel, textvariable=self.path, font=(FONT, 10))
        path_entry.grid(row=4, column=0, sticky="ew", padx=(0, 8))
        ttk.Button(panel, text="Выбрать…", command=self.browse).grid(row=4, column=1, sticky="ew")
        label(panel, "Пароль ЭЦП", fg=MUTED, weight="bold").grid(row=5, column=0, sticky="w", pady=(13, 3))
        self.password_entry = ttk.Entry(panel, textvariable=self.password, show="•", font=(FONT, 11))
        self.password_entry.grid(row=6, column=0, columnspan=2, sticky="ew")
        ttk.Checkbutton(panel, text="Показать введённый пароль", variable=self.reveal,
                        command=self.toggle_password).grid(row=7, column=0, columnspan=2, sticky="w", pady=(5, 0))
        if profile:
            label(panel, "Оставьте поле пустым, чтобы сохранить текущий пароль.", fg=MUTED).grid(
                row=8, column=0, columnspan=2, sticky="w", pady=(4, 0),
            )
        label(panel, textvariable=self.error, fg=ERROR, wraplength=440).grid(
            row=9, column=0, columnspan=2, sticky="w", pady=(8, 0),
        )
        actions = tk.Frame(panel, bg=CARD)
        actions.grid(row=10, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(actions, text="Отмена", command=self.close).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="Подписать документы" if one_time else "Сохранить",
                   style="Primary.TButton", command=self.submit).pack(side="left")
        window.bind("<Return>", self.submit)
        window.bind("<Escape>", lambda event: self.close())
        window.update_idletasks()
        x = app.root.winfo_rootx() + (app.root.winfo_width() - window.winfo_reqwidth()) // 2
        y = app.root.winfo_rooty() + (app.root.winfo_height() - window.winfo_reqheight()) // 2
        window.geometry(f"+{max(0, x)}+{max(0, y)}")
        window.wait_visibility()
        window.grab_set()
        (path_entry if one_time else name_entry).focus_set()

    def toggle_password(self):
        self.password_entry.configure(show="" if self.reveal.get() else "•")

    def browse(self):
        current = Path(self.path.get())
        default = Path.home() / "Documents" / "ЭЦП"
        initial = current.parent if current.is_file() else default
        filename = filedialog.askopenfilename(
            parent=self.window, title="Выберите файл ЭЦП",
            initialdir=str(initial if initial.is_dir() else Path.home() / "Documents"),
            filetypes=[("Ключ ЭЦП", "*.p12")],
        )
        if filename:
            self.path.set(filename)
            self.password_entry.focus_set()

    def submit(self, event=None):
        if self.one_time:
            filename = Path(self.path.get().strip().strip('"')).expanduser()
            password = self.password.get()
            if filename.suffix.lower() != ".p12" or not filename.is_file():
                self.error.set("Выберите существующий файл ЭЦП с расширением .p12.")
                return
            if not password:
                self.error.set("Введите пароль ЭЦП.")
                return
            self.close()
            self.app.start_signing((SigningTask("Разовое подписание", filename, lambda: password),))
            return
        try:
            profile = self.app.store.save(self.name.get(), self.path.get(), self.password.get(), self.profile)
        except ProfileError as error:
            self.error.set(str(error))
            return
        self.close()
        self.app.refresh_profiles(profile.id)

    def close(self):
        self.password.set("")
        self.window.destroy()
        self.app.dialog = None


class SigningApp:
    def __init__(self, root, store=None):
        self.root = root
        self.events = Queue()
        self.running = False
        self.dialog = None
        self.store_error = None
        try:
            self.store = store if store is not None else ProfileStore()
        except ProfileError as error:
            self.store = None
            self.store_error = str(error)
        self.selected = ()
        self.profile_name = tk.StringVar(root)
        self.profile_path = tk.StringVar(root)
        self.result_title = tk.StringVar(root, "Подписание ещё не запускалось")
        self.result_profile = tk.StringVar(root)
        self.result_status = tk.StringVar(root)
        root.title(TITLE)
        root.geometry("1000x650")
        root.minsize(800, 570)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(0, weight=1)
        configure_styles(root)
        self.build_sidebar()
        self.build_workspace()
        self.refresh_profiles()
        root.after(80, self.refresh)

    def build_sidebar(self):
        sidebar = tk.Frame(self.root, bg=NAV, width=256)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.columnconfigure(0, weight=1)
        sidebar.rowconfigure(4, weight=1)
        label(sidebar, "ИС МПТ", bg=NAV, fg="#FFFFFF", size=21, weight="bold").grid(
            row=0, column=0, sticky="ew", padx=23, pady=(29, 3),
        )
        tk.Frame(sidebar, bg="#36526C", height=1).grid(row=1, column=0, sticky="ew", padx=23, pady=(15, 21))
        label(sidebar, "Профили ЭЦП", bg=NAV, fg=NAV_TEXT, size=11, weight="bold").grid(
            row=2, column=0, sticky="w", padx=23,
        )
        self.add_button = ttk.Button(sidebar, text="+  Добавить профиль", style="Nav.TButton",
                                     command=lambda: self.open_profile())
        self.add_button.grid(row=3, column=0, sticky="ew", padx=20, pady=(9, 13))

        list_panel = tk.Frame(sidebar, bg=NAV)
        list_panel.grid(row=4, column=0, sticky="nsew", padx=(18, 12))
        list_panel.columnconfigure(0, weight=1)
        list_panel.rowconfigure(0, weight=1)
        self.profile_list = tk.Listbox(
            list_panel, bg=NAV, fg=NAV_TEXT, selectbackground="#2E5D7C", selectforeground="#FFFFFF",
            disabledforeground=NAV_MUTED, font=(FONT, 11), highlightthickness=0, relief="flat",
            activestyle="none", exportselection=False, selectmode="multiple",
        )
        scroll = ttk.Scrollbar(list_panel, style="Nav.Vertical.TScrollbar", command=self.profile_list.yview)
        self.profile_list.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")

        def adjust_scroll(first, last):
            scroll.set(first, last)
            if float(first) <= 0 and float(last) >= 1:
                scroll.grid_remove()
            else:
                scroll.grid()

        self.profile_list.configure(yscrollcommand=adjust_scroll)
        self.profile_list.bind("<<ListboxSelect>>", self.selection_changed)
        self.empty_list = label(list_panel, "Профилей пока нет", bg=NAV, fg=NAV_MUTED)
        label(sidebar, "Нажимайте на профили, чтобы включить их в очередь.", bg=NAV, fg=NAV_MUTED,
              wraplength=206).grid(row=5, column=0, sticky="w", padx=23, pady=(10, 2))
        label(sidebar, "Пароли защищены Windows", bg=NAV, fg=NAV_MUTED).grid(
            row=6, column=0, sticky="w", padx=23, pady=(4, 19),
        )

    def build_workspace(self):
        main = tk.Frame(self.root, bg=BG, padx=30, pady=24)
        main.grid(row=0, column=1, sticky="nsew")
        main.columnconfigure(0, weight=1)
        main.rowconfigure(3, weight=1)
        label(main, "Подписание актов", bg=BG, size=26, weight="bold").grid(row=0, column=0, sticky="w")
        label(main, "Входящие акты со статусом «Ожидает подтверждения»", bg=BG, fg=MUTED, size=11).grid(
            row=1, column=0, sticky="w", pady=(5, 20),
        )

        profile_card = card(main)
        profile_card.grid(row=2, column=0, sticky="ew", pady=(0, 15))
        profile_card.columnconfigure(0, weight=1)
        label(profile_card, "Профили для подписания", fg=MUTED, weight="bold").grid(
            row=0, column=0, columnspan=2, sticky="w", padx=22, pady=(17, 4),
        )
        self.active_name = label(profile_card, textvariable=self.profile_name, size=18, weight="bold", wraplength=385)
        self.active_name.grid(row=1, column=0, sticky="w", padx=(22, 10), pady=(0, 4))
        tools = tk.Frame(profile_card, bg=CARD)
        tools.grid(row=1, column=1, sticky="e", padx=(0, 20))
        self.edit_button = ttk.Button(tools, text="Изменить", command=self.edit_profile)
        self.edit_button.pack(side="left", padx=(0, 6))
        self.remove_button = ttk.Button(tools, text="Удалить", command=self.remove_profile)
        self.remove_button.pack(side="left")
        self.path_label = label(profile_card, textvariable=self.profile_path, fg=MUTED, wraplength=480)
        self.path_label.grid(row=2, column=0, columnspan=2, sticky="w", padx=22, pady=(0, 15))
        profile_card.bind("<Configure>", self.resize_profile)
        actions = tk.Frame(profile_card, bg=CARD)
        actions.grid(row=3, column=0, columnspan=2, sticky="w", padx=22, pady=(0, 19))
        self.sign_button = ttk.Button(actions, text="Подписать документы", style="Primary.TButton", command=self.start)
        self.sign_button.pack(side="left", padx=(0, 8))
        self.one_time_button = ttk.Button(actions, text="Подписать без профиля",
                                          command=lambda: self.open_profile(one_time=True))
        self.one_time_button.pack(side="left")

        result = card(main)
        result.grid(row=3, column=0, sticky="nsew")
        result.columnconfigure(0, weight=1)
        result.rowconfigure(5, weight=1)
        label(result, "Ход подписания", fg=MUTED, weight="bold").grid(row=0, column=0, sticky="w", padx=22, pady=(16, 2))
        self.result_heading = label(result, textvariable=self.result_title, size=17, weight="bold")
        self.result_heading.grid(row=1, column=0, sticky="ew", padx=22)
        label(result, textvariable=self.result_profile, fg=MUTED).grid(row=2, column=0, sticky="ew", padx=22)
        self.bar = ttk.Progressbar(result, maximum=1)
        self.bar.grid(row=3, column=0, sticky="ew", padx=22, pady=(9, 7))
        self.status_label = label(result, textvariable=self.result_status, fg=MUTED, wraplength=470)
        self.status_label.grid(row=4, column=0, sticky="ew", padx=22, pady=(0, 9))
        result.bind("<Configure>", lambda event: self.status_label.configure(wraplength=max(200, event.width - 46)))
        details = tk.Frame(result, bg=CARD)
        details.grid(row=5, column=0, sticky="nsew", padx=22, pady=(0, 13))
        self.details_panel = details
        self.detail = tk.Text(
            details, height=3, wrap="word", state="disabled", font=(FONT, 10), background="#F5F8FB",
            foreground=INK, relief="flat", padx=9, pady=6, highlightthickness=0,
        )
        scroll = ttk.Scrollbar(details, command=self.detail.yview)
        self.detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.detail.pack(side="left", fill="both", expand=True)
        details.grid_remove()

    def resize_profile(self, event):
        self.active_name.configure(wraplength=max(195, event.width - 249))
        self.path_label.configure(wraplength=max(250, event.width - 45))

    def refresh_profiles(self, preferred=None):
        items = self.store.profiles if self.store else []
        self.profile_list.delete(0, "end")
        self.profile_list.insert("end", *(item.name for item in items))
        if items:
            index = next((i for i, item in enumerate(items) if item.id == preferred), 0)
            self.profile_list.selection_set(index)
            self.profile_list.see(index)
            self.empty_list.grid_remove()
            self.selected = (items[index],)
        else:
            self.empty_list.grid(row=0, column=0, sticky="nw", padx=5, pady=4)
            self.selected = ()
        self.refresh_selection()

    def selection_changed(self, event=None):
        indexes = self.profile_list.curselection()
        if not self.running and self.store:
            self.selected = tuple(self.store.profiles[index] for index in indexes)
            self.refresh_selection()

    def refresh_selection(self):
        count = len(self.selected)
        if count == 1:
            self.profile_name.set(self.selected[0].name)
            self.profile_path.set(self.selected[0].key_path)
        elif count > 1:
            self.profile_name.set(f"Профилей в очереди · {count}")
            names = " → ".join(profile.name for profile in self.selected[:4])
            suffix = f" → ещё {count - 4}" if count > 4 else ""
            self.profile_path.set(names + suffix)
        else:
            self.profile_name.set("Выберите профили ЭЦП")
            self.profile_path.set(self.store_error or (
                "Нажимайте на профили слева, чтобы выбрать их по списку."
                if self.store and self.store.profiles else "Добавьте профиль с ключом и паролем."
            ))
        self.sign_button.state(["!disabled" if count and not self.running else "disabled"])
        for button in (self.edit_button, self.remove_button):
            button.state(["!disabled" if count == 1 and not self.running else "disabled"])
        self.add_button.state(["!disabled" if self.store is not None and not self.running else "disabled"])
        self.one_time_button.state(["disabled" if self.running else "!disabled"])
        self.profile_list.configure(state="disabled" if self.running else "normal")

    def open_profile(self, profile=None, *, one_time=False):
        if not self.running and self.dialog is None and (self.store or one_time):
            self.dialog = ProfileDialog(self, profile, one_time=one_time)

    def edit_profile(self):
        if len(self.selected) == 1:
            self.open_profile(self.selected[0])

    def remove_profile(self):
        if self.running or len(self.selected) != 1:
            return
        profile = self.selected[0]
        if messagebox.askyesno("Удалить профиль", f"Удалить профиль «{profile.name}»?", parent=self.root):
            try:
                self.store.remove(profile)
            except ProfileError as error:
                messagebox.showerror(TITLE, str(error), parent=self.root)
                return
            self.refresh_profiles()

    def start(self):
        self.start_signing(tuple(
            SigningTask(profile.name, Path(profile.key_path), profile.password) for profile in self.selected
        ))

    def start_signing(self, tasks):
        if self.running or not tasks:
            return
        self.running = True
        self.refresh_selection()
        self.details_panel.grid_remove()
        self.result_heading.configure(fg=INK)
        self.status_label.configure(fg=MUTED)
        self.result_title.set("Подготовка очереди")
        self.result_profile.set("")
        self.result_status.set("Подготавливаю ключи ЭЦП…")
        self.reset_details()
        self.bar.configure(value=0, maximum=1)
        self.queue_size = len(tasks)
        Thread(target=run_signing_queue, args=(tasks, self.emit), daemon=True).start()

    def emit(self, kind, value):
        self.events.put((kind, value))

    def refresh(self):
        while True:
            try:
                kind, value = self.events.get_nowait()
            except Empty:
                break
            if kind == "status":
                self.result_status.set(value)
            elif kind == "profile":
                index, total, name = value
                self.result_title.set("Подключение")
                caption = f"Профиль {index} из {total} · {name}" if total > 1 else name
                self.result_profile.set(caption)
                self.result_status.set("Открываю ключ ЭЦП…")
                self.bar.configure(value=0, maximum=1)
            elif kind == "progress":
                processed, total, text = value
                self.bar.configure(value=processed, maximum=total)
                self.result_title.set(f"Обработано {processed} из {total}")
                self.result_status.set(text)
            elif kind == "profile_done":
                if self.queue_size > 1 or value.has_problem:
                    self.append_outcome(value)
            elif kind == "done":
                self.finish(value)
        self.root.after(80, self.refresh)

    def reset_details(self):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.configure(state="disabled")

    def append_outcome(self, outcome):
        value = outcome.result
        if outcome.error:
            lines = [f"{outcome.name} · {outcome.error}"]
        elif value.total == 0:
            lines = [f"{outcome.name} · нет ожидающих актов"]
        else:
            lines = [f"{outcome.name} · подписано {value.confirmed} из {value.total}", *value.errors]
        self.detail.configure(state="normal")
        self.detail.insert("end", "\n".join(lines) + "\n")
        self.detail.configure(state="disabled")
        self.detail.see("end")
        self.details_panel.grid()

    def finish(self, outcomes):
        self.running = False
        self.refresh_selection()
        results = [outcome.result for outcome in outcomes if outcome.result is not None]
        total = sum(result.total for result in results)
        confirmed = sum(result.confirmed for result in results)
        problem_count = sum(outcome.has_problem for outcome in outcomes)
        if len(outcomes) > 1:
            self.result_profile.set(f"Профилей обработано · {len(outcomes)} из {len(outcomes)}")
            self.bar.configure(value=len(outcomes), maximum=len(outcomes))
        else:
            self.bar.configure(value=confirmed, maximum=max(1, total))
        if problem_count:
            self.result_heading.configure(fg=ERROR)
            self.result_title.set(f"Подписано · {confirmed}" if confirmed else "Подписание завершилось с ошибками")
            self.result_status.set(f"Профилей с ошибками или неподтверждёнными актами · {problem_count}.")
        elif total == 0:
            self.result_title.set("Подписание не требуется")
            self.result_status.set("Входящих актов, ожидающих подтверждения, нет.")
        else:
            self.result_title.set(f"Подписано {confirmed} из {total}")
            self.result_heading.configure(fg=ACCENT)
            self.result_status.set("ИС МПТ подтвердила статус «Подписан получателем» для всех актов.")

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
