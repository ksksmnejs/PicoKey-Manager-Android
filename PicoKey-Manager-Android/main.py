"""
PicoKey Manager for Android - Kivy front-end.

Feature set (mirrors the desktop PicoKey App's commissioning role)
------------------------------------------------------------------
The desktop app exists because PicoKey firmware is portable but cannot know
board specifics at build time: LED wiring, GPIO mapping, board identity and
device options have to be commissioned on the target board. Almost all of that
maps onto the PHY configuration block, plus secure boot and reboot:

    board identity     VID/PID, USB product string
    LED                GPIO, brightness, driver (PICO/WS2812/...), steady flag
    GPIO mapping       LED GPIO, confirm-button (user presence) GPIO
    USB behaviour      CCID / WCID / HID / KB interfaces, WCID + DIMM options
    crypto             enabled curves bitmap (HSM)
    secure boot        boot key slot, permanent lock
    maintenance        flash usage, reboot, reboot to BOOTSEL, WINK

Not included: 1-click firmware switching. The desktop app ships the firmware
images; this project has none to bundle (and no right to redistribute them),
so loading firmware goes through "reboot to BOOTSEL" instead.

Localisation
------------
All visible text goes through picokeyapp.i18n.t(). The screen KV is a template
with @@key@@ placeholders substituted at build time, so switching language is
just a matter of rebuilding the widget tree.

The CJK font is registered before anything is drawn (see fonts.py): Kivy's
bundled Roboto has no Chinese glyphs, which is why the first release showed
tofu boxes on a phone.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import traceback

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.lang import Builder
from kivy.metrics import dp
from kivy.properties import (BooleanProperty, ListProperty, NumericProperty,
                             StringProperty)
from kivy.uix.button import Button
from kivy.factory import Factory
from kivy.uix.label import Label
from kivy.uix.screenmanager import Screen, ScreenManager
from kivy.uix.textinput import TextInput
from kivy.utils import platform

# ---------------------------------------------------------------------------
# Persistent log
# ---------------------------------------------------------------------------
# The in-memory log dies with the process, which is exactly when it is needed:
# a crash on launch, or a crash while flashing, leaves nothing to look at. So
# every line also goes to a file, flushed immediately, and uncaught exceptions
# are written there by the hooks below before the process goes away.
#
# Two files are kept: the current one and the previous run's, so a crash that
# happens on startup does not destroy the log of the run that came before it.
_LOG_PREFIX = "picokey_"
_LOG_FILE = "picokey.log"
_LOG_PREV = "picokey.log.1"
_LOG_MAX = 512 * 1024
_LOG_KEEP = 8

# Written into the first line of every log so two capture files can be told
# apart. APP_VERSION follows the newest heading in CHANGELOG.md (the workflow
# copies that number into buildozer.spec); BUILD_COMMIT comes from the small
# build_info module (overwritten by the workflow when a revision is known).
APP_VERSION = "0.4.2"
try:
    from picokeyapp.build_info import COMMIT as BUILD_COMMIT
except Exception:                                    # partial upload
    BUILD_COMMIT = "dev"
_log_name = None
_log_lock = threading.Lock()
_log_started = False


def _external_dir() -> str:
    """A folder a file manager can reach, or "".

    `user_data_dir` on Android is /data/data/<pkg>/files, which the app owns
    and nothing else can read - a log written only there cannot be got off the
    phone. The app-specific external folder needs no permission and *is*
    browsable, so the log is written to both.
    """
    try:
        from kivy.utils import platform as _pf
        if _pf != "android":
            return ""
        from jnius import autoclass
        ctx = autoclass("org.kivy.android.PythonActivity").mActivity
        path = ctx.getExternalFilesDir(None)
        return path.getAbsolutePath() if path else ""
    except Exception:
        return ""


def _android_runtime() -> str:
    """SDK level and ABIs for the persistent log; empty on desktop.

    A "black terminal" report usually arrives with no log at all, and the
    first question is always "which Android was it". Reading it here costs one
    cached Java class lookup and never raises: the start-up path must not be
    able to fail because of a diagnostic.
    """
    try:
        from kivy.utils import platform as _pf
        if _pf != "android":
            return ""
        from jnius import autoclass
        Build = autoclass("android.os.Build")
        sdk = int(Build.VERSION.SDK_INT)
        abis = ""
        try:
            abis = ",".join(str(a) for a in Build.SUPPORTED_ABIS)
        except Exception:
            try:
                abis = str(Build.CPU_ABI)
            except Exception:
                pass
        return " | android sdk=%d abis=%s" % (sdk, abis or "unknown")
    except Exception:
        return ""


def _log_dir() -> str:
    """Where the log file lives, or "" when there is nowhere to write."""
    try:
        from kivy.app import App
        app = App.get_running_app()
        if app is not None:
            folder = app.user_data_dir
        else:
            folder = os.path.dirname(os.path.abspath(__file__))
    except Exception:
        folder = os.path.dirname(os.path.abspath(__file__))
    try:
        os.makedirs(folder, exist_ok=True)
    except Exception:
        return ""
    return folder


def _log_name_now() -> str:
    """One dated filename per run, fixed at the first write.

    A single fixed name meant every run overwrote the last, and a crash on
    startup destroyed the log of the run before it - exactly the run that had
    the information. Dating the file keeps them all, so "it crashed" can be
    answered with the file that was actually being written.
    """
    global _log_name
    if _log_name is None:
        _log_name = _LOG_PREFIX + time.strftime("%Y%m%d-%H%M%S") + ".log"
    return _log_name


def _log_targets() -> list:
    """Every path the log is written to, most reachable first."""
    out = []
    name = _log_name_now()
    ext = _external_dir()
    if ext:
        try:
            os.makedirs(ext, exist_ok=True)
            out.append(os.path.join(ext, name))
        except Exception:
            pass
    primary = _log_path()
    if primary:
        out.append(primary)
    return out


def _log_path() -> str:
    folder = _log_dir()
    return os.path.join(folder, _log_name_now()) if folder else ""


def _rotate_log():
    """Old runs no longer overwrite each other, so this only prunes.

    Keeping every dated log forever would fill the phone, so the most recent
    few survive and the rest go. An old bare `picokey.log` is dropped too -
    it belongs to the naming scheme this replaced.
    """
    for folder in {os.path.dirname(p) for p in _log_targets()}:
        if not folder:
            continue
        try:
            names = [n for n in os.listdir(folder)
                     if n.startswith(_LOG_PREFIX) and n.endswith(".log")]
            names.sort(reverse=True)
            for old in names[_LOG_KEEP:]:
                try:
                    os.remove(os.path.join(folder, old))
                except OSError:
                    pass
            # The undated name from the previous scheme: delete it, or it sits
            # next to the dated ones looking like the current log when it is
            # really a stale file an older build wrote.
            for old in (n for n in os.listdir(folder)
                        if n in (_LOG_FILE, _LOG_PREV)):
                try:
                    os.remove(os.path.join(folder, old))
                except OSError:
                    pass
        except OSError:
            pass


def _write_log(text: str):
    """Append to the log file. Never raises - logging must not cause a crash."""
    targets = _log_targets()
    if not targets:
        return
    with _log_lock:
        for path in targets:
            try:
                # Trim first: without this a long flashing session grows the
                # file without bound and the phone eventually refuses the write.
                try:
                    if (os.path.exists(path)
                            and os.path.getsize(path) > _LOG_MAX):
                        with open(path, "r", encoding="utf-8",
                                  errors="replace") as fh:
                            kept = fh.read()[-_LOG_MAX // 2:]
                        with open(path, "w", encoding="utf-8") as fh:
                            fh.write(kept)
                except Exception:
                    pass
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(text)
                    fh.flush()
                    try:
                        os.fsync(fh.fileno())
                    except Exception:
                        pass
            except Exception:
                pass


def _stamp() -> str:
    return time.strftime("%H:%M:%S")


def _install_excepthooks():
    """Send uncaught exceptions to the log file.

    threading.excepthook matters as much as sys.excepthook: everything that
    talks to the device runs on a worker thread, and an exception there used to
    vanish - the thread died, the UI sat there, and the log had nothing.
    """
    def _hook(exc_type, exc, tb):
        try:
            import traceback as _tb
            _write_log("".join(_tb.format_exception(exc_type, exc, tb)))
        except Exception:
            pass

    def _sys_hook(exc_type, exc, tb):
        _hook(exc_type, exc, tb)
        if sys.__excepthook__ is not None:
            sys.__excepthook__(exc_type, exc, tb)

    sys.excepthook = _sys_hook

    try:
        def _thread_hook(args):
            try:
                _hook(args.exc_type, args.exc_value, args.exc_traceback)
            except Exception:
                pass
        threading.excepthook = _thread_hook
    except Exception:
        pass

# (i18n key, bit value) - must match PhyCurve in picokeyapp/pk/PhyData.py.
CURVES = [
    ("cv_secp256r1", 0x001),
    ("cv_secp384r1", 0x002),
    ("cv_secp521r1", 0x004),
    ("cv_secp256k1", 0x008),
    ("cv_bp256r1", 0x010),
    ("cv_bp384r1", 0x020),
    ("cv_bp512r1", 0x040),
    ("cv_ed25519", 0x080),
    ("cv_ed448", 0x100),
    ("cv_curve25519", 0x200),
    ("cv_curve448", 0x400),
]
ALL_CURVES = 0
for _k, _bit in CURVES:
    ALL_CURVES |= _bit

# ---------------------------------------------------------------------------
# Static rules, loaded exactly once. No translatable text lives here.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Colour palette, applied through the KV rules below. Keeping it in one place
# means the whole app can be re-themed by editing these six values.
# ---------------------------------------------------------------------------
C_BG = (0.071, 0.086, 0.110, 1)        # window background
C_SURFACE = (0.137, 0.165, 0.204, 1)   # buttons / cards
C_PRIMARY = (0.180, 0.486, 0.965, 1)   # primary action
C_DANGER = (0.753, 0.224, 0.169, 1)    # destructive action
C_TEXT = (0.902, 0.918, 0.941, 1)
C_MUTED = (0.604, 0.647, 0.694, 1)


def _rgba(color) -> str:
    return ", ".join(f"{v:.3f}" for v in color)


# Static rules, loaded exactly once. No translatable text lives here.
# Every widget defaults to the bundled CJK font; without it Chinese labels
# render as tofu boxes because Roboto has no CJK glyphs.
KV_RULES = f"""
<Label>:
    font_name: 'AppFont'
    color: {_rgba(C_TEXT)}

<TextInput>:
    font_name: 'AppFont'
    font_size: '15sp'
    foreground_color: {_rgba(C_TEXT)}
    background_color: 0.11, 0.14, 0.18, 1
    background_normal: ''
    background_active: ''
    padding: dp(12), dp(10)
    halign: 'left'

# A toggle used for the option / curve / interface switches.
<Chip@ToggleButton>:
    font_name: 'AppFont'
    font_size: '13sp'
    background_color: ({_rgba(C_SURFACE)}) if self.state == 'normal' else ({_rgba(C_PRIMARY)})
    background_normal: ''
    background_down: ''
    color: {_rgba(C_TEXT)}
    bold: (True if self.state == 'down' else False)

# ---------------------------------------------------------------------------
# Buttons. The stock Button paints a hard rectangle in its own canvas layer,
# which covers anything drawn in canvas.before; background_color is therefore
# fully transparent and the rounded card is drawn underneath instead.
#
# Every button sizes itself to its own text. A Button with text_size=None never
# wraps, so an English label (longer than the Chinese one) is clipped by a
# fixed height. Binding text_size to the width makes it wrap, and binding the
# height to texture_size lets it grow instead of cutting the second line off.
# ---------------------------------------------------------------------------
<MenuButton@Button>:
    font_name: 'AppFont'
    size_hint_y: None
    height: max(dp(52), self.texture_size[1] + dp(24))
    font_size: '15sp'
    text_size: max(dp(1), self.width - dp(28)), None
    halign: 'center'
    valign: 'center'
    background_color: 0, 0, 0, 0
    background_normal: ''
    background_down: ''
    color: {_rgba(C_TEXT)}
    disabled: app.busy
    opacity: 0.45 if self.disabled else 1
    canvas.before:
        Color:
            rgba: ({_rgba(C_SURFACE)}) if self.state == 'normal' else ({_rgba(C_PRIMARY)})
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(12)]

<PrimaryButton@Button>:
    font_name: 'AppFont'
    size_hint_y: None
    height: max(dp(54), self.texture_size[1] + dp(24))
    font_size: '16sp'
    text_size: max(dp(1), self.width - dp(28)), None
    halign: 'center'
    valign: 'center'
    bold: True
    background_color: 0, 0, 0, 0
    background_normal: ''
    background_down: ''
    color: {_rgba(C_TEXT)}
    disabled: app.busy
    opacity: 0.45 if self.disabled else 1
    canvas.before:
        Color:
            rgba: ({_rgba(C_PRIMARY)}) if self.state == 'normal' else (0.10, 0.34, 0.76, 1)
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(12)]

<DangerButton@Button>:
    font_name: 'AppFont'
    size_hint_y: None
    height: max(dp(52), self.texture_size[1] + dp(24))
    font_size: '15sp'
    text_size: max(dp(1), self.width - dp(28)), None
    halign: 'center'
    valign: 'center'
    bold: True
    background_color: 0, 0, 0, 0
    background_normal: ''
    background_down: ''
    color: {_rgba(C_TEXT)}
    disabled: app.busy
    opacity: 0.45 if self.disabled else 1
    canvas.before:
        Color:
            rgba: {_rgba(C_DANGER)}
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(12)]

# A detected channel. Left aligned, two lines, and tall enough for the detail
# text: the old single-line Button painted its hint over the next card.
<ChannelCard@Button>:
    font_name: 'AppFont'
    font_size: '13sp'
    size_hint_y: None
    height: max(dp(84), self.texture_size[1] + dp(28))
    text_size: max(dp(1), self.width - dp(32)), None
    halign: 'left'
    valign: 'center'
    background_color: 0, 0, 0, 0
    background_normal: ''
    background_down: ''
    color: {_rgba(C_TEXT)}
    disabled: app.busy
    opacity: 0.45 if self.disabled else 1
    canvas.before:
        Color:
            rgba: ({_rgba(C_SURFACE)}) if self.state == 'normal' else ({_rgba(C_PRIMARY)})
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(12)]

<SectionLabel@Label>:
    font_name: 'AppFont'
    size_hint_y: None
    height: dp(32)
    font_size: '15sp'
    bold: True
    halign: 'left'
    text_size: self.size
    color: 0.55, 0.78, 1, 1

<ScreenTitle@Label>:
    font_name: 'AppFont'
    size_hint_y: None
    height: dp(42)
    font_size: '22sp'
    bold: True
    halign: 'left'
    text_size: self.size

<InfoLabel@Label>:
    font_name: 'AppFont'
    size_hint_y: None
    height: self.texture_size[1] + dp(6)
    text_size: self.width, None
    font_size: '13sp'
    halign: 'left'
    valign: 'top'
    color: 0.7, 0.75, 0.8, 1

<FieldLabel@Label>:
    font_name: 'AppFont'
    size_hint_x: 0.42
    size_hint_y: None
    height: max(dp(44), self.texture_size[1] + dp(10))
    halign: 'left'
    valign: 'center'
    text_size: self.width, None
    font_size: '14sp'
    color: {_rgba(C_MUTED)}

<Row@BoxLayout>:
    size_hint_y: None
    height: self.minimum_height
    spacing: dp(6)

# One content block. Everything on a screen lives in one of these so spacing,
# padding and the surface colour are consistent instead of hand-tuned per page.
<Card@BoxLayout>:
    orientation: 'vertical'
    size_hint_y: None
    height: self.minimum_height
    padding: [dp(14), dp(12), dp(14), dp(12)]
    spacing: dp(8)
    canvas.before:
        Color:
            rgba: {_rgba(C_SURFACE)}
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(14)]
"""

# ---------------------------------------------------------------------------
# Screens. @@key@@ placeholders are replaced by _kv() with the current
# language's string; {{TOKEN}} blocks are generated programmatically.
# ---------------------------------------------------------------------------
# The screen manager skeleton. Loaded once and never rebuilt - it owns no
# translatable text, so it does not need to be.
KV_ROOT = """
ScreenManager:
    id: sm
    ScanScreen:
        name: 'scan'
    DeviceScreen:
        name: 'device'
    LogScreen:
        name: 'log'
    FirmwareScreen:
        name: 'firmware'
    OathScreen:
        name: 'oath'
    MgmtScreen:
        name: 'mgmt'
    VendorScreen:
        name: 'vendor'
    CounterScreen:
        name: 'counter'
"""

# Firmware page. Kept separate from the device page on purpose: flashing talks
# to the board in bootloader mode, which is a different USB personality from
# the running firmware, so mixing the two flows would mean connecting twice.
KV_FIRMWARE = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    # Top padding is dp(12) PLUS the Android status-bar height. Kivy lays out
    # from y=0 of the window, so without this inset the title row sits under
    # the clock/notch icons on any modern phone.
    padding: [dp(12), dp(12) + app.top_inset, dp(12), dp(12)]
    spacing: dp(8)
    Label:
        text: '@@sec_firmware@@'
        font_size: '20sp'
        bold: True
        size_hint_y: None
        height: dp(36)
    ScrollView:
        GridLayout:
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(8)
            padding: 0, dp(4)
            InfoLabel:
                text: '@@fw_intro@@'
                font_size: '14sp'
            InfoLabel:
                text: '@@fw_warn_unverified@@'
                color: 1, 0.72, 0.42, 1

            SectionLabel:
                text: '@@fw_sec_device@@'
            InfoLabel:
                text: '@@fw_enter_mode_hint@@'
            MenuButton:
                text: '@@fw_scan_bootloader@@'
                on_release: app.fw_scan()
            InfoLabel:
                id: fw_dev
                text: app.fw_dev_text
                font_size: '14sp'

            SectionLabel:
                text: '@@fw_sec_image@@'
            InfoLabel:
                text: '@@fw_pick_hint@@'
            MenuButton:
                text: '@@fw_pick_file@@'
                on_release: app.fw_pick()
            InfoLabel:
                id: fw_info
                text: app.fw_info_text
                font_size: '14sp'

            SectionLabel:
                text: '@@fw_sec_multi@@'
            InfoLabel:
                text: '@@fw_multi_hint@@'
                font_size: '13sp'
            GridLayout:
                id: fw_files
                cols: 1
                size_hint_y: None
                height: self.minimum_height
                spacing: dp(6)
            BoxLayout:
                size_hint_y: None
                height: dp(48)
                spacing: dp(6)
                MenuButton:
                    text: '@@fw_add_file@@'
                    on_release: app.fw_pick()
                MenuButton:
                    text: '@@fw_guess_layout@@'
                    on_release: app.fw_guess_offsets()
            BoxLayout:
                size_hint_y: None
                height: dp(48)
                spacing: dp(6)
                MenuButton:
                    text: '@@fw_clear_files@@'
                    on_release: app.fw_clear_files()

            SectionLabel:
                text: '@@fw_sec_write@@'
            BoxLayout:
                size_hint_y: None
                height: dp(48)
                spacing: dp(6)
                ToggleButton:
                    id: fw_erase_first
                    text: '@@fw_erase_first@@'
                    font_name: 'AppFont'
                    font_size: '13sp'
                    state: 'normal'
                    halign: 'center'
                    text_size: self.size
            InfoLabel:
                text: '@@fw_erase_first_hint@@'
                font_size: '12sp'
            DangerButton:
                id: btn_flash_all
                text: '@@fw_flash_esp@@'
                on_release: app.fw_flash()
            MenuButton:
                id: btn_write_uf2
                text: '@@fw_write_uf2@@'
                on_release: app.fw_write_uf2()
            InfoLabel:
                text: '@@fw_write_uf2_hint@@'
                font_size: '12sp'
            MenuButton:
                text: '@@fw_save_uf2@@'
                on_release: app.fw_save_uf2()

            SectionLabel:
                text: '@@fw_sec_recovery@@'
            InfoLabel:
                text: '@@fw_erase_note@@'
                color: 1, 0.72, 0.42, 1
            DangerButton:
                text: '@@fw_erase_btn@@'
                on_release: app.fw_erase()

            MenuButton:
                text: '@@btn_back_scan@@'
                on_release: app.back()
"""

# Screen bodies. Each one is an ANONYMOUS root widget, deliberately: a rule
# like `<ScanScreen>:` is registered against the class, and re-loading it does
# not replace the old rule - it ADDS another one, so every language switch
# piled another full set of widgets onto the screen (3 buttons, then 6, then
# 9...). An anonymous root produces an instance and no class rule, so nothing
# can accumulate. (Builder.unload_string does not reliably undo class rules.)
KV_SCAN = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    # Top padding is dp(12) PLUS the Android status-bar height. Kivy lays out
    # from y=0 of the window, so without this inset the title row sits under
    # the clock/notch icons on any modern phone.
    padding: [dp(14), dp(12) + app.top_inset, dp(14), dp(14)]
    spacing: dp(12)
    ScreenTitle:
        text: '@@app_title@@'
    Card:
        BoxLayout:
            size_hint_y: None
            height: dp(40)
            spacing: dp(8)
            Label:
                text: '@@language@@'
                size_hint_x: 0.36
                halign: 'left'
                valign: 'center'
                text_size: self.size
                font_size: '14sp'
            Spinner:
                id: lang_spinner
                values: app.lang_values
                text: app.lang_current
                font_name: 'AppFont'
                font_size: '14sp'
                on_text: app.on_lang_change(self.text)
    InfoLabel:
        id: status
        text: app.status_text
    PrimaryButton:
        text: '@@btn_scan@@'
        on_release: app.scan()
    SectionLabel:
        text: '@@scan_channels@@'
    ScrollView:
        GridLayout:
            id: list_box
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(10)
    GridLayout:
        cols: 3
        size_hint_y: None
        height: self.minimum_height
        spacing: dp(8)
        MenuButton:
            text: '@@btn_selftest@@'
            on_release: app.selftest()
        MenuButton:
            text: '@@btn_firmware@@'
            on_release: app.go('firmware')
        MenuButton:
            text: '@@btn_logs@@'
            on_release: app.go('log')
"""

KV_DEVICE = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    # Top padding is dp(12) PLUS the Android status-bar height. Kivy lays out
    # from y=0 of the window, so without this inset the title row sits under
    # the clock/notch icons on any modern phone.
    padding: [dp(12), dp(12) + app.top_inset, dp(12), dp(12)]
    spacing: dp(6)
    Label:
        # Same story as the scan-page status: the device summary grows with the
        # number of lines the firmware reports, and dp(150) cut it off.
        id: info
        text: app.device_text
        size_hint_y: None
        height: max(dp(120), self.texture_size[1] + dp(10))
        text_size: self.width, None
        font_size: '15sp'
        halign: 'left'
        valign: 'top'
    InfoLabel:
        text: app.channel_hint
    ScrollView:
        GridLayout:
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(6)
            padding: 0, dp(6)

            MenuButton:
                id: btn_refresh
                text: '@@btn_refresh@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.refresh()
            PrimaryButton:
                id: btn_read_phy
                text: '@@btn_read_phy@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.read_phy()

            SectionLabel:
                text: '@@sec_phy@@'
            Row:
                FieldLabel:
                    text: '@@field_vid@@'
                TextInput:
                    id: vid
                    multiline: False
                    input_filter: 'int'
            Row:
                FieldLabel:
                    text: '@@field_pid@@'
                TextInput:
                    id: pid
                    multiline: False
                    input_filter: 'int'
            Row:
                FieldLabel:
                    text: '@@field_usb_product@@'
                TextInput:
                    id: usb_product
                    multiline: False
            Row:
                FieldLabel:
                    text: '@@field_led_gpio@@'
                TextInput:
                    id: led_gpio
                    multiline: False
                    input_filter: 'int'
            Row:
                FieldLabel:
                    text: '@@field_led_btness@@'
                TextInput:
                    id: led_btness
                    multiline: False
                    input_filter: 'int'
            Row:
                FieldLabel:
                    text: '@@field_led_driver@@'
                Spinner:
                    id: led_driver
                    values: ['PICO', 'PIMORONI', 'WS2812', 'CYW43', 'NEOPIXEL', 'NONE']
                    text: 'PICO'
                    font_name: 'AppFont'
                    font_size: '15sp'
            InfoLabel:
                text: '@@hint_led_driver@@'
            Row:
                FieldLabel:
                    text: '@@field_up_btn@@'
                TextInput:
                    id: up_btn
                    multiline: False
                    input_filter: 'int'
            InfoLabel:
                text: '@@hint_up_btn@@'

            SectionLabel:
                text: '@@sec_opts@@'
            GridLayout:
                cols: 2
                size_hint_y: None
                height: dp(88)
                Chip:
                    id: opt_wcid
                    text: '@@opt_wcid@@'
                Chip:
                    id: opt_dimm
                    text: '@@opt_dimm@@'
                Chip:
                    id: opt_no_reset
                    text: '@@opt_no_reset@@'
                Chip:
                    id: opt_led_steady
                    text: '@@opt_led_steady@@'

            SectionLabel:
                text: '@@sec_curves@@'
            {{CURVE_GRID}}
            BoxLayout:
                size_hint_y: None
                height: dp(40)
                spacing: dp(6)
                Button:
                    font_name: 'AppFont'
                    text: '@@curves_all@@'
                    on_release: app.curves_all()
                Button:
                    font_name: 'AppFont'
                    text: '@@curves_none@@'
                    on_release: app.curves_none()
            Label:
                id: curves_value
                text: app.curves_text
                size_hint_y: None
                height: max(dp(26), self.texture_size[1] + dp(8))
                font_size: '13sp'
                halign: 'left'
                valign: 'top'
                text_size: self.width, None
                color: 0.7, 0.75, 0.8, 1

            GridLayout:
                cols: 4
                size_hint_y: None
                height: dp(44)
                Chip:
                    id: itf_ccid
                    text: 'CCID'
                    state: 'down'
                Chip:
                    id: itf_wcid
                    text: 'WCID'
                    state: 'down'
                Chip:
                    id: itf_hid
                    text: 'HID'
                    state: 'down'
                Chip:
                    id: itf_kb
                    text: 'KB'

            DangerButton:
                id: btn_write_phy
                text: '@@btn_write_phy@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.write_phy()

            SectionLabel:
                text: '@@sec_security@@'
            Label:
                id: sec_status
                text: app.secure_text
                size_hint_y: None
                height: max(dp(28), self.texture_size[1] + dp(8))
                font_size: '14sp'
                halign: 'left'
                valign: 'top'
                text_size: self.width, None
                color: 0.8, 0.85, 0.9, 1
            PrimaryButton:
                id: btn_read_secure
                text: '@@btn_read_secure@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.read_secure()
            MenuButton:
                id: btn_probe_secure
                text: '@@btn_probe_secure@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.probe_secure()
            Row:
                FieldLabel:
                    text: '@@field_bootkey@@'
                TextInput:
                    id: bootkey
                    multiline: False
                    input_filter: 'int'
                    text: '0'
            Chip:
                id: chk_lock
                size_hint_y: None
                height: dp(40)
                text: '@@chk_lock@@'
            DangerButton:
                id: btn_secure_boot
                text: '@@btn_secure_boot@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.set_secure_boot()

            SectionLabel:
                text: '@@sec_firmware@@'
            MenuButton:
                id: btn_wink
                text: '@@btn_wink@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.wink()
            MenuButton:
                id: btn_test_presence
                text: '@@btn_test_presence@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.test_presence()

            SectionLabel:
                text: '@@sec_uv@@'
            InfoLabel:
                text: '@@uv_explain@@'
                font_size: '13sp'
            InfoLabel:
                id: lbl_uv_state
                text: app.uv_state_text
                font_size: '13sp'
            BoxLayout:
                size_hint_y: None
                height: dp(44)
                spacing: dp(6)
                Label:
                    text: '@@uv_pin@@'
                    size_hint_x: 0.3
                    font_size: '13sp'
                    halign: 'left'
                    valign: 'middle'
                    text_size: self.size
                TextInput:
                    id: inp_pin
                    size_hint_x: 0.7
                    font_size: '14sp'
                    multiline: False
                    password: True
                    hint_text: '@@uv_pin_hint@@'
            DangerButton:
                id: btn_toggle_always_uv
                text: '@@btn_toggle_always_uv@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.toggle_always_uv()
            DangerButton:
                id: btn_set_min_pin
                text: '@@btn_set_min_pin@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.ask_set_min_pin()
            MenuButton:
                id: btn_reboot
                text: '@@btn_reboot@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.reboot(False)
            MenuButton:
                id: btn_reboot_bootsel
                text: '@@btn_reboot_bootsel@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.reboot(True)
            MenuButton:
                text: '@@btn_disconnect@@'
                on_release: app.disconnect()
            MenuButton:
                text: '@@btn_oath@@'
                disabled: app.busy
                on_release: app.go('oath')
            MenuButton:
                text: '@@btn_mgmt@@'
                disabled: app.busy
                on_release: app.go('mgmt')
            MenuButton:
                text: '@@btn_vendor@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.go('vendor')
            MenuButton:
                text: '@@btn_back_scan@@'
                on_release: app.home()
            MenuButton:
                text: '@@btn_counter@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.go('counter')
            MenuButton:
                text: '@@btn_logs@@'
                on_release: app.go('log')
"""

# OATH page. Talked to over the CCID channel, so it is unavailable while the
# device is only exposing FIDO - the buttons say so rather than failing later.
KV_OATH = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    padding: [dp(12), dp(12) + app.top_inset, dp(12), dp(12)]
    spacing: dp(6)
    Label:
        id: oath_info
        text: app.oath_text
        size_hint_y: None
        height: max(dp(70), self.texture_size[1] + dp(10))
        text_size: self.width, None
        font_size: '14sp'
        halign: 'left'
        valign: 'top'
    InfoLabel:
        text: app.oath_hint
    ScrollView:
        GridLayout:
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(6)
            padding: 0, dp(6)

            MenuButton:
                id: btn_oath_list
                text: '@@btn_oath_list@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.oath_list()
            PrimaryButton:
                id: btn_oath_calc_all
                text: '@@btn_oath_calc_all@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.oath_calc_all()

            SectionLabel:
                text: '@@sec_oath_add@@'
            Row:
                FieldLabel:
                    text: '@@field_oath_name@@'
                TextInput:
                    id: oath_name
                    multiline: False
            Row:
                FieldLabel:
                    text: '@@field_oath_secret@@'
                TextInput:
                    id: oath_secret
                    multiline: False
            PrimaryButton:
                id: btn_oath_put
                text: '@@btn_oath_put@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.oath_put()
            MenuButton:
                id: btn_oath_delete
                text: '@@btn_oath_delete@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.oath_delete()

            SectionLabel:
                text: '@@sec_oath_code@@'
            Row:
                FieldLabel:
                    text: '@@field_oath_code@@'
                TextInput:
                    id: oath_code
                    multiline: False
                    password: True
            PrimaryButton:
                id: btn_oath_set_code
                text: '@@btn_oath_set_code@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.oath_set_code()
            DangerButton:
                id: btn_oath_clear_code
                text: '@@btn_oath_clear_code@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.oath_clear_code()
            DangerButton:
                id: btn_oath_reset
                text: '@@btn_oath_reset@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.oath_reset()
            MenuButton:
                text: '@@btn_back_device@@'
                on_release: app.back()
            MenuButton:
                text: '@@btn_logs@@'
                on_release: app.go('log')
"""

# Management page. Reading the configuration is harmless; writing it and
# factory reset are not, so those are the only two guarded by a confirm.
KV_MGMT = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    padding: [dp(12), dp(12) + app.top_inset, dp(12), dp(12)]
    spacing: dp(6)
    Label:
        id: mgmt_info
        text: app.mgmt_text
        size_hint_y: None
        height: max(dp(120), self.texture_size[1] + dp(10))
        text_size: self.width, None
        font_size: '14sp'
        halign: 'left'
        valign: 'top'
    InfoLabel:
        text: app.mgmt_hint
    ScrollView:
        GridLayout:
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(6)
            padding: 0, dp(6)

            MenuButton:
                id: btn_mgmt_read
                text: '@@btn_mgmt_read@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.mgmt_read()
            SectionLabel:
                text: '@@sec_mgmt_itf@@'
            {{MGMT_ITF}}
            PrimaryButton:
                id: btn_mgmt_apply
                text: '@@btn_mgmt_apply@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.mgmt_apply()
            SectionLabel:
                text: '@@sec_mgmt_danger@@'
            DangerButton:
                id: btn_mgmt_reset
                text: '@@btn_mgmt_reset@@'
                disabled: app.busy or app.blocked_apdu
                on_release: app.mgmt_factory_reset()
            MenuButton:
                text: '@@btn_back_device@@'
                on_release: app.back()
            MenuButton:
                text: '@@btn_logs@@'
                on_release: app.go('log')
"""

# Credential policies and key backup. Everything here runs over the CTAP HID
# channel and needs a PIN token, so the page is gated on blocked_ctap rather
# than blocked_apdu like the CCID pages.
KV_VENDOR = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    padding: [dp(12), dp(12) + app.top_inset, dp(12), dp(12)]
    spacing: dp(6)
    Label:
        id: vendor_info
        text: app.vendor_text
        size_hint_y: None
        height: max(dp(90), self.texture_size[1] + dp(10))
        text_size: self.width, None
        font_size: '14sp'
        halign: 'left'
        valign: 'top'
    InfoLabel:
        text: app.vendor_hint
    ScrollView:
        GridLayout:
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(6)
            padding: 0, dp(6)

            InfoLabel:
                text: '@@vendor_need_pin@@'
            Row:
                FieldLabel:
                    text: '@@field_pin@@'
                TextInput:
                    id: vendor_pin
                    multiline: False
                    password: True
            PrimaryButton:
                id: btn_vendor_auth
                text: '@@btn_vendor_auth@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_auth()
            SectionLabel:
                text: '@@sec_vendor_switches@@'
            MenuButton:
                id: btn_vendor_nork
                text: '@@vendor_nork@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_nork()
            MenuButton:
                id: btn_vendor_mcuv
                text: '@@vendor_mcuv@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_mcuv()
            SectionLabel:
                text: '@@sec_vendor_single@@'
            Row:
                FieldLabel:
                    text: '@@vendor_slot@@'
                TextInput:
                    id: vendor_slot
                    multiline: False
            Row:
                FieldLabel:
                    text: '@@vendor_credid@@'
                TextInput:
                    id: vendor_credid
                    multiline: False
            Row:
                FieldLabel:
                    text: '@@vendor_expiry@@'
                TextInput:
                    id: vendor_expiry
                    multiline: False
            DangerButton:
                id: btn_vendor_revoke
                text: '@@btn_vendor_revoke@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_revoke()
            MenuButton:
                id: btn_vendor_expire
                text: '@@btn_vendor_expire@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_expire()
            MenuButton:
                id: btn_vendor_button
                text: '@@btn_vendor_button@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_button()
            SectionLabel:
                text: '@@sec_vendor_pinpolicy@@'
            Row:
                FieldLabel:
                    text: '@@vendor_minpin@@'
                TextInput:
                    id: vendor_minpin
                    multiline: False
            PrimaryButton:
                id: btn_vendor_pinpolicy
                text: '@@btn_vendor_pinpolicy@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_pinpolicy()
            SectionLabel:
                text: '@@sec_vendor_backup@@'
            MenuButton:
                id: btn_vendor_export
                text: '@@btn_vendor_export@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_export()
            MenuButton:
                id: btn_vendor_import
                text: '@@btn_vendor_import@@'
                disabled: app.busy or app.blocked_ctap
                on_release: app.vendor_import()
            InfoLabel:
                text: '@@vendor_import_note@@'
            InfoLabel:
                text: '@@vendor_phrase_note@@'
            MenuButton:
                text: '@@btn_back_device@@'
                on_release: app.back()
"""

KV_LOG = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    # Top padding is dp(12) PLUS the Android status-bar height. Kivy lays out
    # from y=0 of the window, so without this inset the title row sits under
    # the clock/notch icons on any modern phone.
    padding: [dp(12), dp(12) + app.top_inset, dp(12), dp(12)]
    spacing: dp(8)
    Label:
        text: '@@log_title@@'
        font_size: '20sp'
        size_hint_y: None
        height: dp(36)
    InfoLabel:
        # Where to find the file, since /data/data/... cannot be opened from a
        # file manager and "the log is saved" is useless without that.
        text: app.log_path_text
        font_size: '11sp'
    ScrollView:
        Label:
            id: logview
            # An empty log and a broken log look identical otherwise: both are
            # just a black rectangle. Say which one it is.
            text: app.log_text if app.log_text else '@@log_empty@@'
            size_hint_y: None
            height: max(self.texture_size[1], dp(400))
            text_size: self.width, None
            font_size: '12sp'
            halign: 'left'
            valign: 'top'
            color: 0.8, 0.85, 0.9, 1
    MenuButton:
        text: '@@btn_clear@@'
        on_release: app.clear_log()
    MenuButton:
        text: '@@btn_back@@'
        on_release: app.back()
"""

KV_COUNTER = """
BoxLayout:
    orientation: 'vertical'
    canvas.before:
        Color:
            rgba: 0.071, 0.086, 0.110, 1.000
        Rectangle:
            pos: self.pos
            size: self.size
    padding: [dp(14), dp(12) + app.top_inset, dp(14), dp(14)]
    spacing: dp(12)
    ScreenTitle:
        text: '@@counter_title@@'
    ScrollView:
        GridLayout:
            id: counter_box
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(12)
            Card:
                SectionLabel:
                    text: '@@counter_how_title@@'
                InfoLabel:
                    text: '@@counter_how_body@@'
                InfoLabel:
                    text: '@@counter_warn@@'
                    color: 1, 0.75, 0.42, 1
            Card:
                SectionLabel:
                    text: '@@counter_sample_title@@'
                Row:
                    FieldLabel:
                        text: '@@counter_rp@@'
                    TextInput:
                        id: counter_rp
                        text: app.counter_rp
                        multiline: False
                        size_hint_y: None
                        height: dp(46)
                        on_text: app.counter_rp = self.text
                Row:
                    FieldLabel:
                        text: '@@counter_pin@@'
                    TextInput:
                        id: counter_pin
                        text: app.counter_pin
                        password: True
                        multiline: False
                        size_hint_y: None
                        height: dp(46)
                        on_text: app.counter_pin = self.text
                PrimaryButton:
                    text: '@@counter_read@@'
                    disabled: app.busy or app.blocked_ctap
                    on_release: app.counter_read()
                InfoLabel:
                    text: app.counter_text
                    color: (1, 0.45, 0.35, 1) if app.counter_alert else (0.7, 0.75, 0.8, 1)
            Card:
                SectionLabel:
                    text: '@@counter_history_title@@'
                InfoLabel:
                    text: app.counter_history_text
                GridLayout:
                    cols: 2
                    size_hint_y: None
                    height: self.minimum_height
                    spacing: dp(8)
                    MenuButton:
                        text: '@@counter_refresh@@'
                        on_release: app.counter_show_history()
                    DangerButton:
                        text: '@@counter_clear@@'
                        on_release: app.counter_clear_history()
    MenuButton:
        text: '@@btn_back@@'
        on_release: app.back()
"""




# ---------------------------------------------------------------------------
# Imports that can be missing
# ---------------------------------------------------------------------------
# A half-finished upload leaves one module behind, and `from picokeyapp import
# ...` runs at import time - before build(), before any window exists. The
# process then dies with no dialog and no log, which is indistinguishable from
# "the app is broken". Catching it here turns that into a screen naming the
# missing file.
_IMPORT_ERROR = None
try:
    from picokeyapp import (counter, ctap, ctapcfg, detect, flasher, fonts,
                            i18n, mgmt, oath, usbhost, uf2write)
    from picokeyapp.mgmt import CAP_NAMES as MGMT_CAPS, ManagementApp
    from picokeyapp.oath import OathApp, SWError, base32_decode as oath_base32_decode
    from picokeyapp.vendor import VendorApp, VendorError
    from picokeyapp.pk import PicoKey, PhyData, PhyLedDriver, PhyOpt, PhyUsbItf
except Exception:
    _IMPORT_ERROR = traceback.format_exc()
    _write_log("IMPORT FAILURE\n" + _IMPORT_ERROR)

    def _missing(name):
        def _boom(*_a, **_k):
            raise RuntimeError(name)
        return _boom

    # Names used at module level below; importing them lazily would mean every
    # handler has to guard against them being absent.
    MGMT_CAPS = []
    ManagementApp = OathApp = None
    VendorApp = None
    counter = None
    oath_base32_decode = None
    class SWError(Exception):
        pass
    class VendorError(Exception):
        pass

# Imported from the defining module rather than the package, because the
# package __init__ is a separate file that has to be uploaded alongside this
# one. If the two ever get out of step - a partial upload, say - importing
# from the package raises ImportError at module load, and the app dies before
# a single widget exists. That is the worst possible failure mode: a black
# screen and no way to tell why.
try:
    from picokeyapp.pk.PicoKey import SecureBootError
except ImportError:                                     # pragma: no cover
    class SecureBootError(Exception):
        """Fallback when PicoKey.py has not caught up with main.py yet."""

_PLACEHOLDER = re.compile(r"@@([a-z_0-9]+)@@")
_TOKEN = re.compile(r"\{\{([A-Z_0-9]+)\}\}")
_SETTINGS_FILE = "ui_settings.json"

class UserError(Exception):
    """An expected, explainable failure - wrong channel, missing permission.

    These carry the advice the user needs in their own message. Printing a
    stack trace under them just buries that advice under several screens of
    frames that are identical every time.
    """


# Failures whose message already says what to do. Printing a traceback under
# them costs screen space and buys nothing, so _fail() skips it for these.
QUIET_ERRORS = (
    UserError,
    ctapcfg.ConfigError,
    SecureBootError,
    flasher.FirmwareError,
    ctap.CTAPError,
    ValueError,          # bad numeric input in a field
)

try:
    # A wrong PIN or a mismatched RP ID already says what to do; a traceback
    # underneath it only pushes that one line off the top of the log.
    QUIET_ERRORS += (counter.CounterError,)
except Exception:                                    # partial upload
    pass


class ScanScreen(Screen):
    pass


class DeviceScreen(Screen):
    pass


class OathScreen(Screen):
    pass


class MgmtScreen(Screen):
    pass


class VendorScreen(Screen):
    pass


class LogScreen(Screen):
    pass


class FirmwareScreen(Screen):
    pass


class CounterScreen(Screen):
    """Signature counter sampling (CTAP HID channel only)."""
    pass


def _kv_escape(text: str) -> str:
    """Make a translated string safe inside a KV single-quoted literal."""
    return text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n")


def _curve_grid_kv() -> str:
    """Generate the curve toggles; 11 entries are painful to keep by hand.

    Indentation here is relative; _kv() re-indents everything but the first
    line to the column where the {{CURVE_GRID}} placeholder actually sits, so
    this function does not need to know the template's own indentation.
    """
    rows, per_row = [], 3
    # Relative indentation only. _kv() re-indents everything but the first line
    # to the column where the {{CURVE_GRID}} placeholder actually sits, which
    # keeps this function independent of the template's own indentation.
    BODY = " " * 4
    for i in range(0, len(CURVES), per_row):
        chunk = CURVES[i:i + per_row]
        rows.append("GridLayout:\n")
        rows.append(BODY + "cols: %d\n" % per_row)
        rows.append(BODY + "size_hint_y: None\n")
        rows.append(BODY + "height: dp(40)\n")
        for j, (key, _bit) in enumerate(chunk):
            rows.append(BODY + "Chip:\n")
            rows.append(BODY + "    id: cv%d\n" % (i + j))
            rows.append(BODY + "    text: '@@%s@@'\n" % key)
            rows.append(BODY + "    on_release: app.curves_changed()\n")
    return "".join(rows)


class PicoKeyApp(App):
    status_text = StringProperty("")
    device_text = StringProperty("")
    log_text = StringProperty("")
    log_path_text = StringProperty("")

    def _refresh_log_path(self):
        paths = [p for p in _log_targets()]
        self.log_path_text = (i18n.t("log_file_at") + " " + paths[0]
                              if paths else "")
    secure_text = StringProperty("")
    curves_text = StringProperty("")
    # Extra top inset (Kivy dp) so content clears the Android status bar.
    # 0 on desktop; set from the framework dimension at build time.
    top_inset = NumericProperty(0)
    lang_values = ListProperty([i18n.LANG_NAMES[c] for c in i18n.LANGS])
    lang_current = StringProperty(i18n.LANG_NAMES[i18n.DEFAULT_LANG])
    # Bound to `disabled:` in the MenuButton rule - greys the buttons out while
    # a USB operation is in flight, which stops double taps from queueing a
    # second transfer on a transport that is already mid-exchange.
    busy = BooleanProperty(False)
    # A device exposes CCID and FIDO HID as two separate channels, and each
    # command only works on one of them. Greying out the buttons that need the
    # channel you are not on is worth more than any error message: the failure
    # only ever surfaced as "needs CCID, you are on HID" *after* the tap, with
    # a stack trace behind it, and people read that as a crash.
    blocked_apdu = BooleanProperty(False)
    blocked_ctap = BooleanProperty(False)
    channel_hint = StringProperty("")
    uv_state_text = StringProperty("")
    # Signature-counter screen state. These are properties so the freshly
    # built KV bodies (language switches rebuild every screen) pick them up
    # without any extra re-render step.
    counter_rp = StringProperty("")
    counter_pin = StringProperty("")
    counter_text = StringProperty("")
    counter_history_text = StringProperty("")
    # KV_COUNTER binds the result label's colour to this. Every app.<name>
    # used in a KV body must exist on the App instance at Builder.load_string
    # time - a missing one aborts the whole build with a BuilderException,
    # which on Android looks exactly like a crash on launch.
    counter_alert = BooleanProperty(False)
    connected = False
    # One list, shared by the startup preflight and _fill_screens(). Keeping
    # the templates in two places is how a new screen ends up parsed but
    # never checked (or the other way round).
    _SCREEN_TEMPLATES = (
        ("scan", KV_SCAN), ("device", KV_DEVICE),
        ("log", KV_LOG), ("firmware", KV_FIRMWARE),
        ("oath", KV_OATH), ("mgmt", KV_MGMT),
        ("vendor", KV_VENDOR),
        ("counter", KV_COUNTER),
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.title = i18n.t("app_title")
        self.kind = None               # 'apdu' | 'ctap'
        self.transport = None
        self.pk = None
        self.channel = None
        self._channels = []
        self._switching_lang = False
        self._rules_loaded = False
        # structured device data, so the info block can be re-rendered when the
        # language changes without talking to the device again
        self._dev = None
        self._secure = None
        self._phy = None
        # firmware page state
        self._fw_data = None
        self._fw_dev = None
        self._fw_kind = None
        # Multi-image flashing: a list of {"name", "data", "offset"} dicts.
        # Empty means the plain single-file path, which stays the default.
        self._fw_files = []
        # Credential-policy page: the PIN/UV token the device issued, held in
        # memory only, and the last exported backup blob.
        self._vendor_pin_token = None
        self._vendor_blob = None
        # authenticatorGetInfo of the current CTAP connection, kept so the UV
        # section can show alwaysUv without another round trip to the device.
        self._ctap_info = None
        # Log lines are buffered here and flushed on the main thread; see log().
        self._log_lock = threading.Lock()
        self._log_pending = []
        # Where the hardware/back button goes. Kivy's ScreenManager only knows
        # the current screen; without a stack every "back" control had to guess
        # a hard-coded destination, which is why opening several pages in a row
        # returned to an unrelated one.
        self._nav_stack = []
        self._keyboard_bound = False
        self._counter_store_obj = None

    # ------------------------------------------------------------ plumbing

    def build(self):
        """Never let a startup failure be a silent exit.

        An exception raised here - a KV parse error, a missing translation, a
        half-finished upload - used to kill the process before any window
        existed. On a phone that is indistinguishable from a crash on launch,
        and there is nothing to go on: no dialog, no log, no way to tell what
        broke. Showing the traceback on screen instead turns "it just closes"
        into something that can actually be reported and fixed.
        """
        if _IMPORT_ERROR is not None:
            # Nothing below can work without those modules, and no translation
            # is available either - i18n may be one of the missing ones.
            return self._crash_screen(
                "缺少模块 / Missing modules:\n\n" + _IMPORT_ERROR
                + "\n\n上传时漏了文件。请确认 picokeyapp/ 下有 "
                  "ctapcfg.py 与 uvcrypto.py。\n"
                  "A file is missing from the upload. Check that picokeyapp/ "
                  "contains ctapcfg.py and uvcrypto.py.")
        self._refresh_log_path()
        _rotate_log()
        _install_excepthooks()
        _write_log("=== PicoKey Manager start %s | v%s | build %s%s ===\n" %
                   (time.strftime("%Y-%m-%d %H:%M:%S"),
                    APP_VERSION, BUILD_COMMIT, _android_runtime()))
        try:
            return self._build_impl()
        except Exception:
            detail = traceback.format_exc()
            # The crash screen shows it, but only until the app is dismissed.
            # Writing it too means the reason survives the restart.
            _write_log("STARTUP FAILURE\n" + detail)
            return self._crash_screen(detail)

    @staticmethod
    def _crash_screen(detail: str):
        """A plain error screen, built without touching the app's own KV."""
        from kivy.uix.boxlayout import BoxLayout
        from kivy.uix.label import Label
        from kivy.uix.scrollview import ScrollView

        runtime = _android_runtime().strip(" |")
        if runtime:
            detail = "Runtime: %s\n\n%s" % (runtime, detail)
        root = BoxLayout(orientation="vertical", padding=[12, 24, 12, 12])
        root.add_widget(Label(
            text="启动失败 / Startup failed", size_hint_y=None, height=40,
            font_size="18sp", bold=True, color=(1, 0.4, 0.35, 1)))
        scroll = ScrollView()
        body = Label(text=detail, font_size="11sp",
                     size_hint_y=None, halign="left", valign="top",
                     color=(0.9, 0.9, 0.9, 1))
        body.bind(texture_size=lambda _w, size: setattr(
            body, "height", max(size[1], 1)))
        body.text_size = (None, None)
        scroll.add_widget(body)
        root.add_widget(scroll)
        return root

    def _ensure_kv_bindings(self):
        """Do not let one undeclared ``app.<name>`` abort the whole startup.

        Builder.load_string() resolves app.* with getattr() *while it parses*,
        so a single missing attribute raises BuilderException and build() dies
        before any window exists - v0.4.1 shipped exactly that with
        app.counter_alert. tools/check_kv_bindings.py checks the source, but
        it cannot see a stale APK, nor a KV fragment assembled at runtime.

        Scan the exact strings we are about to parse, give any missing name a
        harmless default so parsing succeeds, and write a loud warning into
        the persistent log. The screen then renders with a static default
        instead of the app refusing to start; the warning tells the next
        release what to declare properly.

        The first log line also records the preflight result, so an old APK
        (which has no such line) can be told apart from a current build.
        """
        bodies = [KV_RULES, KV_ROOT]
        for name, template in self._SCREEN_TEMPLATES:
            try:
                bodies.append(self._kv(template))
            except Exception:
                # _kv() expands MGMT_ITF from live device state; at startup
                # there is none. The raw template still carries every binding.
                bodies.append(template)
        missing = set()
        for body in bodies:
            for match in re.finditer(r"\bapp\.([A-Za-z_][A-Za-z0-9_]*)", body):
                if not hasattr(self, match.group(1)):
                    missing.add(match.group(1))
        for attr in sorted(missing):
            try:
                setattr(self, attr, False)
                _write_log("KV BINDING WARNING: app.%s is not declared on "
                           "PicoKeyApp; using a static default. Declare it as "
                           "a Kivy Property in the next release.\n" % attr)
            except Exception:
                _write_log("KV BINDING WARNING: app.%s is missing and could "
                           "not be auto-filled.\n%s" % (attr, traceback.format_exc()))
        _write_log("KV preflight: %d templates, %d missing binding(s)\n"
                   % (len(bodies), len(missing)))
        return missing

    def _build_impl(self):
        # Android's hardware back key. Without this the OS closes the app from
        # any sub-page instead of walking back through the pages we opened.
        if not self._keyboard_bound:
            Window.bind(on_keyboard=self._on_keyboard)
            self._keyboard_bound = True

        # Must happen before any widget exists, otherwise the first labels are
        # laid out with Roboto and never re-measure.
        if not fonts.register():
            self._font_warning = True

        # pyjnius can only resolve Java classes from the thread that has the
        # Android class loader attached. Doing it here (UI thread) caches them,
        # which is what lets the USB code run from worker threads later.
        if platform == "android":
            # Status-bar inset must be read before the screens are built,
            # otherwise the first layout pass uses 0 and the title row is
            # drawn under the notch until something forces a re-layout.
            self.top_inset = usbhost.status_bar_height_dp()
            if self.top_inset:
                self.log(i18n.t("diag_inset", value=int(self.top_inset)))
            missing = usbhost.preload_java_classes()
            self.log(i18n.t("diag_preload_title") + ": "
                     + (i18n.t("diag_preload_ok") if not missing
                        else i18n.t("diag_preload_missing", names=", ".join(missing))))

        self._load_language()
        # Must run before _build_root(), the first Builder.load_string() call.
        self._ensure_kv_bindings()
        self.status_text = i18n.t("scan_intro")
        self.device_text = i18n.t("not_connected")
        root = self._build_root()
        self._fill_screens(root)
        return root

    def _kv(self, template: str) -> str:
        """Fill in the @@key@@ and {{TOKEN}} holes of one screen template."""
        def rep(match):
            return _kv_escape(i18n.t(match.group(1)))

        kv = _TOKEN.sub(self._expand_token(template), template)
        return _PLACEHOLDER.sub(rep, kv)

    def _expand_token(self, template):
        """Return the replacement for a {{TOKEN}} placeholder.

        The placeholder already carries the template's leading whitespace, but
        that only reaches the first generated line - the rest would land at
        column 0 and break the parser. So every line after the first gets the
        placeholder's own indent added back.

        This must stay an instance method: the MGMT_ITF branch calls
        self._mgmt_itf_kv(), and the returned `replace` closure captures
        `self`. Marking it @staticmethod leaves that name unbound, which only
        blows up on the one template that actually uses MGMT_ITF (KV_MGMT),
        i.e. at startup, after the first five screens have already loaded.
        """
        def replace(match):
            name = match.group(1)
            if name == "CURVE_GRID":
                text = _curve_grid_kv()
            elif name == "MGMT_ITF":
                text = self._mgmt_itf_kv()
            else:
                return ""
            # indentation of the line the placeholder sits on
            head = template[:match.start()]
            indent = head[head.rfind("\n") + 1:] if "\n" in head else head
            if indent.strip():
                indent = ""
            lines = text.split("\n")
            out = [lines[0]]
            for line in lines[1:]:
                out.append(indent + line if line.strip() else line)
            return "\n".join(out)

        return replace

    def _build_root(self):
        """Create the screen manager. Called once, at startup."""
        if not self._rules_loaded:
            Builder.load_string(KV_RULES)
            self._rules_loaded = True
        return Builder.load_string(KV_ROOT)

    def _fill_screens(self, root=None):
        """(Re)build the contents of all three screens in the current language.

        `root` is explicit because build() runs before App.root is assigned.

        Each body is an anonymous widget, so this can be called as often as
        needed without accumulating class rules. The old content is removed
        first - the widgets are simply dropped, no Builder state involved.
        """
        root = root if root is not None else self.root
        for name, template in self._SCREEN_TEMPLATES:
            screen = root.get_screen(name)
            old = getattr(screen, "content", None)
            if old is not None:
                screen.remove_widget(old)
            try:
                content = Builder.load_string(self._kv(template))
            except Exception:
                # One broken screen must not take the other seven (and the
                # whole launch) with it. Deliberately ASCII-only and no custom
                # font here: this is the fallback path, so it must not depend
                # on i18n or font registration having succeeded either.
                _write_log("SCREEN %s FAILED\n%s"
                           % (name, traceback.format_exc()))
                content = Label(
                    text="[%s] screen failed to load\n"
                         "See picokey.log for the traceback." % name,
                    color=(1, 0.45, 0.35, 1), font_size="14sp",
                    halign="center", valign="middle")
            screen.content = content          # keeps .ids reachable, see ids_of()
            screen.add_widget(content)

    # ----------------------------------------------------------- language

    def _settings_path(self) -> str:
        try:
            folder = self.user_data_dir
            os.makedirs(folder, exist_ok=True)
            return os.path.join(folder, _SETTINGS_FILE)
        except Exception:
            return _SETTINGS_FILE

    def _load_language(self):
        try:
            with open(self._settings_path(), "r", encoding="utf-8") as fh:
                code = json.load(fh).get("language")
            if code in i18n.LANGS:
                i18n.set_lang(code)
        except Exception:
            pass
        self.lang_current = i18n.LANG_NAMES[i18n.get_lang()]
        self.lang_values = [i18n.LANG_NAMES[c] for c in i18n.LANGS]

    def _save_language(self, code: str):
        try:
            with open(self._settings_path(), "w", encoding="utf-8") as fh:
                json.dump({"language": code}, fh)
        except Exception:
            pass

    def on_lang_change(self, display_name: str):
        if self._switching_lang:
            return
        code = None
        for candidate, name in i18n.LANG_NAMES.items():
            if name == display_name:
                code = candidate
                break
        if code is None or code == i18n.get_lang():
            return
        self.set_language(code)

    def ids_of(self, screen_name: str):
        """ids of a screen body.

        They live on the content widget, not on the Screen itself, because the
        body is built as an anonymous root.
        """
        screen = self.root.get_screen(screen_name)
        return getattr(screen, "content", screen).ids

    def set_language(self, code: str):
        """Switch language and rebuild the UI with the new strings."""
        i18n.set_lang(code)
        self._save_language(code)
        self.lang_current = i18n.LANG_NAMES[code]
        self.title = i18n.t("app_title")

        if self._dev is None:
            self.status_text = i18n.t("scan_intro")
        else:
            self.status_text = i18n.t("connected")
        self._render_device_text()
        self._render_secure_text()
        self._render_curves_text()

        # No need to touch the Window at all: the screen manager stays put and
        # only the three bodies are rebuilt, so every binding keeps working and
        # the buttons stay tappable.
        self._switching_lang = True
        try:
            self._fill_screens()
        finally:
            self._switching_lang = False

        # The scan list and the PHY inputs are built imperatively, so they have
        # to be repopulated on the freshly built bodies.
        if self._channels:
            self._render_channel_list(self._channels)
        self._fill_phy_fields()
        self.log(f"[i18n] language -> {code}")

    # --------------------------------------------------------------- log

    def log(self, msg: str):
        """Append one line to the log, from any thread.

        Half the log calls happen inside `_worker`'s `fn()`, which runs on a
        background thread. `log_text` is a Kivy StringProperty bound to a
        Label, so assigning to it from there drives texture creation off the
        main thread - and Kivy's GL context is only valid on the main one.
        The damage does not show up as a crash: the log area just stops
        painting and renders as a black rectangle, which is exactly what
        "the log disappeared" looks like.

        So the text is queued here and appended from the main thread, the same
        way the keepalive callback already does it.
        """
        line = str(msg)
        _write_log("[%s] %s\n" % (_stamp(), line))
        with self._log_lock:
            self._log_pending.append(line)
        Clock.schedule_once(self._flush_log)

    def _flush_log(self, _dt):
        with self._log_lock:
            if not self._log_pending:
                return
            lines = self._log_pending
            self._log_pending = []
        self.log_text += "".join(line + "\n" for line in lines)
        if len(self.log_text) > 20000:
            self.log_text = self.log_text[-20000:]

    def clear_log(self):
        self.log_text = ""

    # ------------------------------------------------------------ navigation

    _BACK_KEYS = (27, 1001)      # ESC / Android hardware back

    def go(self, name: str, record: bool = True):
        """Switch screens and remember the one we left.

        Every "back" control used to hard-code 'device' or 'scan'. Open three
        pages in a row and the last one returned somewhere unrelated - the
        ScreenManager has no history of its own, so the app has to keep it.
        """
        if not hasattr(self.root, "current"):
            return                                  # startup crash screen
        current = self.root.current
        if name == current:
            return
        if record and name in self.root.screen_names:
            stack = self._nav_stack
            if name in stack:
                # Revisiting a page already in the stack: drop everything
                # above it instead of pushing a duplicate.
                del stack[stack.index(name):]
            stack.append(current)
            del stack[:-12]                         # bounded, just in case
        self.root.current = name

    def back(self):
        """Return to the previous screen, or to the start if there is none."""
        if not hasattr(self.root, "current"):
            return
        while self._nav_stack:
            target = self._nav_stack.pop()
            if target in self.root.screen_names and target != self.root.current:
                self.root.current = target
                return
        self.root.current = "scan"

    def home(self):
        """Explicit 'back to scan' action: forget the whole history."""
        self._nav_stack.clear()
        if hasattr(self.root, "current"):
            self.root.current = "scan"

    def _on_keyboard(self, _window, key, *_rest):
        # On the start screen let Android close the app; anywhere else walk
        # the stack. Returning True consumes the event.
        if key in self._BACK_KEYS and hasattr(self.root, "current"):
            if self.root.current == "scan":
                return False
            self.back()
            return True
        return False

    # ------------------------------------------------------ signature counter

    def _counter_store(self):
        """Lazily create the local history store (never touches the device)."""
        if self._counter_store_obj is None:
            try:
                folder = self.user_data_dir
                os.makedirs(folder, exist_ok=True)
                path = os.path.join(folder, "counter_history.json")
            except Exception:
                path = "counter_history.json"
            self._counter_store_obj = counter.CounterStore(path)
        return self._counter_store_obj

    def counter_read(self):
        """Sample signCount through one getAssertion and compare with history."""
        # Clear the alert first: the early returns below, and any failure in
        # the worker thread (which goes through _fail instead of done()), must
        # not leave a stale red result on screen.
        self.counter_alert = False
        if counter is None:
            self.counter_text = i18n.t("counter_need_ctap")
            return
        if self.kind != "ctap" or self.transport is None:
            self.counter_text = i18n.t("counter_need_ctap")
            return
        rp = (self.counter_rp or "").strip()
        pin = self.counter_pin or ""
        if not rp or not pin:
            self.counter_text = i18n.t("counter_need_input")
            return

        def work():
            reader = counter.CounterReader(self.transport)
            entry = reader.sample(rp, pin, on_keepalive=self._on_keepalive)
            return self._counter_store().record(entry)

        def done(res):
            self._done()
            # Keep the colour in step with the text: "counter unused" is a
            # note, not an error; a rollback is the one case to flag red.
            self.counter_alert = bool(
                res.get("regression") and not res.get("counter_unused"))
            self.counter_text = self._format_counter_result(res)
            self.counter_show_history()
            self.log(i18n.t(
                "msg_counter_log", rp=res["rp_id"],
                cred=(res["cred_id"] or "-")[:16],
                n=res["sign_count"], prev=res["previous"],
                high=res["max"], regression=res["regression"]))

        self._worker(work, done, i18n.t("counter_reading"))

    def _format_counter_result(self, res: dict) -> str:
        prev = res.get("previous")
        delta = res.get("delta")
        if isinstance(delta, int):
            delta_text = "%+d" % delta
        else:
            delta_text = "-"
        cred = res.get("cred_id") or "-"
        text = i18n.t("counter_result", rp=res["rp_id"],
                      cred=(cred[:16] + "...") if len(cred) > 16 else cred,
                      n=res["sign_count"],
                      prev=prev if prev is not None else "-",
                      delta=delta_text, high=res["max"],
                      samples=res["sample_count"])
        if res.get("counter_unused"):
            text += "\n\n" + i18n.t("counter_unused")
        elif res.get("regression"):
            text += "\n\n" + i18n.t(
                "counter_regression", n=res["sign_count"], prev=prev)
        return text

    def counter_show_history(self):
        rows = self._counter_store().summary()
        if not rows:
            self.counter_history_text = i18n.t("counter_history_empty")
            return
        lines = []
        for r in rows:
            cred = r["key"]
            cred = (cred[:12] + "...") if len(cred) > 12 else cred
            samples = r.get("samples") or []
            when = ""
            if samples:
                try:
                    when = time.strftime(
                        "%m-%d %H:%M", time.localtime(samples[-1]["at"]))
                except Exception:
                    when = ""
            lines.append(i18n.t(
                "counter_history_row", rp=r["rp_id"] or "-", cred=cred,
                last=r["last"], high=r["max"],
                n=len(samples), when=when or "-"))
        self.counter_history_text = "\n".join(lines)

    def counter_clear_history(self):
        self._counter_store().clear()
        self.counter_alert = False
        self.counter_show_history()
        self.log(i18n.t("counter_history_cleared"))

    # ---------------------------------------------------------------- OATH

    def _oath(self):
        """An OATH client over the current CCID connection.

        Re-selecting on every call is deliberate: the applet publishes its
        challenge in the SELECT answer, and that challenge is only valid for
        the session it was issued in.
        """
        pk = self._require_apdu()
        app = OathApp(pk)
        app.select()
        return app

    def oath_list(self):
        def work():
            app = self._oath()
            try:
                return {"creds": app.list(), "locked": app.code_required}
            except SWError:
                # No access code set and none needed: listing still works.
                return {"creds": app.list(), "locked": False}

        def done(res):
            creds = res["creds"]
            self._oath_creds = creds
            lines = [i18n.t("oath_empty")] if not creds else [
                "%s  %s" % (c["name"], c["type"]) for c in creds]
            self.oath_text = "\n".join(lines)
            self.oath_hint = (i18n.t("oath_locked") if res["locked"]
                              else i18n.t("oath_unlocked"))
            self._done(i18n.t("oath_listed", n=len(creds)))

        self._worker(work, done, i18n.t("msg_processing"))

    def oath_calc_all(self):
        def work():
            return self._oath().calculate_all()

        def done(rows):
            self.oath_text = "\n".join("%s   %s" % (r["name"], r.get("otp", "—"))
                                        for r in rows) or i18n.t("oath_empty")
            self._done(i18n.t("oath_calculated", n=len(rows)))

        self._worker(work, done, i18n.t("msg_processing"))

    def oath_put(self):
        ids = self.ids_of("oath")
        name = ids["oath_name"].text.strip()
        secret = ids["oath_secret"].text.strip()
        if not name:
            self.status_text = i18n.t("oath_need_name")
            return
        try:
            key = oath_base32_decode(secret) if secret else b""
        except Exception:
            key = None
        if key is None:
            self.status_text = i18n.t("oath_bad_secret")
            return
        if not key:
            import secrets as _secrets
            key = _secrets.token_bytes(20)

        def work():
            self._oath().put(name, key)
            return name

        def done(_n):
            self._done(i18n.t("oath_stored", name=name))
            self.oath_list()

        self._worker(work, done, i18n.t("msg_processing"))

    def oath_delete(self):
        ids = self.ids_of("oath")
        name = ids["oath_name"].text.strip()
        if not name:
            self.status_text = i18n.t("oath_need_name")
            return

        def work():
            self._oath().delete(name)
            return name

        def done(_n):
            self._done(i18n.t("oath_deleted", name=name))
            self.oath_list()

        self._worker(work, done, i18n.t("msg_processing"))

    def oath_set_code(self):
        ids = self.ids_of("oath")
        code = ids["oath_code"].text.encode("utf-8")
        if not code:
            self.status_text = i18n.t("oath_need_code")
            return

        def work():
            self._oath().set_code(code)
            return None

        def done(_):
            self._done(i18n.t("oath_code_set"))

        self._worker(work, done, i18n.t("msg_processing"))

    def oath_clear_code(self):
        def work():
            self._oath().set_code(b"")
            return None

        def done(_):
            self._done(i18n.t("oath_code_cleared"))

        self._worker(work, done, i18n.t("msg_processing"))

    def oath_reset(self):
        self._ask_confirm(i18n.t("oath_reset_title"),
                          i18n.t("oath_reset_body"),
                          i18n.t("oath_reset_go"),
                          lambda _v: self._oath_reset(), typed_word="DELETE")

    def _oath_reset(self):
        def work():
            self._oath().reset()
            return None

        def done(_):
            self._done(i18n.t("oath_reset_done"))
            self.oath_list()

        self._worker(work, done, i18n.t("msg_processing"))

    # --------------------------------------------------------- management

    def _mgmt(self):
        pk = self._require_apdu()
        app = ManagementApp(pk)
        app.select()
        return app

    def _mgmt_itf_kv(self):
        """One toggle per USB interface the device can expose.

        Built from the capabilities reported by the last config read, so an
        interface the device does not implement is never offered.
        """
        rows = []
        for i, (mask, name) in enumerate(MGMT_CAPS):
            rows.append("Row:")
            rows.append("    FieldLabel:")
            rows.append("        text: '%s'" % name)
            rows.append("    ToggleButton:")
            rows.append("        id: itf%d" % i)
            rows.append("        text: '%s'" % name)
        return "\n".join(rows)

    def mgmt_read(self):
        def work():
            return self._mgmt().read_config()

        def done(cfg):
            self._mgmt_cfg = cfg
            names = cfg.get("usb_enabled_names", [])
            sup = cfg.get("usb_supported_names", [])
            lines = [i18n.t("mgmt_version", v=cfg.get("version", "—")),
                     i18n.t("mgmt_serial", s="%08X" % cfg.get("serial", 0)),
                     i18n.t("mgmt_enabled", v=", ".join(names) or "—"),
                     i18n.t("mgmt_supported", v=", ".join(sup) or "—")]
            self.mgmt_text = "\n".join(lines)
            self.mgmt_hint = i18n.t("mgmt_locked") if cfg.get("config_lock") \
                else i18n.t("mgmt_unlocked")
            ids = self.ids_of("mgmt")
            for i, (mask, _n) in enumerate(MGMT_CAPS):
                key = "itf%d" % i
                if key in ids:
                    ids[key].state = "down" if mask & cfg.get("usb_enabled", 0) \
                        else "normal"
            self._done(i18n.t("mgmt_read_done"))

        self._worker(work, done, i18n.t("msg_processing"))

    def mgmt_apply(self):
        cfg = getattr(self, "_mgmt_cfg", None)
        ids = self.ids_of("mgmt")
        mask = 0
        for i, (m, _n) in enumerate(MGMT_CAPS):
            if ids.get("itf%d" % i) is not None and ids["itf%d" % i].state == "down":
                mask |= m
        if mask == 0:
            self.status_text = i18n.t("mgmt_need_one")
            return

        def work():
            self._mgmt().set_usb_enabled(mask)
            return mask

        def done(_m):
            self._done(i18n.t("mgmt_applied"))
            self.mgmt_read()

        self._worker(work, done, i18n.t("msg_processing"))

    def mgmt_factory_reset(self):
        self._ask_confirm(i18n.t("mgmt_reset_title"),
                          i18n.t("mgmt_reset_body"),
                          i18n.t("mgmt_reset_go"),
                          lambda _v: self._mgmt_factory_reset(),
                          typed_word="ERASE")

    def _mgmt_factory_reset(self):
        def work():
            self._mgmt().factory_reset()
            return None

        def done(_):
            self._done(i18n.t("mgmt_reset_done"))
            self.oath_text = ""
            self.mgmt_text = ""

        self._worker(work, done, i18n.t("msg_processing"))

    # --------------------------------------------------------------- vendor

    def _vendor(self):
        """A vendor-command client over the current CTAP connection.

        Everything in this section is a CTAP authenticatorConfig exchange, so
        it needs the FIDO channel. Pointing it at a CCID connection would fail
        in a confusing way: the board is connected, the button does nothing.
        """
        if self.kind != "ctap" or self.transport is None:
            raise UserError(i18n.t("err_no_ctap"))
        return VendorApp(self.transport)

    def _vendor_token(self, app=None):
        """The token cached by the last `vendor_auth`, or a clear refusal."""
        token = getattr(self, "_vendor_pin_token", None)
        if token is None:
            raise UserError(i18n.t("vendor_need_token"))
        return token

    def _vendor_pin(self) -> str:
        ids = self.ids_of("vendor")
        box = ids.get("vendor_pin")
        pin = (box.text if box is not None else "") or ""
        pin = pin.strip()
        if not pin:
            raise UserError(i18n.t("uv_pin_required"))
        return pin

    def _vendor_target(self):
        """(slot, cred_id) from the screen - exactly one of them, or None.

        The firmware rejects a command that names both, and rejects one that
        names neither, so the two are parsed once here rather than in every
        handler.
        """
        ids = self.ids_of("vendor")
        slot_raw = ((ids["vendor_slot"].text or "").strip()
                    if ids.get("vendor_slot") is not None else "")
        cred_raw = ((ids["vendor_credid"].text or "").strip()
                    if ids.get("vendor_credid") is not None else "")

        if cred_raw and slot_raw:
            # The firmware takes exactly one and refuses a request naming
            # both. Picking one silently would apply the policy to a different
            # credential than the operator meant.
            raise UserError(i18n.t("vendor_one_target"))
        if cred_raw:
            try:
                return None, bytes.fromhex(cred_raw)
            except ValueError:
                raise UserError(i18n.t("vendor_bad_hex"))
        if slot_raw:
            try:
                return int(slot_raw, 0), None
            except ValueError:
                raise UserError(i18n.t("vendor_bad_slot"))
        return None, None

    def _vendor_require_target(self):
        slot, cred = self._vendor_target()
        if slot is None and cred is None:
            raise UserError(i18n.t("vendor_need_target"))
        return slot, cred

    def _vendor_run(self, work, ok_text, log_text=""):
        """Run `work` off the UI thread and report either way."""

        def done(res):
            self._done(ok_text)
            if log_text:
                self.log(log_text)
            self._vendor_hint(res)

        self._worker(work, done, i18n.t("msg_processing"))

    def _vendor_hint(self, _res=None):
        self.vendor_hint = i18n.t("vendor_ready")

    def vendor_auth(self):
        """Exchange the PIN for a token that authorises the policy commands."""
        try:
            pin = self._vendor_pin()
        except UserError as exc:
            self.status_text = str(exc)
            return

        def work():
            token = self._vendor().get_pin_token(pin)
            # The token is only kept in memory. Writing it anywhere would undo
            # the point of the PIN exchange.
            self._vendor_pin_token = token
            return True

        def done(_):
            self._done(i18n.t("vendor_authed"))
            self.vendor_hint = i18n.t("vendor_ready")

        self._worker(work, done, i18n.t("msg_processing"))

    def vendor_nork(self):
        self._vendor_toggle("toggle_nork", "nork")

    def vendor_mcuv(self):
        self._vendor_toggle("toggle_mcuv", "mcuv")

    def _vendor_toggle(self, method, tag):
        """Run one of the two global bit flips.

        Both are toggles, so pressing the same button twice returns to where
        it started - the label says so rather than claiming a fixed state.
        """
        try:
            token = self._vendor_token()
        except UserError as exc:
            self.status_text = str(exc)
            return

        def work():
            getattr(self._vendor(), method)(token)
            return True

        def done(_):
            self._done(i18n.t("vendor_done"))
            self.log(f"vendor: {tag} toggled")

        self._worker(work, done, i18n.t("msg_processing"))

    def vendor_revoke(self):
        """Revoke one credential - there is no way to undo this."""
        try:
            slot, cred = self._vendor_require_target()
            token = self._vendor_token()
        except UserError as exc:
            self.status_text = str(exc)
            return

        self._ask_confirm(i18n.t("vendor_revoke_title"),
                          i18n.t("vendor_revoke_body"),
                          i18n.t("vendor_revoke_go"),
                          lambda _v: self._vendor_revoke(slot, cred, token),
                          typed_word="REVOKE")

    def _vendor_revoke(self, slot, cred, token):
        def work():
            self._vendor().revoke_credential(slot=slot, cred_id=cred,
                                             pin_token=token)
            return True

        def done(_):
            self._done(i18n.t("vendor_done"))
            self.log("vendor: credential revoked")

        self._worker(work, done, i18n.t("msg_processing"))

    def vendor_expire(self):
        try:
            slot, cred = self._vendor_require_target()
            token = self._vendor_token()
        except UserError as exc:
            self.status_text = str(exc)
            return
        ids = self.ids_of("vendor")
        raw = ((ids["vendor_expiry"].text or "").strip()
               if ids.get("vendor_expiry") is not None else "")
        try:
            stamp = int(raw, 0)
        except (TypeError, ValueError):
            self.status_text = i18n.t("vendor_bad_expiry")
            return

        def work():
            self._vendor().expire_credential(stamp, slot=slot, cred_id=cred,
                                             pin_token=token)
            return True

        def done(_):
            self._done(i18n.t("vendor_done"))
            self.log(f"vendor: expiry set to {stamp}")

        self._worker(work, done, i18n.t("msg_processing"))

    def vendor_button(self):
        try:
            slot, cred = self._vendor_require_target()
            token = self._vendor_token()
        except UserError as exc:
            self.status_text = str(exc)
            return

        def work():
            self._vendor().require_button(True, slot=slot, cred_id=cred,
                                          pin_token=token)
            return True

        def done(_):
            self._done(i18n.t("vendor_done"))
            self.log("vendor: button required")

        self._worker(work, done, i18n.t("msg_processing"))

    def vendor_pinpolicy(self):
        try:
            token = self._vendor_token()
        except UserError as exc:
            self.status_text = str(exc)
            return
        ids = self.ids_of("vendor")
        raw = ((ids["vendor_minpin"].text or "").strip()
               if ids.get("vendor_minpin") is not None else "")
        try:
            length = int(raw, 0)
        except (TypeError, ValueError):
            self.status_text = i18n.t("uv_bad_length")
            return
        if length < 4:
            self.status_text = i18n.t("uv_bad_length")
            return

        def work():
            self._vendor().set_pin_policy(length, pin_token=token)
            return True

        def done(_):
            self._done(i18n.t("vendor_done"))
            self.log(f"vendor: minimum PIN length {length}")

        self._worker(work, done, i18n.t("msg_processing"))

    def vendor_export(self):
        """Fetch the encrypted backup blob and show it as hex.

        The blob is sealed by the device, so it can be written down or stored
        anywhere; what it cannot do is be turned back into a 24-word phrase
        here - that derivation lives outside this project.
        """
        def work():
            return self._vendor().backup_export()

        def done(blob):
            self._vendor_blob = blob
            hexed = blob.hex()
            lines = [hexed[i:i + 32] for i in range(0, len(hexed), 32)]
            self.vendor_text = "\n".join(lines)
            self.vendor_hint = i18n.t("vendor_export_hint")
            self._done(i18n.t("vendor_exported", n=len(blob)))
            self.log(f"vendor: exported {len(blob)} bytes")

        self._worker(work, done, i18n.t("msg_processing"))

    def vendor_import(self):
        """Restore a blob shown by `vendor_export`, after a typed confirmation."""
        def on_yes(value):
            raw = str(value or "").strip().replace(" ", "")
            try:
                blob = bytes.fromhex(raw)
            except ValueError:
                self.status_text = i18n.t("vendor_bad_hex")
                return
            self._vendor_import(blob)

        self._ask_confirm(i18n.t("vendor_import_title"),
                          i18n.t("vendor_import_body"),
                          i18n.t("vendor_import_go"),
                          on_yes, entry=True,
                          entry_hint=i18n.t("vendor_import_hint"))

    def _vendor_import(self, blob):
        def work():
            self._vendor().backup_import(blob)
            return True

        def done(_):
            self._done(i18n.t("vendor_imported"))
            self.vendor_hint = i18n.t("vendor_ready")
            self.log("vendor: backup imported")

        self._worker(work, done, i18n.t("msg_processing"))

    # ------------------------------------------------------------ firmware

    fw_dev_text = StringProperty("")
    fw_info_text = StringProperty("")

    oath_text = StringProperty("")
    oath_hint = StringProperty("")
    mgmt_text = StringProperty("")
    mgmt_hint = StringProperty("")
    vendor_text = StringProperty("")
    vendor_hint = StringProperty("")

    def _fw_reset(self):
        self._fw_data = None
        self._fw_kind = None
        self._fw_files = []
        self._render_fw_files()
        self.fw_info_text = i18n.t("fw_no_file")

    def fw_scan(self):
        """Look for a board sitting in bootloader mode.

        An ESP32-S3 exposes a CDC interface whether or not its firmware is
        running, so "has a serial interface" is not evidence of download mode.
        The ESP candidate is therefore confirmed by a real ROM handshake before
        it is offered - otherwise the app cheerfully reports a healthy board as
        ready to flash and then fails (or worse, appears to succeed) later.
        """
        def work():
            # Everything that touches the Java USB objects happens HERE, in
            # the worker thread. Only plain strings cross back to the UI, so
            # the Clock callback never has to touch a Java object.
            devices = usbhost.enumerate_devices()
            found = []
            for dev in devices:
                kind = flasher.classify_bootloader(dev)
                if not kind:
                    continue
                try:
                    name = dev.label()
                except Exception:
                    name = f"USB {dev.vid:04X}:{dev.pid:04X}"
                # UF2 boards are a mass-storage drive: seeing the drive *is*
                # the confirmation. ESP boards need the handshake.
                confirmed = True
                if kind == "esp32":
                    confirmed = flasher.verify_download_mode(dev)
                    if not confirmed:
                        self.log(f"fw_scan: {name} has a serial interface but "
                                 f"the ROM did not answer (firmware probably "
                                 f"running, not in download mode)")
                found.append((kind, dev, name, confirmed))
            return found

        def ok(found):
            self.busy = False
            self._fw_dev = None
            confirmed = [f for f in found if f[3]]
            if not confirmed:
                self.fw_dev_text = i18n.t("fw_no_bootloader")
                self.log("fw_scan: nothing in bootloader mode")
                if found:
                    self.status_text = i18n.t("fw_scan_not_confirmed")
                return
            kind, dev, name, _ = confirmed[0]
            self._fw_dev = dev
            label = i18n.t("fw_kind_uf2") if kind == "uf2" else i18n.t("fw_kind_esp32")
            self.fw_dev_text = i18n.t("fw_found_bootloader", kind=label, name=name)
            self.log(f"fw_scan: {kind} -> {name} (handshake ok)")

        self._worker(work, on_ok=ok, busy_text=i18n.t("scanning"))

    def fw_pick(self):
        """Pick a firmware file with the system file manager.

        On Android this goes through SAF; Kivy's own FileChooser is not used
        because scoped storage hides most of the phone from it.
        """
        from picokeyapp import saf

        if not saf.is_available():
            # Desktop / test environment: fall back to Kivy's chooser.
            self._fw_pick_fallback()
            return

        def on_result(uri):
            if uri is None:
                # Cancelled - not an error, say nothing.
                return
            try:
                data = saf.read_uri(uri)
            except Exception as exc:
                # Show the reason, not just "failed": without it a bad Uri and
                # a missing provider look identical and there is nothing to act on.
                detail = f"{type(exc).__name__}: {exc}"
                self.log(f"fw_pick: {detail}")
                self.fw_info_text = i18n.t("fw_pick_failed") + "\n" + detail
                return
            if not data:
                self.fw_info_text = i18n.t("fw_pick_empty")
                return
            name = saf.display_name(uri)
            if name:
                self.log(f"fw_pick: {name} ({len(data)} bytes)")
            self._fw_accept(data, name=name or "")

        try:
            saf.open_picker(on_result)
        except saf.SafUnavailable as exc:
            self.log(f"fw_pick: SAF unavailable ({exc})")
            self.fw_info_text = i18n.t("fw_no_file_manager")
        except Exception as exc:
            self.log(f"fw_pick: {exc}")
            self.fw_info_text = i18n.t("fw_pick_failed")

    def _fw_pick_fallback(self):
        """Kivy FileChooser, for desktop runs where SAF does not exist."""
        from kivy.uix.filechooser import FileChooserListView
        from kivy.uix.popup import Popup

        chooser = FileChooserListView(path=".")

        def _picked(_):
            if not chooser.selection:
                return
            try:
                with open(chooser.selection[0], "rb") as fh:
                    self._fw_accept(fh.read())
            except Exception as exc:
                self.log(f"fw_pick: {exc}")
                self.fw_info_text = i18n.t("fw_unknown")
            popup.dismiss()

        popup = Popup(title=i18n.t("fw_pick_file"), content=chooser,
                      size_hint=(0.95, 0.9))
        chooser.bind(on_submit=_picked)
        popup.open()

    def _fw_accept(self, data: bytes, name: str = ""):
        """Store a firmware image and describe it."""
        self._fw_data = data
        # Every pick is appended, so picking bootloader, partition table and
        # app one after another gives a three-image flash. A single pick still
        # works: fw_flash() falls back to the plain path when the list holds
        # one file, which is the same thing written at offset 0.
        self._fw_files.append({
            "name": name or f"file{len(self._fw_files) + 1}",
            "data": data,
            # The first file keeps offset 0: a single combined image is written
            # at the start of flash, and silently moving it to 0x10000 would
            # break the case that used to work. Later files are guessed from
            # their names, and "fill offsets" re-guesses all of them.
            "offset": (0 if not self._fw_files
                       else flasher.guess_offset(name, data)),
        })
        self._render_fw_files()
        info = flasher.sniff(data)
        self._fw_kind = info["kind"]
        lines = [f"{i18n.t('fw_kind')}: {info['detail']}",
                 f"{i18n.t('fw_size')}: {len(data)} bytes"]
        if info["kind"] == "uf2":
            family = flasher.uf2_target_family(data)
            lines.append(f"{i18n.t('fw_target')}: {family}")
            # The bootloader silently ignores a family mismatch, so a Pico 1
            # image copied to a Pico 2 looks like a successful flash that
            # simply does nothing. The release page lists both, and the names
            # differ by one word, so say which one this is.
            if family.startswith("RP2040"):
                lines.append(i18n.t("fw_uf2_rp2040"))
            elif family.startswith("RP2350"):
                lines.append(i18n.t("fw_uf2_rp2350"))
            if not flasher.uf2_is_valid(data):
                lines.append("(UF2 blocks look damaged)")
        if info.get("chip"):
            lines.append(f"{i18n.t('fw_target')}: {info['chip']}")
        if flasher.is_merged_image(data):
            # Upstream ships one .bin and does not say which kind it is. This
            # decides it, so the offset does not have to be guessed.
            lines.append(i18n.t("fw_merged_image"))
        self.fw_info_text = "\n".join(lines)
        self.log(f"firmware: {info['kind']}, {len(data)} bytes")

    def _render_fw_files(self):
        """Rebuild the multi-image list from `self._fw_files`."""
        box = self.ids_of("firmware").get("fw_files")
        if box is None:
            return
        box.clear_widgets()
        for idx, item in enumerate(self._fw_files):
            row = BoxLayout(size_hint_y=None, height=dp(44), spacing=dp(6))
            name = Label(text=f"{item['name']} ({len(item['data'])} B)",
                         size_hint_x=0.5, font_size='12sp',
                         halign='left', valign='middle',
                         text_size=(None, None), shorten=True)
            off = TextInput(text=f"{item['offset']:#x}", size_hint_x=0.25,
                            font_size='13sp', multiline=False, halign='center')

            # Captured by object, never by index. Removing a row renumbers
            # everything below it, and a widget from the old layout can still
            # fire one last text event while the list is being rebuilt - the
            # stale index then lands outside the list and takes the app down
            # with an IndexError, which is what "adding a second file crashes"
            # actually was.
            def _store(inst, value, _item=item):
                # Kept as a string until flashing, so a half-typed value does
                # not have to be a valid number to survive a redraw.
                _item["offset_text"] = value

            off.bind(text=_store)
            off.text = f"{item['offset']:#x}"
            item["offset_text"] = off.text
            rm = Button(text=i18n.t("fw_remove"), size_hint_x=0.25,
                        font_size='12sp')

            def _remove(inst, _item=item):
                if _item in self._fw_files:
                    self._fw_files.remove(_item)
                self._render_fw_files()

            rm.bind(on_release=_remove)
            row.add_widget(name)
            row.add_widget(off)
            row.add_widget(rm)
            box.add_widget(row)
        self._update_flash_label()

    def _update_flash_label(self):
        btn = self.ids_of("firmware").get("btn_flash_all")
        if btn is None:
            return
        n = len(self._fw_files)
        btn.text = (i18n.t("fw_flash_all", n=n) if n > 1
                    else i18n.t("fw_flash_esp"))

    def fw_guess_offsets(self):
        """Fill every offset in from its file name."""
        if not self._fw_files:
            self.status_text = i18n.t("fw_no_files")
            return
        for item in self._fw_files:
            item["offset"] = flasher.guess_offset(item["name"], item["data"])
        self._render_fw_files()
        self.log("fw_offsets: guessed from file names")

    def fw_clear_files(self):
        """Drop the multi-image list and go back to the single-file path."""
        self._fw_files = []
        self._render_fw_files()
        self.fw_info_text = i18n.t("fw_no_file")

    def _fw_collect(self):
        """Turn the list into [(offset, data, name)] or raise UserError."""
        out = []
        for item in self._fw_files:
            raw = item.get("offset_text") or f"{item['offset']:#x}"
            try:
                value = int(str(raw).strip(), 16)
            except ValueError:
                raise UserError(i18n.t("fw_bad_offset",
                                       name=item["name"], value=raw))
            out.append((value, item["data"], item["name"]))
        return out

    def fw_flash(self):
        """Write the image(s) to an ESP32 in download mode."""
        if self._fw_files:
            self._fw_flash_multi()
            return
        if not self._fw_data:
            self.fw_info_text = i18n.t("fw_no_file")
            return
        kind = flasher.sniff(self._fw_data)["kind"]
        if kind != "esp":
            self.log(f"fw_flash: refusing to flash a '{kind}' image over serial")
            self.status_text = i18n.t("fw_unknown")
            return
        if self._fw_dev is None:
            self.status_text = i18n.t("fw_no_bootloader")
            return
        device = self._fw_dev
        image = self._fw_data
        erase_first = self._fw_erase_first()

        def work():
            flasher.flash_esp32(device, image, erase_first=erase_first,
                                progress=lambda i, n: Clock.schedule_once(
                                    lambda dt: setattr(
                                        self, "status_text",
                                        i18n.t("fw_working", n=int(i * 100 / n)))))
            return True

        def ok(_):
            self.busy = False
            self.status_text = i18n.t("fw_done")
            self.log("fw_flash: done")

        self._worker(work, on_ok=ok, busy_text=i18n.t("fw_working", n=0))

    def _fw_flash_multi(self):
        """Write every file in the list at its own offset."""
        if self._fw_dev is None:
            self.status_text = i18n.t("fw_no_bootloader")
            return
        try:
            entries = self._fw_collect()
        except UserError as exc:
            self.status_text = str(exc)
            return
        device = self._fw_dev
        erase_first = self._fw_erase_first()
        if erase_first:
            self.log("fw_flash: erasing the whole chip first")
            # The chip says nothing at all while it erases, so a long silence
            # here is normal. Without this the app looks frozen at the exact
            # moment it is waiting longest.
            self.log("fw_flash: no output while erasing; waits up to 90s")
        # Two images at the same address means one silently overwrites the
        # other, which reads as "it flashed fine but the board is still dead".
        seen = {}
        for offset, _, name in entries:
            if offset in seen:
                self.log(f"fw_flash: '{seen[offset]}' and '{name}' both at "
                         f"{offset:#x}")
            seen[offset] = name
        self.log("fw_flash: " + ", ".join(f"{n}@{o:#x}" for o, _, n in entries))

        def work():
            flasher.flash_esp32_multi(
                device, entries, erase_first=erase_first,
                progress=lambda i, n, done, blocks: Clock.schedule_once(
                    lambda dt: setattr(
                        self, "status_text",
                        i18n.t("fw_multi_progress", i=i, n=n,
                               p=int(done * 100 / blocks) if blocks else 0))))
            return True

        def ok(_):
            self.busy = False
            self.status_text = i18n.t("fw_done")
            self.log("fw_flash: done")

        self._worker(work, on_ok=ok, busy_text=i18n.t("fw_working", n=0))

    def _fw_erase_first(self) -> bool:
        """Whether the 'erase before writing' toggle is on."""
        try:
            btn = self.ids_of("firmware").get("fw_erase_first")
            return bool(btn is not None and btn.state == "down")
        except Exception:
            return False

    def fw_erase(self):
        """Erase the whole flash chip.

        The recovery step for a board whose firmware will not start. Re-flashing
        on its own is not enough: whatever bad configuration stopped it booting
        is still sitting in flash, so the board comes back up in exactly the
        same state. Erasing first is what clears it.

        ESP32 only. RP2040/RP2350 present as a U-disk, so there is nothing for
        us to erase over serial - those need the upstream nuke image.
        """
        if self._fw_dev is None:
            self.status_text = i18n.t("fw_no_bootloader")
            return
        dev = self._fw_dev

        self._ask_confirm(
            i18n.t("dlg_erase_title"),
            i18n.t("dlg_erase_body"),
            i18n.t("dlg_erase_go"),
            lambda: self._do_erase(dev),
        )

    def _do_erase(self, dev):
        def work():
            flasher.erase_esp32(dev)
            return True

        def ok(_):
            self.busy = False
            self.status_text = i18n.t("fw_erase_done")
            self.log("fw_erase: done")

        self._worker(work, on_ok=ok, busy_text=i18n.t("fw_erasing"))

    def fw_write_uf2(self):
        """Copy a UF2 straight onto an RP2040/RP2350 board in BOOTSEL mode.

        The usual ritual is "the board becomes a USB drive, drop the file on
        it". Phones frequently cannot mount that drive, so two routes are
        tried in order of how likely they are to work:

        1. the drive is already mounted somewhere readable -> plain copy;
        2. otherwise -> speak USB Mass Storage ourselves, no mount needed.
        """
        if self._fw_kind != "uf2":
            self.status_text = i18n.t("fw_uf2_need_uf2")
            return
        if not self._fw_data:
            self.fw_info_text = i18n.t("fw_no_file")
            return
        data = self._fw_data
        if not flasher.uf2_is_valid(data):
            self.status_text = i18n.t("fw_bad_uf2")
            return
        family = flasher.uf2_target_family(data)
        self.log(f"fw_write_uf2: family={family}, {len(data)} bytes, "
                 f"{len(data) // 512} blocks")
        device = self._fw_dev

        def work():
            mount = uf2write.find_mounted_bootsel()
            if mount:
                path = uf2write.write_uf2_mounted(mount, data)
                return {"how": "mounted", "path": path}
            if device is None:
                raise UserError(i18n.t("fw_no_bootloader"))
            intfs = device.interfaces_of_class(flasher.USB_CLASS_MASS_STORAGE)
            if not intfs:
                raise UserError(i18n.t("fw_no_bootloader"))
            self.log("fw_write_uf2: drive not mounted, using USB mass "
                     "storage directly")
            with usbhost.Connection(device, intfs[0]) as conn:
                result = uf2write.write_uf2(
                    conn, data,
                    progress=lambda i, n: Clock.schedule_once(
                        lambda dt: setattr(self, "status_text",
                                           i18n.t("fw_uf2_progress", i=i, n=n))))
            result["how"] = "bot"
            return result

        def ok(result):
            self.busy = False
            if result.get("how") == "mounted":
                self.status_text = i18n.t("fw_uf2_copied")
                self.log("fw_write_uf2: copied to " + str(result.get("path")))
                return
            self.status_text = i18n.t("fw_uf2_done")
            self.log(f"fw_write_uf2: {result.get('blocks')} blocks written")
            if not result.get("final_csw"):
                # The board reboots the moment the last block lands, so no
                # reply to that block is expected. Saying so here stops it
                # looking like a silent failure.
                self.log("fw_write_uf2: last block had no reply "
                         "(the board already rebooted)")

        self._worker(work, on_ok=ok, busy_text=i18n.t("fw_working", n=0))

    def fw_save_uf2(self):
        """Hand a UF2 to the system file manager (RP2040/RP2350 path)."""
        if self._fw_kind != "uf2":
            self.status_text = i18n.t("fw_unknown")
            return
        try:
            flasher.save_via_saf("firmware.uf2")
            self.status_text = i18n.t("fw_save_hint")
        except Exception as exc:
            self.log(f"fw_save_uf2: {exc}")
            self.status_text = i18n.t("fw_saf_failed", err=exc)

    # -------------------------------------------------------- worker glue

    def _worker(self, fn, on_ok=None, busy_text=None):
        if self.busy:
            return

        def run():
            try:
                result = fn()
            except Exception as exc:
                err, tb = exc, traceback.format_exc()
                # 'exc' is cleared at the end of the except block, so bind it
                # to a local name the deferred callback can safely capture.
                Clock.schedule_once(lambda dt: self._fail(err, tb))
                return
            if on_ok:
                # An exception raised inside a Clock callback propagates into
                # Kivy's main loop and takes the whole app down - which is what
                # "tapping scan crashes instantly" looks like on a phone. Wrap
                # the success path the same way the failure path already is.
                Clock.schedule_once(lambda dt: self._safe(on_ok, result))

        # Drives `disabled:` on every MenuButton, so setting it here is
        # what actually greys the buttons out.
        self.busy = True
        self.status_text = busy_text or i18n.t("msg_processing")
        threading.Thread(target=run, daemon=True).start()

    def _safe(self, fn, *args):
        """Run `fn` on the UI thread without letting it kill the app."""
        try:
            fn(*args)
        except Exception as exc:
            self._fail(exc, traceback.format_exc())

    def _on_keepalive(self, status: int):
        """Called from the worker thread while the device keeps us waiting.

        A FIDO operation that needs a button press answers with KEEPALIVE every
        100ms instead of the real response. Without this the UI just sits on
        "读取中…" and people assume it has hung and pull the cable.
        """
        if status == ctap.KA_UPNEEDED:
            text = i18n.t("ka_upneeded")
        elif status == ctap.KA_PROCESSING:
            text = i18n.t("ka_processing")
        else:
            text = i18n.t("ka_unknown", status=f"0x{status:02X}")
        Clock.schedule_once(lambda dt: setattr(self, "status_text", text))

    def _fail(self, exc, tb):
        self.busy = False
        self.log(f"[error] {exc}")
        # These carry their own explanation in the message. A traceback under
        # them says nothing the message does not, and pushes the one line the
        # user needs off the top of the log.
        if not isinstance(exc, QUIET_ERRORS):
            self.log(tb)
        try:
            self.status_text = i18n.t("msg_failed", err=exc)
        except Exception:
            self.status_text = str(exc)

    def _done(self, text=None):
        self.busy = False
        if text:
            self.status_text = text

    # --------------------------------------------------------------- scan

    def scan(self):
        def work():
            if platform != "android":
                raise RuntimeError(i18n.t("err_not_android", plat=platform))
            channels = detect.scan()
            self._channels = channels
            return channels

        self._worker(work, self._render_channel_list, i18n.t("scanning"))

    def _render_channel_list(self, channels):
        self._done()
        box = self.ids_of("scan").list_box
        box.clear_widgets()
        if not channels:
            self.status_text = i18n.t("scan_none_hint")
            box.add_widget(Label(text=i18n.t("scan_none_item"),
                                 font_name=fonts.FONT_NAME,
                                 size_hint_y=None, height=40))
            return
        self.status_text = i18n.t("scan_found", n=len(channels))
        for ch in channels:
            # ChannelCard binds text_size to its own width and grows with the
            # wrapped label, so the long detail line can no longer paint over
            # the next card. The old manual width/texture_size bindings used a
            # stale texture and produced exactly that overlap.
            btn = Factory.ChannelCard(text=f"{ch.label}\n{ch.detail}",
                                      font_name=fonts.FONT_NAME)
            btn.bind(on_release=lambda _b, c=ch: self.connect(c))
            box.add_widget(btn)

        # A board running its firmware normally offers CCID and/or the FIDO HID
        # interface. Seeing nothing but the rescue channel means the firmware is
        # not up - which is alarming to hit with no explanation, but is also the
        # one state that is always recoverable.
        if all(getattr(ch, "kind", None) == "rescue" for ch in channels):
            hint = Label(text=i18n.t("hint_rescue_only"),
                         font_name=fonts.FONT_NAME, font_size="13sp",
                         halign="left", valign="top",
                         size_hint_y=None, height=60,
                         color=(1, 0.86, 0.4, 1))
            hint.bind(width=lambda *_a: setattr(
                hint, "text_size", (hint.width - 12, None)))
            hint.bind(texture_size=lambda *_a: setattr(
                hint, "height", max(hint.texture_size[1] + dp(10), 60)))
            box.add_widget(hint)

    def connect(self, channel):
        def work():
            kind, transport = detect.connect(channel)
            self.kind = kind
            self.transport = transport
            self.channel = channel
            if kind == "apdu":
                self.pk = PicoKey(transport)
                return {"kind": "apdu", "summary": self.pk.summary(),
                        "flash": self.pk.flash_info()}
            transport.init()
            info = {}
            try:
                info = transport.get_info(on_keepalive=self._on_keepalive)
            except Exception as e:
                self.log(i18n.t("msg_getinfo_failed", err=e))
            return {"kind": "ctap", "init": transport._init_response, "info": info}

        def done(result):
            self._dev = result
            self.connected = True
            self._sync_channel()
            self._render_device_text()
            self._done(i18n.t("connected"))
            self.log(i18n.t("msg_connected_log", label=self.channel.label))
            if result["kind"] == "ctap":
                self.log("getInfo: " + str(result.get("info")))
            self._ctap_info = result.get("info") if result["kind"] == "ctap" else None
            self._uv_refresh_state()
            self.go("device")

        self._worker(work, done, i18n.t("connecting"))

    # ----------------------------------------------------- device info text

    def _sync_channel(self):
        """Grey out whatever the connected channel cannot do.

        `self.kind` is set by connect(); nothing else has to remember which
        commands belong to which channel.
        """
        if not self.connected:
            self.blocked_apdu = False
            self.blocked_ctap = False
            self.channel_hint = ""
            self._ctap_info = None
            self.uv_state_text = ""
            return
        self.blocked_apdu = self.kind != "apdu"
        self.blocked_ctap = self.kind != "ctap"
        self.channel_hint = i18n.t(
            "hint_channel_apdu" if self.kind == "apdu" else "hint_channel_ctap")

    def _render_device_text(self):
        if not self._dev:
            self.device_text = i18n.t("not_connected")
            return
        if self._dev["kind"] == "apdu":
            self.device_text = self._apdu_text()
        else:
            self.device_text = self._ctap_text()

    def _apdu_text(self):
        s = self._dev.get("summary") or {}
        lines = [
            f"{i18n.t('lbl_platform')}：{s.get('platform', '?')}",
            f"{i18n.t('lbl_product')}：{s.get('product', '?')}",
            f"{i18n.t('lbl_version')}：{s.get('version', '?')}",
            f"{i18n.t('lbl_channel')}：{s.get('connection', '?')}",
        ]
        flash = self._dev.get("flash")
        if flash and flash.get("total"):
            kb = lambda v: v / 1024.0
            lines.append(i18n.t("flash_line", used=kb(flash["used"]),
                                total=kb(flash["total"]), free=kb(flash["free"])))
            lines.append(i18n.t("files_line", n=flash["nfiles"],
                                size=kb(flash["size"])))
        return "\n".join(lines)

    def _ctap_text(self):
        init = self._dev.get("init") or {}
        caps = {}
        if self.transport is not None:
            try:
                caps = self.transport.capabilities
            except Exception:
                caps = {}
        dev_ver = init.get("device_version") or (0, 0, 0)
        # `options.up` from authenticatorGetInfo is the device telling us
        # whether it will insist on a physical press. When it is false (or
        # missing) a PIN alone satisfies every request, which is the usual
        # reason people never see the "touch your key" prompt.
        opts = (self._dev.get("info") or {}).get("options") or {}
        up = opts.get("up")
        if up is True:
            up_text = i18n.t("up_on")
        elif up is False:
            up_text = i18n.t("up_off")
        else:
            up_text = i18n.t("up_unknown")
        return "\n".join([
            f"{i18n.t('lbl_channel')}：FIDO HID (CTAPHID)",
            f"{i18n.t('lbl_protocol')}：{init.get('protocol_version')}",
            f"{i18n.t('lbl_device_ver')}：{dev_ver}",
            f"{i18n.t('lbl_caps')}：wink={caps.get('wink')} cbor={caps.get('cbor')}",
            f"{i18n.t('lbl_up')}：{up_text}",
            f"{i18n.t('lbl_cid')}：0x{init.get('cid', 0):08X}",
        ])

    # ----------------------------------------------------------- device ops

    def _require_apdu(self):
        if self.kind != "apdu" or self.pk is None:
            raise UserError(i18n.t("err_no_apdu"))
        return self.pk

    def refresh(self):
        def work():
            pk = self._require_apdu()
            pk = PicoKey(pk.device, connection_type=pk.connection_type)
            self.pk = pk
            return {"kind": "apdu", "summary": pk.summary(), "flash": pk.flash_info()}

        def done(result):
            self._dev = result
            self._render_device_text()
            self._done(i18n.t("msg_refreshed"))
            self.log("flash: " + str(result["flash"]))

        self._worker(work, done, i18n.t("msg_reading"))

    # ------------------------------------------------------------ PHY fields

    def _fill_phy_fields(self):
        """Push the last read PHY values back into the input widgets."""
        phy = self._phy
        if phy is None or not self.root:
            return
        try:
            ids = self.ids_of("device")
        except Exception:
            return
        if phy.vid is not None:
            ids.vid.text = f"{phy.vid:04X}"
        if phy.pid is not None:
            ids.pid.text = f"{phy.pid:04X}"
        if phy.usb_product:
            ids.usb_product.text = phy.usb_product
        if phy.led_gpio is not None:
            ids.led_gpio.text = str(phy.led_gpio)
        if phy.led_brightness is not None:
            ids.led_btness.text = str(phy.led_brightness)
        if phy.up_btn is not None:
            ids.up_btn.text = str(phy.up_btn)
        if phy.led_driver is not None:
            try:
                ids.led_driver.text = PhyLedDriver(phy.led_driver).name
            except Exception:
                pass
        opts = phy.opts or 0
        ids.opt_wcid.state = "down" if opts & int(PhyOpt.WCID) else "normal"
        ids.opt_dimm.state = "down" if opts & int(PhyOpt.DIMM) else "normal"
        ids.opt_no_reset.state = "down" if opts & int(PhyOpt.DISABLE_POWER_RESET) else "normal"
        ids.opt_led_steady.state = "down" if opts & int(PhyOpt.LED_STEADY) else "normal"
        curves = phy.enabled_curves
        if curves is not None:
            for i, (_key, bit) in enumerate(CURVES):
                ids[f"cv{i}"].state = "down" if curves & bit else "normal"
        itf = phy.enabled_usb_itf or 0
        ids.itf_ccid.state = "down" if itf & int(PhyUsbItf.CCID) else "normal"
        ids.itf_wcid.state = "down" if itf & int(PhyUsbItf.WCID) else "normal"
        ids.itf_hid.state = "down" if itf & int(PhyUsbItf.HID) else "normal"
        ids.itf_kb.state = "down" if itf & int(PhyUsbItf.KB) else "normal"
        self._render_curves_text()

    def read_phy(self):
        def work():
            phy = self._require_apdu().phy()
            if phy is None:
                raise RuntimeError(i18n.t("err_phy_read"))
            return phy

        def done(phy):
            self._phy = phy
            self._fill_phy_fields()
            self.log(f"PHY: {phy!r}")
            self._done(i18n.t("msg_phy_read",
                              vid=(f"{phy.vid:04X}" if phy.vid is not None else "—"),
                              pid=(f"{phy.pid:04X}" if phy.pid is not None else "—"),
                              gpio=phy.led_gpio, btness=phy.led_brightness))

        self._worker(work, done, i18n.t("msg_reading_phy"))

    def curves_all(self):
        ids = self.ids_of("device")
        for i in range(len(CURVES)):
            ids[f"cv{i}"].state = "down"
        self._render_curves_text()

    def curves_none(self):
        ids = self.ids_of("device")
        for i in range(len(CURVES)):
            ids[f"cv{i}"].state = "normal"
        self._render_curves_text()

    def curves_changed(self):
        self._render_curves_text()

    def _render_curves_text(self):
        value = self._current_curves()
        self.curves_text = i18n.t("curves_value", v=value)

    def _current_curves(self) -> int:
        if not self.root:
            return 0
        try:
            ids = self.ids_of("device")
        except Exception:
            return 0
        value = 0
        for i, (_key, bit) in enumerate(CURVES):
            if ids[f"cv{i}"].state == "down":
                value |= bit
        return value

    def _build_phy(self) -> PhyData:
        ids = self.ids_of("device")
        phy = PhyData()

        def hexval(text):
            text = (text or "").strip()
            return int(text, 16) if text else None

        def intval(text):
            text = (text or "").strip()
            return int(text) if text else None

        vid, pid = hexval(ids.vid.text), hexval(ids.pid.text)
        if vid is not None or pid is not None:
            phy.vidpid = bytearray(4)
            if vid is not None:
                phy.vid = vid
            if pid is not None:
                phy.pid = pid
        if ids.led_gpio.text.strip():
            phy.led_gpio = intval(ids.led_gpio.text) & 0xFF
        if ids.led_btness.text.strip():
            phy.led_brightness = intval(ids.led_btness.text) & 0xFF
        if ids.up_btn.text.strip():
            phy.up_btn = intval(ids.up_btn.text) & 0xFF
        product = (ids.usb_product.text or "").strip()
        if product:
            if len(product) > 31:
                raise ValueError(i18n.t("err_usb_product_long"))
            phy.usb_product = product
        try:
            phy.led_driver = int(PhyLedDriver[ids.led_driver.text])
        except Exception:
            phy.led_driver = None

        opts = 0
        if ids.opt_wcid.state == "down":
            opts |= int(PhyOpt.WCID)
        if ids.opt_dimm.state == "down":
            opts |= int(PhyOpt.DIMM)
        if ids.opt_no_reset.state == "down":
            opts |= int(PhyOpt.DISABLE_POWER_RESET)
        if ids.opt_led_steady.state == "down":
            opts |= int(PhyOpt.LED_STEADY)
        phy.opts = opts

        phy.enabled_curves = self._current_curves()

        itf = 0
        if ids.itf_ccid.state == "down":
            itf |= int(PhyUsbItf.CCID)
        if ids.itf_wcid.state == "down":
            itf |= int(PhyUsbItf.WCID)
        if ids.itf_hid.state == "down":
            itf |= int(PhyUsbItf.HID)
        if ids.itf_kb.state == "down":
            itf |= int(PhyUsbItf.KB)
        phy.enabled_usb_itf = itf
        return phy

    def write_phy(self):
        def work():
            pk = self._require_apdu()
            data = self._build_phy().serialize()
            self.log("PHY -> " + data.hex())
            pk.phy(data)
            return data

        def done(_data):
            self._done(i18n.t("msg_phy_written"))
            self.log(i18n.t("msg_phy_written_log"))

        self._worker(work, done, i18n.t("msg_writing_phy"))

    # ---------------------------------------------------------- secure boot

    def _render_secure_text(self):
        s = self._secure
        if not s:
            self.secure_text = i18n.t("msg_no_data")
            return
        yes = lambda b: i18n.t("lbl_yes") if b else i18n.t("lbl_no")
        self.secure_text = " | ".join([
            f"{i18n.t('lbl_secure_enabled')}: {yes(s.get('enabled'))}",
            f"{i18n.t('lbl_secure_locked')}: {yes(s.get('locked'))}",
            f"{i18n.t('lbl_bootkey')}: {s.get('boot_key')}",
        ])

    def read_secure(self):
        def work():
            info = self._require_apdu().secure_info()
            if not info:
                raise RuntimeError(i18n.t("err_secure_unavailable"))
            return info

        def done(info):
            self._secure = info
            self._render_secure_text()
            state = f"{info.get('enabled')}/{info.get('locked')}/{info.get('boot_key')}"
            self._done(i18n.t("msg_secure_done", state=state))
            self.log("secure: " + str(info))

        self._worker(work, done, i18n.t("msg_secure_reading"))

    def probe_secure(self):
        """List the rescue applet's readable objects.

        Read-only on purpose. The secure-boot command burns eFuse/OTP, so the
        only honest way to find out what a given build actually supports is to
        ask with reads first and look at the answer.
        """
        def work():
            pk = self._require_apdu()
            table = pk.probe_read_objects()
            lines = [i18n.t("probe_title")]
            for p1 in sorted(table):
                sw, data = table[p1]
                if sw is None:
                    lines.append(f"  P1={p1:02X}: {data.decode('utf-8', 'replace')}")
                elif sw == 0x9000:
                    preview = data.hex()[:48] + ("..." if len(data) > 24 else "")
                    lines.append(f"  P1={p1:02X}: 9000, {len(data)}B, {preview}")
                else:
                    lines.append(f"  P1={p1:02X}: SW={sw:04X}")
            lines.append("")
            lines.append(i18n.t("probe_footer"))
            return "\n".join(lines)

        def done(report):
            self._done(i18n.t("msg_probe_done"))
            self.log(report)
            self.go("log")

        self._worker(work, done, i18n.t("msg_probe_running"))

    def set_secure_boot(self):
        """Ask before burning anything.

        This writes eFuse/OTP, which cannot be undone. The only gate used to be
        a checkbox on a crowded screen, and the warning was printed to the log
        *after* the write had already happened - too late to be a warning, and
        invisible unless you went looking for it.
        """
        ids = self.ids_of("device")
        raw = (ids.bootkey.text or "").strip()
        try:
            slot = int(raw) if raw else 0
        except ValueError:
            slot = -1
        if not 0 <= slot <= 15:
            self._done(i18n.t("err_bootkey_range"))
            return

        lock = ids.chk_lock.state == "down"
        self._ask_secure_confirm(slot, lock)

    def _ask_confirm(self, title, body_text, go_label, on_yes, typed_word=None,
                     entry=False, entry_hint=""):
        """One dialog for every irreversible action.

        `typed_word` (e.g. "CONFIRM") makes the user type it before the action
        runs. Used for eFuse writes; plain erase relies on the button alone,
        which is enough for something that is destructive but recoverable.

        `entry` adds a free-text field whose contents are passed to `on_yes`,
        for the confirmation that also needs a value (a new minimum PIN
        length). It is separate from `typed_word` because that one is checked
        for an exact match and never handed to the caller.

        The message label sizes itself to its text. A fixed height clipped long
        strings and made them collide with the buttons below - the same bug
        that hit the scan page.
        """
        from kivy.uix.boxlayout import BoxLayout
        from kivy.uix.button import Button
        from kivy.uix.label import Label
        from kivy.uix.popup import Popup
        from kivy.uix.textinput import TextInput

        body = BoxLayout(orientation="vertical", spacing=10, padding=12)

        msg = Label(text=body_text, font_name=fonts.FONT_NAME,
                    font_size="14sp", halign="left", valign="top",
                    size_hint_y=None, height=60)
        msg.bind(width=lambda *_a: setattr(
            msg, "text_size", (msg.width - 12, None)))
        msg.bind(texture_size=lambda *_a: setattr(
            msg, "height", max(msg.texture_size[1] + dp(8), 60)))
        body.add_widget(msg)

        typed = None
        if typed_word:
            typed = TextInput(multiline=False, font_name=fonts.FONT_NAME,
                              hint_text=i18n.t("dlg_secure_typed_hint"),
                              size_hint_y=None, height=46, font_size="14sp")
            body.add_widget(typed)

        value_box = None
        if entry:
            value_box = TextInput(multiline=False, font_name=fonts.FONT_NAME,
                                  hint_text=entry_hint, input_filter="int",
                                  size_hint_y=None, height=46, font_size="14sp")
            body.add_widget(value_box)

        row = BoxLayout(orientation="horizontal", spacing=10,
                        size_hint_y=None, height=52)
        cancel = Button(text=i18n.t("btn_cancel"), font_name=fonts.FONT_NAME)
        go = Button(text=go_label, font_name=fonts.FONT_NAME)
        row.add_widget(cancel)
        row.add_widget(go)
        body.add_widget(row)

        popup = Popup(title=title, content=body,
                      size_hint=(0.94, 0.72), auto_dismiss=False)

        def _cancel(_):
            popup.dismiss()

        def _go(_):
            if typed_word and (typed.text or "").strip().upper() != typed_word:
                typed.text = ""
                typed.hint_text = i18n.t("dlg_secure_typed_bad")
                return
            popup.dismiss()
            if entry:
                on_yes((value_box.text or "").strip())
            else:
                on_yes()

        cancel.bind(on_release=_cancel)
        go.bind(on_release=_go)
        popup.open()

    def _ask_secure_confirm(self, slot, lock):
        self._ask_confirm(
            i18n.t("dlg_secure_title"),
            i18n.t("dlg_secure_body", slot=slot,
                   lock=i18n.t("lbl_yes") if lock else i18n.t("lbl_no")),
            i18n.t("dlg_secure_go"),
            lambda: self._do_secure_boot(slot, lock),
            typed_word="CONFIRM",
        )

    def _do_secure_boot(self, slot, lock):
        def work():
            try:
                self._require_apdu().secure_boot(slot, lock)
            except SecureBootError as e:
                # Irreversible on real hardware: never let a refusal look like
                # success, and never bury the reason under a stack trace.
                reason = str(e)
                # 6A86/6A82 mean the firmware refused the command. That is the
                # one case where retrying is pointless and even risky, so say
                # so instead of leaving the reader to guess.
                if "6A86" in reason or "6A82" in reason or "6D00" in reason:
                    reason += "\n\n" + i18n.t("hint_secure_unsupported")
                raise UserError(i18n.t("err_secure_write", reason=reason))
            return slot

        def done(slot):
            self._done(i18n.t("msg_secure_set", slot=slot))
            self.log(i18n.t("hint_bootkey"))

        self._worker(work, done, i18n.t("msg_secure_writing"))

    # ----------------------------------------------------------- misc ops

    def wink(self):
        def work():
            if self.kind != "ctap":
                # Was err_no_apdu before, which told CCID users they were on
                # the FIDO HID channel - the exact opposite of the truth.
                raise UserError(i18n.t("err_no_ctap"))
            self.transport.wink()
            return True

        def done(_):
            self._done(i18n.t("msg_wink_sent"))

        self._worker(work, done, i18n.t("msg_winking"))

    def test_presence(self):
        """Ask the device to confirm user presence and time how long it took.

        A board with a real button on the configured GPIO will sit there and
        send KEEPALIVE until it is pressed. One without will answer straight
        away, and that instant answer is the clearest evidence that presence is
        not being enforced.
        """
        def work():
            if self.kind != "ctap":
                raise UserError(i18n.t("err_no_ctap"))
            try:
                return self.transport.selection(
                    timeout=30000, on_keepalive=self._on_keepalive)
            except ctap.CTAPError as exc:
                raise UserError(i18n.t("msg_presence_failed", err=exc))

        def done(elapsed):
            if elapsed < 1.0:
                self._done(i18n.t("msg_presence_instant") % elapsed)
                self.log(i18n.t("msg_presence_instant") % elapsed)
            else:
                self._done(i18n.t("msg_presence_ok") % elapsed)
                self.log("presence confirmed in %.1fs" % elapsed)

        self._worker(work, done, i18n.t("msg_testing_presence"))

    def _uv_pin(self) -> str:
        """The PIN typed into the box, or a UserError naming the problem."""
        ids = self.ids_of("device")
        box = ids.get("inp_pin")
        pin = (box.text if box is not None else "") or ""
        pin = pin.strip()
        if not pin:
            raise UserError(i18n.t("uv_pin_required"))
        return pin

    def _uv_refresh_state(self):
        """Re-read getInfo and show the options this feature is about."""
        info = self._ctap_info or {}
        summary = ctapcfg.summarise(info) if info else {}
        if not summary:
            self.uv_state_text = i18n.t("uv_state_unknown")
            return
        lines = []
        for key, label in (("alwaysUv", "uv_always_uv"),
                           ("makeCredUvNotRqd", "uv_make_cred"),
                           ("clientPin", "uv_client_pin")):
            value = summary.get(key)
            if value is True:
                state = i18n.t("uv_on")
            elif value is False:
                state = i18n.t("uv_off")
            else:
                state = i18n.t("uv_not_reported")
            lines.append(f"{i18n.t(label)}: {state}")
        if not ctapcfg.config_supported(info):
            lines.append(i18n.t("uv_unsupported"))
        self.uv_state_text = "\n".join(lines)

    def toggle_always_uv(self):
        """Flip alwaysUv - the switch between "PIN every time" and "press the button"."""
        if self.kind != "ctap":
            self.status_text = i18n.t("err_no_ctap")
            return
        info = self._ctap_info or {}
        if not ctapcfg.config_supported(info):
            self.status_text = i18n.t("uv_unsupported")
            return

        try:
            pin = self._uv_pin()
        except UserError as exc:
            self.status_text = str(exc)
            return

        transport = self.transport

        def work():
            # The whole handshake happens in the worker: it is several USB
            # round trips plus a scalar multiplication, none of which belongs
            # on the UI thread.
            cfg = ctapcfg.UvConfig(transport)
            cfg.obtain_token(pin)
            cfg.toggle_always_uv()
            return True

        def ok(_):
            self.busy = False
            self.status_text = i18n.t("uv_toggled")
            self.log("alwaysUv: toggled")
            self._ctap_info = None
            self._uv_refresh_state()

        self._worker(work, ok, i18n.t("uv_working"))

    def ask_set_min_pin(self):
        """Confirm before raising the minimum PIN length - it cannot be undone."""
        if self.kind != "ctap":
            self.status_text = i18n.t("err_no_ctap")
            return
        try:
            pin = self._uv_pin()
        except UserError as exc:
            self.status_text = str(exc)
            return

        def on_yes(value):
            try:
                length = int(str(value).strip())
            except (TypeError, ValueError):
                self.status_text = i18n.t("uv_bad_length")
                return
            self._set_min_pin(pin, length)

        self._ask_confirm(i18n.t("uv_set_min_title"),
                          i18n.t("uv_set_min_body"),
                          i18n.t("uv_set_min_go"),
                          on_yes, typed_word="CONFIRM",
                          entry=True, entry_hint=i18n.t("uv_set_min_hint"))

    def _set_min_pin(self, pin: str, length: int):
        transport = self.transport

        def work():
            cfg = ctapcfg.UvConfig(transport)
            cfg.obtain_token(pin)
            cfg.set_min_pin_length(length)
            return True

        def ok(_):
            self.busy = False
            self.status_text = i18n.t("uv_min_set") % length
            self.log(f"minPINLength: {length}")
            self._ctap_info = None
            self._uv_refresh_state()

        self._worker(work, ok, i18n.t("uv_working"))

    def reboot(self, bootsel: bool):
        def work():
            self._require_apdu().reboot(bootsel)
            return True

        def done(_):
            self._done(i18n.t("msg_reboot_sent"))
            self.disconnect(silent=True)

        self._worker(work, done, i18n.t("msg_rebooting"))

    def disconnect(self, silent: bool = False):
        try:
            if self.pk:
                self.pk.close()
            if self.transport:
                self.transport.close()
        except Exception as e:
            self.log(i18n.t("msg_closed_error", err=e))
        self.pk = None
        self.transport = None
        self.kind = None
        self.connected = False
        self._sync_channel()
        self._dev = None
        self._secure = None
        self._phy = None
        # firmware page state
        self._fw_data = None
        self._fw_dev = None
        self._fw_kind = None
        self.device_text = i18n.t("not_connected")
        self._render_secure_text()
        if not silent:
            self.status_text = i18n.t("msg_disconnected")
            self.go("scan")

    # ------------------------------------------------------------ selftest

    def selftest(self):
        def work():
            from picokeyapp import selftest
            return selftest.run()

        def done(report):
            self._done(i18n.t("msg_selftest_done"))
            self.log(report)
            self.go("log")

        self._worker(work, done, i18n.t("msg_selftest_running"))


def main():
    PicoKeyApp().run()


if __name__ == "__main__":
    main()
