# -*- coding: utf-8 -*-
"""Sistema de chamada biométrica da Etec Lauro Gomes. Aplicativo em arquivo único."""
from __future__ import annotations

import hashlib
import base64
import html
import hmac
import io
import os
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from collections import deque
from contextlib import contextmanager
from datetime import date, datetime, time as dtime, timedelta
from typing import Optional
from zoneinfo import ZoneInfo

import pandas as pd
import requests
import serial
from serial.tools import list_ports
import streamlit as st
from streamlit_autorefresh import st_autorefresh
from PIL import Image, ImageOps, ImageDraw

try:
    from streamlit_cropper import st_cropper
except ImportError:  # O restante do sistema continua utilizável sem o componente.
    st_cropper = None



# ---------------------------------------------------------------------------
# Componentes internos: comunicação serial, estilos e imagens
# ---------------------------------------------------------------------------
USB_BAUD = 115200
LCD_COLUMNS = 16


def _normalize_lcd_text(value: str, limit: int = LCD_COLUMNS) -> str:
    """Remove accents/control separators before sending bytes to an HD44780 LCD."""
    ascii_text = unicodedata.normalize("NFKD", str(value))
    ascii_text = ascii_text.encode("ascii", "ignore").decode("ascii")
    ascii_text = ascii_text.replace("|", "/").replace("\r", " ").replace("\n", " ")
    return " ".join(ascii_text.split())[:limit]


class SerialManager:
    def __init__(self):
        self.ser = None
        self.port: Optional[str] = None
        self.thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        self.write_lock = threading.Lock()
        # Serializa transacoes completas (comando + resposta). O firmware
        # executa ENROLL de forma bloqueante; nenhum DELETE/LCD deve entrar
        # no meio do cadastro da digital.
        self.command_lock = threading.RLock()
        self.condition = threading.Condition()
        self.events = deque(maxlen=500)
        self.last_error = ""

    @property
    def connected(self) -> bool:
        return self.ser is not None and bool(getattr(self.ser, "is_open", False))

    def connect(self, port: str) -> None:
        self.disconnect()

        # Abra a porta com DTR desativado ANTES de abrir o dispositivo.
        # No Arduino Uno, a transicao do DTR costuma acionar o auto-reset,
        # fazendo o LCD apagar/acender sempre que o usuario clica em Conectar.
        # Com port=None, o pyserial permite configurar DTR antes de open().
        device = serial.Serial(
            port=None,
            baudrate=USB_BAUD,
            timeout=0.20,
            write_timeout=2,
        )
        device.dtr = False
        device.rts = False
        device.port = port

        try:
            device.open()
            self.last_error = ""
            self.ser = device
            self.port = port
            self.stop_event.clear()
            with self.condition:
                self.events.clear()

            # Comece a ler imediatamente: nao descarte o READY nem respostas
            # que o Arduino possa enviar durante a inicializacao.
            self.thread = threading.Thread(
                target=self._reader,
                daemon=True,
                name="serial-etec-reader",
            )
            self.thread.start()

            # O firmware responde PONG mesmo se o sensor biometrico nao estiver
            # pronto. Assim, este teste verifica a comunicacao USB/serial, nao
            # confunde falha do sensor com falha da porta COM.
            deadline = time.monotonic() + 10.0
            received = []
            with self.command_lock:
                while time.monotonic() < deadline:
                    self.send("PING")
                    answer = self.wait_for(("PONG", "ERROR|"), 1.0)
                    if answer == "PONG":
                        return
                    if answer:
                        received.append(answer)
                    time.sleep(0.20)

            with self.condition:
                received.extend(list(self.events)[-8:])
            detail = (
                " Respostas recebidas: " + " | ".join(received[-8:])
                if received else " Nenhuma resposta serial foi recebida."
            )
            raise RuntimeError(
                "A porta COM abriu, mas o Arduino nao respondeu ao teste PING/PONG. "
                "Confira se o firmware etec_chamada_biometrica.ino esta gravado e se a velocidade "
                "USB esta em 115200 baud." + detail
            )
        except Exception:
            self.disconnect()
            raise

    def disconnect(self) -> None:
        self.stop_event.set()
        old = self.ser
        self.ser = None
        self.port = None
        if old is not None:
            try:
                old.close()
            except (serial.SerialException, OSError):
                pass
        with self.condition:
            self.condition.notify_all()

    def send(self, command: str) -> None:
        clean = command.replace("\r", " ").replace("\n", " ")
        # O mesmo lock protege o comando durante a escrita e impede que
        # outra rotina envie comandos durante uma operacao biometrica.
        with self.command_lock:
            device = self.ser
            if device is None or not bool(getattr(device, "is_open", False)):
                raise RuntimeError("O equipamento está desconectado. Reconecte o Arduino.")
            try:
                with self.write_lock:
                    if device is not self.ser or not device.is_open:
                        raise RuntimeError("A conexão serial foi encerrada. Reconecte o Arduino.")
                    device.write((clean + "\n").encode("utf-8"))
                    device.flush()
            except (serial.SerialException, OSError) as exc:
                self.last_error = str(exc)
                self.disconnect()
                raise RuntimeError(
                    "A conexão USB/serial com o Arduino foi perdida durante o envio. "
                    "Confira o cabo, a porta COM e a alimentação do Arduino e conecte novamente. "
                    f"Detalhe do Windows: {exc}"
                ) from exc

    def _reader(self) -> None:
        while not self.stop_event.is_set():
            device = self.ser
            if device is None:
                break
            try:
                raw = device.readline()
                if not raw:
                    continue
                line = raw.decode("utf-8", errors="replace").strip()
                if line:
                    with self.condition:
                        self.events.append(line)
                        self.condition.notify_all()
            except (serial.SerialException, OSError) as exc:
                self.last_error = str(exc)
                # Uma falha de leitura também significa que o handle COM pode
                # ter ficado inválido, mesmo que is_open ainda retorne True.
                if self.ser is device:
                    self.disconnect()
                break

    def wait_for(self, prefixes: tuple[str, ...], timeout: float) -> Optional[str]:
        deadline = time.monotonic() + timeout
        with self.condition:
            while time.monotonic() < deadline:
                for event in list(self.events):
                    if any(event == p or event.startswith(p) for p in prefixes):
                        self.events.remove(event)
                        return event
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not self.connected:
                    break
                self.condition.wait(min(remaining, 0.5))
        return None

    def pop_events(self) -> list[str]:
        with self.condition:
            items = list(self.events)
            self.events.clear()
            return items

def _serial_enroll_device(manager, sensor_id: int, timeout: int = 65) -> tuple[bool, str]:
    if not manager.connected:
        return False, "Conecte o equipamento antes de cadastrar a digital."
    try:
        # Mantem o canal reservado ate receber ENROLL_OK/ENROLL_FAIL. O
        # Arduino fica ocupado aguardando as duas leituras do mesmo dedo.
        with manager.command_lock:
            manager.send(f"ENROLL|{sensor_id}")
            result = manager.wait_for((f"ENROLL_OK|{sensor_id}", "ERROR|", "ENROLL_FAIL|"), timeout)
    except (RuntimeError, serial.SerialException, OSError) as exc:
        return False, str(exc)
    if result and result.startswith("ENROLL_OK|"):
        return True, "Digital cadastrada com sucesso."
    if result:
        return False, result.replace("ERROR|", "").replace("ENROLL_FAIL|", "")
    if manager.last_error:
        return False, "A comunicação com o Arduino foi interrompida: " + manager.last_error
    return False, "Tempo esgotado. Confira o leitor e tente novamente."

def _serial_scan_device(manager, timeout: int = 12) -> tuple[Optional[int], str]:
    """Executa uma leitura pontual sem permitir que o worker consuma a resposta."""
    if not manager.connected:
        return None, "Conecte o leitor de digital primeiro."

    try:
        with manager.command_lock:
            manager.send("SCAN")
            result = manager.wait_for(("MATCH|", "NO_MATCH", "ERROR|"), timeout)
            if result and result.startswith("MATCH|"):
                try:
                    sensor_id = int(result.split("|", 1)[1])
                    return sensor_id, "Digital reconhecida."
                except ValueError:
                    return None, "Resposta inválida do leitor."
            if result == "NO_MATCH":
                manager.send("FEEDBACK|WARN|Digital nao consta")
                return None, "Digital não reconhecida ou não cadastrada."
            if result:
                reason = result.replace("ERROR|", "", 1)
                manager.send(f"FEEDBACK|ERROR|{reason[:16]}")
                return None, reason
            manager.send("CANCEL_SCAN")
            manager.send("FEEDBACK|WARN|Tempo esgotado")
            return None, "Não houve leitura dentro do tempo esperado."
    except (RuntimeError, serial.SerialException, OSError) as exc:
        return None, str(exc)

def _lcd_message_device(manager, line1: str, line2: str = "", line3: str = "", line4: str = "") -> None:
    """Envia texto estático ao LCD I2C 16x2. Args extras são aceitos por compatibilidade."""
    if not manager.connected:
        return
    safe_lines = [_normalize_lcd_text(line1), _normalize_lcd_text(line2)]
    try:
        manager.send("LCD|" + "|".join(safe_lines))
    except RuntimeError:
        pass

def _lcd_feedback_device(manager, kind: str, message: str = "") -> None:
    """Solicita ao firmware uma confirmação temporária com retorno automático ao estado atual."""
    if not manager.connected:
        return
    safe_kind = str(kind).upper().strip()
    safe_message = _normalize_lcd_text(message)
    try:
        manager.send(f"FEEDBACK|{safe_kind}|{safe_message}")
    except RuntimeError:
        pass

def _set_device_mode(manager, mode: str) -> tuple[bool, str]:
    """Aplica um estado operacional no Arduino e devolve a confirmação do firmware."""
    if not manager.connected:
        return False, "Arduino desconectado."
    commands = {
        "active": ("LISTEN_ON", ("LISTENING", "ERROR|")),
        "paused": ("PAUSE", ("PAUSED", "ERROR|")),
        "idle": ("IDLE", ("IDLE_OK", "ERROR|")),
        "closed": ("LISTEN_OFF", ("LISTEN_STOPPED", "ERROR|")),
    }
    if mode not in commands:
        return False, "Estado do equipamento desconhecido."
    command, expected = commands[mode]
    try:
        with manager.command_lock:
            manager.send(command)
            response = manager.wait_for(expected, 2.5)
        if response and response.startswith("ERROR|"):
            reason = response.split("|", 1)[1]
            _lcd_feedback_device(manager, "ERROR", reason)
            return False, reason
        if response is None:
            return False, "O Arduino não confirmou a mudança de estado."
        return True, response
    except (RuntimeError, serial.SerialException, OSError) as exc:
        return False, str(exc)


def make_circle_avatar(image: Image.Image, output_size: int = 512) -> bytes:
    """Normaliza a imagem para um avatar quadrado com máscara circular transparente."""
    image = ImageOps.fit(image.convert("RGB"), (output_size, output_size), method=Image.Resampling.LANCZOS)
    mask = Image.new("L", (output_size, output_size), 0)
    ImageDraw.Draw(mask).ellipse((1, 1, output_size - 2, output_size - 2), fill=255)
    avatar = image.convert("RGBA")
    avatar.putalpha(mask)
    buffer = io.BytesIO()
    avatar.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


def zoom_image(image: Image.Image, zoom: float) -> Image.Image:
    """Aplica zoom sem alterar o tamanho da área de edição; aceita ampliar e reduzir."""
    width, height = image.size
    zoom = max(0.5, min(float(zoom), 3.0))
    if zoom == 1.0:
        return image.copy()

    if zoom > 1.0:
        crop_width = max(1, int(width / zoom))
        crop_height = max(1, int(height / zoom))
        left = (width - crop_width) // 2
        top = (height - crop_height) // 2
        return image.crop((left, top, left + crop_width, top + crop_height)).resize(
            (width, height), Image.Resampling.LANCZOS
        )

    resized = image.resize(
        (max(1, int(width * zoom)), max(1, int(height * zoom))),
        Image.Resampling.LANCZOS,
    )
    canvas = Image.new("RGB", (width, height), (235, 241, 250))
    canvas.paste(resized, ((width - resized.width) // 2, (height - resized.height) // 2))
    return canvas


def crop_avatar_with_position(image: Image.Image, horizontal: int, vertical: int) -> Image.Image:
    """Recorte quadrado alternativo para instalações sem streamlit-cropper."""
    width, height = image.size
    side = min(width, height)
    left = int((width - side) * max(0, min(horizontal, 100)) / 100)
    top = int((height - side) * max(0, min(vertical, 100)) / 100)
    return image.crop((left, top, left + side, top + side))


def apply_styles() -> None:
    st.markdown("""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap');
    :root {--green:#0F766E;--green2:#0D9488;--mint:#E6FFFB;--ink:#172033;--muted:#64748b;--line:#E2E8F0;--navy:#101B35;--blue:#2563EB;--blue2:#1D4ED8;}
    html,body,[class*="css"] {font-family:'Inter',sans-serif;color:var(--ink);}
    [data-testid="stAppViewContainer"] {background:linear-gradient(180deg,#F1F5FB 0,#F8FAFC 190px,#F8FAFC 100%);}
    [data-testid="stHeader"] {background:transparent;}
    h1,h2,h3,h4 {font-family:'Plus Jakarta Sans',sans-serif!important;letter-spacing:-.025em;color:var(--ink);}
    .block-container {max-width:1440px;padding-top:1.5rem;padding-bottom:2rem;}
    [data-testid="stSidebar"] {background:var(--navy);border-right:1px solid #263653;} [data-testid="stSidebar"] * {color:#E8EEF9!important;} [data-testid="stSidebar"] [data-baseweb="radio"] label {background:transparent;border-radius:9px;padding:5px 8px;} [data-testid="stSidebar"] [data-baseweb="radio"] label:hover {background:#243452;}
    div[data-testid="stVerticalBlockBorderWrapper"] {border-radius:16px!important;border-color:var(--line)!important;box-shadow:0 5px 18px rgba(15,23,42,.045);background:#fff;}
    .stButton>button,.stDownloadButton>button {border-radius:10px;border:1px solid #D7DFEA;font-weight:600;min-height:2.55rem;}
    .stButton>button[kind="primary"],.stDownloadButton>button[kind="primary"] {background:var(--blue);border-color:var(--blue);color:#fff;}
    .stButton>button:hover {border-color:var(--blue);color:var(--blue);}
    .stButton>button[kind="primary"]:hover {background:var(--blue2);color:#fff;}
    input,textarea,[data-baseweb="select"] {border-radius:9px!important;}
    .brandbar {background:linear-gradient(115deg,#101B35,#1E3A6D);border-radius:16px;padding:17px 22px;color:#fff;display:flex;justify-content:space-between;align-items:center;gap:20px;box-shadow:0 8px 22px rgba(16,27,53,.16);margin-bottom:22px;}
    .brandbar .school {font:700 20px 'Plus Jakarta Sans',sans-serif;}
    .brandbar .sub {font-size:12px;color:#d4e7dd;margin-top:3px;}
    .brandbar .who {font-size:13px;color:#ecf7f0;text-align:right;}
    .hero {height:100%;min-height:390px;border-radius:18px;padding:32px;background:linear-gradient(155deg,#101B35,#244B86);color:white;display:flex;flex-direction:column;justify-content:space-between;box-shadow:0 14px 36px rgba(16,27,53,.18);}
    .hero h1 {color:#fff;font-size:34px;line-height:1.17;margin:15px 0;}
    .hero p {color:#dceee4;line-height:1.65;}
    .pill {display:inline-block;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.18);color:#ecf7f0;padding:7px 11px;border-radius:100px;font-size:12px;margin:5px 5px 0 0;}
    .section-kicker {color:var(--blue);font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;}
    .metric {background:white;border:1px solid var(--line);border-radius:14px;padding:15px 16px;box-shadow:0 4px 16px rgba(20,50,35,.035);}
    .metric .label {color:#64748b;font-size:12px;font-weight:600;}
    .metric .value {font:700 27px 'Plus Jakarta Sans',sans-serif;color:var(--navy);margin-top:4px;}
    .small-muted {font-size:12px;color:#64748b;}
    .status-ok {color:#087443;font-weight:600;}
    .status-warn {color:#a16207;font-weight:600;}
    .status-bad {color:#b42318;font-weight:600;}
    .avatar {width:34px;height:34px;border-radius:50%;background:#E8EFFD;color:#1D4ED8;display:inline-flex;align-items:center;justify-content:center;font-weight:700;font-size:12px;}
    .leaderboard-head {background:linear-gradient(130deg,#211044 0%,#38206c 58%,#4c3a9c 100%);border-radius:24px;padding:22px;color:#fff;box-shadow:0 12px 28px rgba(38,22,75,.18);margin:8px 0 18px;}
    .leaderboard-head .eyebrow {font-size:11px;letter-spacing:.13em;text-transform:uppercase;color:#d8ccff;font-weight:800;}
    .leaderboard-head .headline {font:800 25px 'Plus Jakarta Sans',sans-serif;margin:5px 0 2px;color:#fff;}
    .leaderboard-head .subline {font-size:12px;color:#e6ddff;}
    .podium-grid {display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;align-items:end;margin:16px 0 20px;}
    .podium-card {background:#fff;border:1px solid #e7e5f4;border-radius:20px;padding:14px 9px 13px;text-align:center;box-shadow:0 8px 22px rgba(39,30,72,.08);min-width:0;}
    .podium-card.first {transform:translateY(-12px);border:2px solid #f3c84b;box-shadow:0 12px 26px rgba(242,190,48,.18);}
    .podium-medal {font-size:26px;line-height:1.3;}
    .podium-rank {font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:#827a98;font-weight:800;margin-top:5px;}
    .podium-name {font:800 13px 'Plus Jakarta Sans',sans-serif;color:#211a3c;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:7px;}
    .podium-course {font-size:10px;color:#7b7890;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin:3px 0 8px;}
    .podium-points {font:800 20px 'Plus Jakarta Sans',sans-serif;color:#d99b1d;}
    .rank-list {display:flex;flex-direction:column;gap:9px;margin-top:8px;}
    .rank-row {display:grid;grid-template-columns:34px 38px minmax(0,1fr) auto;align-items:center;gap:10px;padding:11px 13px;background:#fff;border:1px solid #e8edf5;border-radius:17px;box-shadow:0 5px 14px rgba(26,42,70,.06);}
    .rank-number {font:800 15px 'Plus Jakarta Sans',sans-serif;color:#24324b;text-align:center;}
    .rank-avatar {width:36px;height:36px;border-radius:50%;display:flex;align-items:center;justify-content:center;background:#ecebff;color:#6b63ce;font-size:19px;}
    .rank-title {font-weight:800;color:#1d2940;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
    .rank-meta {font-size:10px;color:#76839a;margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
    .rank-score {font:800 15px 'Plus Jakarta Sans',sans-serif;color:#d99b1d;text-align:right;white-space:nowrap;}
    .rank-score small {display:block;font:600 9px Inter,sans-serif;color:#8a93a5;margin-top:2px;}
    .badge-grid {display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:10px 0 22px;}
    .badge-card {position:relative;overflow:hidden;border:1px solid #e3e9f4;border-radius:20px;padding:15px;background:linear-gradient(145deg,#fff,#f6f8ff);box-shadow:0 7px 20px rgba(28,46,84,.06);min-height:168px;}
    .badge-card.unlocked {border-color:#c8e9dc;background:linear-gradient(145deg,#fff,#effcf6);}
    .badge-card.locked {filter:saturate(.62);}
    .badge-icon {width:48px;height:48px;border-radius:16px;background:#e8eaff;display:flex;align-items:center;justify-content:center;font-size:25px;margin-bottom:10px;}
    .badge-card.unlocked .badge-icon {background:linear-gradient(135deg,#d9fbe9,#fff0bd);}
    .badge-title {font:800 13px 'Plus Jakarta Sans',sans-serif;color:#1e2a40;}
    .badge-desc {font-size:10px;color:#718096;line-height:1.45;margin-top:5px;min-height:29px;}
    .badge-state {font-size:9px;letter-spacing:.07em;text-transform:uppercase;font-weight:800;color:#64748b;margin-top:8px;}
    .badge-card.unlocked .badge-state {color:#087443;}
    .badge-progress {height:6px;background:#e8edf5;border-radius:99px;overflow:hidden;margin-top:8px;}
    .badge-progress span {display:block;height:100%;background:linear-gradient(90deg,#8b83ec,#36b98a);border-radius:99px;}
    @media(max-width:640px){.podium-grid{gap:6px}.podium-card{padding:10px 5px}.podium-name{font-size:11px}.rank-row{grid-template-columns:25px 34px minmax(0,1fr) auto;gap:7px;padding:10px}.rank-score{font-size:13px}}

    .school-footer {text-align:center;color:#718096;font-size:11px;padding:22px 0 4px;}
    [data-testid="stDataFrame"] {border:1px solid var(--line);border-radius:12px;overflow:hidden;}
    </style>
    """, unsafe_allow_html=True)


def apply_refined_styles() -> None:
    """Camada visual de navegação, perfil e mensagens; mantém os componentes existentes."""
    st.markdown("""
    <style>
    :root { --navy:#14213d; --blue:#3568d4; --soft-blue:#edf3ff; --ink:#17243a; --line:#e6ebf3; }
    [data-testid="stSidebar"] {
      background:linear-gradient(180deg,#111d35 0%,#172844 60%,#1b3152 100%);
      border-right:1px solid rgba(255,255,255,.08);
    }
    [data-testid="stSidebar"] > div:first-child { padding:1.25rem .85rem 1.4rem; }
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color:#b8c5d9!important; }
    [data-testid="stSidebar"] [data-testid="stRadio"] > label { display:none; }
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] { gap:7px; }
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label {
      padding:10px 12px!important; border-radius:13px!important; background:transparent;
      border:1px solid transparent; transition:background .16s ease,border .16s ease;
      min-height:42px; align-items:center;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:hover {
      background:rgba(255,255,255,.08); border-color:rgba(255,255,255,.08);
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {
      background:linear-gradient(100deg,rgba(75,125,230,.32),rgba(75,125,230,.13));
      border-color:rgba(137,174,255,.28); box-shadow:inset 3px 0 #82aaff;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label p { color:#edf3ff!important;font-weight:600; }
    .side-brand {display:flex;gap:12px;align-items:center;padding:10px 9px 17px;margin-bottom:12px;border-bottom:1px solid rgba(255,255,255,.10);}
    .side-logo {width:42px;height:42px;border-radius:14px;display:grid;place-items:center;background:linear-gradient(145deg,#77a5ff,#3568d4);color:white;font-weight:900;font-size:19px;box-shadow:0 8px 20px rgba(33,83,180,.35);}
    .side-brand-title {font:800 14px 'Plus Jakarta Sans',sans-serif;color:#fff;line-height:1.2;}
    .side-brand-sub {font-size:10px;color:#b8c7dd;margin-top:4px;}
    .side-section-label {font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:#8194b0;font-weight:800;padding:11px 12px 5px;}
    .side-user {display:flex;align-items:center;gap:10px;border:1px solid rgba(255,255,255,.10);border-radius:15px;padding:11px;background:rgba(255,255,255,.055);margin-top:15px;}
    .side-user-avatar {width:34px;height:34px;border-radius:50%;display:grid;place-items:center;background:#dbeafe;color:#1d4ed8;font-weight:800;flex-shrink:0;}
    .side-user-name {color:#fff;font-size:12px;font-weight:700;overflow-wrap:anywhere;}
    .side-user-role {color:#9fb0c8;font-size:10px;margin-top:2px;}
    .profile-hero {display:flex;justify-content:space-between;align-items:center;gap:20px;padding:24px 28px;border:1px solid #e4eaf4;border-radius:24px;background:linear-gradient(115deg,#fff 0%,#f4f7ff 100%);box-shadow:0 10px 30px rgba(22,44,83,.06);margin:4px 0 22px;}
    .profile-eyebrow {font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#5273b9;font-weight:800;}
    .profile-heading {font:800 32px 'Plus Jakarta Sans',sans-serif;color:#14213d;letter-spacing:-.04em;margin:5px 0 4px;line-height:1.15;}
    .profile-meta {font-size:13px;color:#68778f;}
    .profile-photo-note {font-size:11px;color:#7b8aa2;margin-top:8px;}
    .profile-hero-copy {min-width:0;}
    .profile-hero-image {display:flex;align-items:center;justify-content:center;flex-shrink:0;}
    .profile-hero-photo {width:176px;height:176px;object-fit:cover;border-radius:50%;border:6px solid #fff;box-shadow:0 8px 25px rgba(43,77,137,.18);}
    .avatar-large-fallback {width:176px;height:176px;border-radius:50%;display:grid;place-items:center;background:linear-gradient(145deg,#dbeafe,#c7d2fe);border:6px solid #fff;box-shadow:0 8px 25px rgba(43,77,137,.18);font-size:44px;font-weight:800;color:#3156a3;}
    .chat-topbar {display:flex;align-items:center;gap:11px;padding:5px 4px 14px;border-bottom:1px solid #edf1f6;margin-bottom:12px;}
    .chat-contact-dot {width:38px;height:38px;border-radius:50%;display:grid;place-items:center;background:#e8efff;color:#315cb5;font-weight:800;}
    .chat-contact-name {font-weight:800;color:#17243a;font-size:14px;}
    .chat-contact-sub {font-size:10px;color:#8491a5;margin-top:2px;}
    .chat-bubble-row {display:flex;margin:9px 0;width:100%;}
    .chat-bubble-row.mine {justify-content:flex-end;}
    .chat-bubble-row.theirs {justify-content:flex-start;}
    .chat-bubble {max-width:min(78%,620px);padding:10px 13px;border-radius:17px;font-size:13px;line-height:1.5;overflow-wrap:anywhere;white-space:pre-wrap;}
    .chat-bubble-row.mine .chat-bubble {background:#315fc4;color:#fff;border-bottom-right-radius:5px;}
    .chat-bubble-row.theirs .chat-bubble {background:#f0f3f8;color:#25334a;border-bottom-left-radius:5px;}
    .chat-meta {font-size:9px;margin-top:5px;opacity:.72;}
    .chat-empty {padding:48px 18px;text-align:center;color:#7b889b;background:#f8faff;border-radius:16px;border:1px dashed #dbe3ef;}
    [data-testid="stFileUploader"] section,[data-testid="stCameraInput"] section {border-radius:16px!important;}
    [data-testid="stImage"] img {border-radius:18px;}
    .stButton>button,.stFormSubmitButton>button {border-radius:12px!important;}
    @media(max-width:700px){.profile-hero{padding:18px;}.profile-heading{font-size:25px}.avatar-large-fallback{width:112px;height:112px;font-size:30px}.profile-hero-photo{width:112px;height:112px}.chat-bubble{max-width:92%}}
    </style>
    """, unsafe_allow_html=True)





    st.markdown("""<style>

    /* Paleta única para ações, inclusive formulários e tela de acesso. */
    div[data-testid="stButton"] > button,
    div[data-testid="stFormSubmitButton"] > button,
    div[data-testid="stDownloadButton"] > button,
    .stButton > button,
    .stFormSubmitButton > button {
      border-radius:12px!important;
      border:1px solid #d7e1ef!important;
      background:#ffffff!important;
      color:#1b2b49!important;
      font-weight:650!important;
      box-shadow:0 2px 6px rgba(20,42,78,.04)!important;
      transition:background .16s ease,border-color .16s ease,transform .16s ease;
    }
    button[kind="primary"],
    [data-testid="baseButton-primary"],
    div[data-testid="stFormSubmitButton"] button[kind="primary"] {
      background:#2563eb!important;
      border-color:#2563eb!important;
      color:#ffffff!important;
    }
    div[data-testid="stButton"] > button:hover,
    div[data-testid="stFormSubmitButton"] > button:hover,
    .stButton > button:hover,
    .stFormSubmitButton > button:hover {
      border-color:#3568d4!important;
      color:#2456b5!important;
      background:#edf3ff!important;
    }
    button[kind="primary"]:hover,
    [data-testid="baseButton-primary"]:hover {
      background:#1d4ed8!important;
      border-color:#1d4ed8!important;
      color:#ffffff!important;
    }
    button:disabled,button[disabled] {
      background:#e8eef7!important;
      border-color:#d9e2ef!important;
      color:#8795aa!important;
      box-shadow:none!important;
    }
    .leaderboard-head {
      background:linear-gradient(130deg,#101b35 0%,#1e3a6d 58%,#2563eb 100%)!important;
      box-shadow:0 12px 28px rgba(24,56,112,.16)!important;
    }
    .leaderboard-head .eyebrow {color:#dbeafe!important;}
    .leaderboard-head .subline {color:#e8f0ff!important;}
    .podium-card {border-color:#dce6f3!important;}
    .podium-name {color:#172b4d!important;}
    .rank-avatar {background:#e8effd!important;color:#315fc4!important;}
    .rank-row {border-color:#e1e9f4!important;}
    .badge-card {background:linear-gradient(145deg,#ffffff,#f4f7fd)!important;border-color:#dce6f3!important;}
    .badge-card.unlocked {background:linear-gradient(145deg,#ffffff,#effaf8)!important;border-color:#bfe3dc!important;}
    .badge-icon {background:#e8effd!important;color:#315fc4!important;}
    .badge-card.unlocked .badge-icon {background:linear-gradient(135deg,#dbeafe,#d9f5ef)!important;}
    .badge-progress span {background:linear-gradient(90deg,#3568d4,#0f766e)!important;}
    .profile-hero {border-color:#dce6f3!important;}

    </style>""", unsafe_allow_html=True)
ARDUINO_FIRMWARE = r'''/*
 * Etec Lauro Gomes - Totem de chamada biometrica
 * Hardware: Arduino Uno + sensor AS608/compativel + LCD I2C 16x2 + buzzer D8
 *
 * PINAGEM
 *   AS608 TX  -> D2 (RX SoftwareSerial)
 *   AS608 RX  <- D3 (TX SoftwareSerial; usar divisor/level shifter se necessario)
 *   LCD SDA   -> A4
 *   LCD SCL   -> A5
 *   LCD VCC   -> tensao aceita pelo backpack
 *   LCD GND   -> GND
 *   Buzzer +  -> D8
 *   Buzzer -  -> GND
 *
 * USB PC <-> Arduino: 115200 baud
 * Arduino <-> sensor: 57600 baud
 *
 * PROTOCOLO RECEBIDO DO APP
 *   PING                 -> PONG
 *   IDLE                 -> IDLE_OK
 *   PAUSE                -> PAUSED
 *   LISTEN_ON            -> LISTENING
 *   LISTEN_OFF           -> LISTEN_STOPPED
 *   SCAN                 -> SCAN_READY; depois MATCH|id ou NO_MATCH
 *   CANCEL_SCAN          -> SCAN_CANCELLED
 *   ENROLL|id            -> ENROLL_OK|id ou ENROLL_FAIL|motivo
 *   DELETE|id            -> DELETE_OK|id ou DELETE_FAIL|codigo
 *   LCD|linha1|linha2    -> LCD_OK
 *   FEEDBACK|tipo|texto  -> FEEDBACK_OK
 *
 * O firmware nao solicita digitais sozinho. O app controla os estados da aula.
 */

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <SoftwareSerial.h>
#include <Adafruit_Fingerprint.h>

// ------------------------------ CONFIG ------------------------------
namespace Config {
  const uint32_t USB_BAUD = 115200;
  const uint32_t SENSOR_BAUD = 57600;

  const uint8_t SENSOR_RX_PIN = 2;
  const uint8_t SENSOR_TX_PIN = 3;
  const uint8_t BUZZER_PIN = 8;

  const uint8_t LCD_COLUMNS = 16;
  const uint8_t LCD_ROWS = 2;
  const uint8_t LCD_ADDRESS_PRIMARY = 0x27;
  const uint8_t LCD_ADDRESS_ALTERNATE = 0x3F;

  const uint16_t MAX_SENSOR_ID = 200;
  const uint16_t FINGER_POLL_MS = 80;
  const uint16_t RELEASE_POLL_MS = 100;
  const uint16_t RELEASE_GUARD_MS = 180;
  const uint32_t CAPTURE_TIMEOUT_MS = 20000;
  const uint32_t REMOVE_TIMEOUT_MS = 8000;
  const uint32_t FEEDBACK_DEFAULT_MS = 2300;
  const uint8_t SERIAL_BUFFER_SIZE = 100;

  // Use 1 para buzzer passivo (tone); 0 para buzzer ativo (HIGH/LOW).
  const bool PASSIVE_BUZZER = true;
}

// ------------------------------ HARDWARE ------------------------------
SoftwareSerial sensorSerial(Config::SENSOR_RX_PIN, Config::SENSOR_TX_PIN);
Adafruit_Fingerprint fingerprint(&sensorSerial);

LiquidCrystal_I2C lcdPrimary(
  Config::LCD_ADDRESS_PRIMARY, Config::LCD_COLUMNS, Config::LCD_ROWS
);
LiquidCrystal_I2C lcdAlternate(
  Config::LCD_ADDRESS_ALTERNATE, Config::LCD_COLUMNS, Config::LCD_ROWS
);
LiquidCrystal_I2C *lcd = NULL;

// ------------------------------ STATE ------------------------------
char serialBuffer[Config::SERIAL_BUFFER_SIZE];
uint8_t serialLength = 0;

bool sensorReady = false;
bool listeningEnabled = false;
bool sessionPaused = false;
bool scanRequested = false;
bool waitingForFingerRemoval = false;

uint16_t sensorCapacity = Config::MAX_SENSOR_ID;
unsigned long lastFingerPoll = 0;
unsigned long lastReleasePoll = 0;
unsigned long releaseGuardUntil = 0;
unsigned long feedbackExpiresAt = 0;

String currentLine1;
String currentLine2;

// ------------------------------ LCD ------------------------------
String fitLine(const String &value) {
  String clean = value;
  clean.replace('\r', ' ');
  clean.replace('\n', ' ');
  clean.replace('|', '/');
  clean.trim();
  if (clean.length() > Config::LCD_COLUMNS) {
    clean.remove(Config::LCD_COLUMNS);
  }
  return clean;
}

void writeLcdLine(uint8_t row, const String &text) {
  if (lcd == NULL || row >= Config::LCD_ROWS) {
    return;
  }

  String line = fitLine(text);
  lcd->setCursor(0, row);
  lcd->print(line);

  for (uint8_t index = line.length(); index < Config::LCD_COLUMNS; index++) {
    lcd->print(' ');
  }
}

void showScreen(const String &line1, const String &line2) {
  if (lcd == NULL) {
    return;
  }

  String safeLine1 = fitLine(line1);
  String safeLine2 = fitLine(line2);
  if (safeLine1 == currentLine1 && safeLine2 == currentLine2) {
    return;
  }

  currentLine1 = safeLine1;
  currentLine2 = safeLine2;
  writeLcdLine(0, currentLine1);
  writeLcdLine(1, currentLine2);
}

bool initializeLcdAt(uint8_t address, LiquidCrystal_I2C *candidate) {
  Wire.beginTransmission(address);
  if (Wire.endTransmission() != 0) {
    return false;
  }

  lcd = candidate;
  lcd->init();
  lcd->backlight();
  showScreen(F("ETEC LAURO GOMES"), F("Iniciando totem"));
  return true;
}

bool initializeLcd() {
  if (initializeLcdAt(Config::LCD_ADDRESS_PRIMARY, &lcdPrimary)) {
    return true;
  }
  if (initializeLcdAt(Config::LCD_ADDRESS_ALTERNATE, &lcdAlternate)) {
    return true;
  }

  lcd = NULL;
  return false;
}

void showOperationalScreen() {
  feedbackExpiresAt = 0;

  if (!sensorReady) {
    showScreen(F("LEITOR OFFLINE"), F("Verifique os fios"));
    return;
  }
  if (sessionPaused) {
    showScreen(F("AULA EM PAUSA"), F("Leitura parada"));
    return;
  }
  if (listeningEnabled) {
    showScreen(F("AULA EM ANDAMENTO"), F("Aproxime o dedo"));
    return;
  }
  if (scanRequested) {
    showScreen(F("IDENTIFICACAO"), F("Toque o leitor"));
    return;
  }
  showScreen(F("SISTEMA PRONTO"), F("Aguardando aula"));
}

void showTemporaryFeedback(const String &kind, const String &message) {
  String title;
  uint16_t duration = Config::FEEDBACK_DEFAULT_MS;

  if (kind == F("OK")) {
    title = F("PRESENCA OK");
    duration = 2500;
  } else if (kind == F("WARN")) {
    title = F("ATENCAO");
    duration = 2600;
  } else if (kind == F("ERROR")) {
    title = F("ERRO NO TOTEM");
    duration = 3500;
  } else {
    title = F("ETEC LAURO GOMES");
  }

  showScreen(title, message);
  feedbackExpiresAt = millis() + duration;
}

void refreshFeedbackTimeout() {
  if (feedbackExpiresAt == 0) {
    return;
  }
  if ((long)(millis() - feedbackExpiresAt) >= 0) {
    showOperationalScreen();
  }
}

// ------------------------------ BUZZER ------------------------------
void buzzerTone(uint16_t frequency, uint16_t durationMs) {
  if (Config::PASSIVE_BUZZER) {
    tone(Config::BUZZER_PIN, frequency, durationMs);
  } else {
    digitalWrite(Config::BUZZER_PIN, HIGH);
    delay(durationMs);
    digitalWrite(Config::BUZZER_PIN, LOW);
  }
}

void playReadySound() {
  buzzerTone(1450, 70);
}

void playSuccessSound() {
  buzzerTone(1750, 75);
  delay(95);
  buzzerTone(2250, 115);
}

void playErrorSound() {
  buzzerTone(420, 150);
  delay(175);
  buzzerTone(300, 180);
}

// ------------------------------ SENSOR ------------------------------
bool initializeSensor() {
  sensorSerial.begin(Config::SENSOR_BAUD);
  fingerprint.begin(Config::SENSOR_BAUD);
  delay(250);

  if (!fingerprint.verifyPassword()) {
    sensorReady = false;
    return false;
  }

  sensorReady = true;
  if (fingerprint.getParameters() == FINGERPRINT_OK && fingerprint.capacity > 0) {
    sensorCapacity = min(
      Config::MAX_SENSOR_ID,
      (uint16_t)fingerprint.capacity
    );
  }
  return true;
}

bool parseSensorId(const String &rawValue, uint16_t &id) {
  if (rawValue.length() == 0) {
    return false;
  }

  for (uint16_t index = 0; index < rawValue.length(); index++) {
    if (!isDigit(rawValue.charAt(index))) {
      return false;
    }
  }

  long parsed = rawValue.toInt();
  if (parsed < 1 || parsed > Config::MAX_SENSOR_ID || parsed > sensorCapacity) {
    return false;
  }

  id = (uint16_t)parsed;
  return true;
}

uint8_t captureFingerImage(uint32_t timeoutMs) {
  unsigned long startedAt = millis();
  while (millis() - startedAt < timeoutMs) {
    uint8_t result = fingerprint.getImage();
    if (result == FINGERPRINT_OK) {
      return result;
    }
    if (result != FINGERPRINT_NOFINGER && result != FINGERPRINT_PACKETRECIEVEERR) {
      return result;
    }
    delay(55);
  }
  return 0xFE;
}

bool waitForFingerRemoval(uint32_t timeoutMs) {
  unsigned long startedAt = millis();
  while (millis() - startedAt < timeoutMs) {
    if (fingerprint.getImage() == FINGERPRINT_NOFINGER) {
      return true;
    }
    delay(70);
  }
  return false;
}

void resetReadState() {
  scanRequested = false;
  waitingForFingerRemoval = false;
  releaseGuardUntil = 0;
}

void stopFingerprintReading() {
  listeningEnabled = false;
  resetReadState();
}

// ------------------------------ ENROLL ------------------------------
void reportEnrollmentFailure(const String &reason, const String &line2) {
  Serial.print(F("ENROLL_FAIL|"));
  Serial.println(reason);
  showTemporaryFeedback(F("ERROR"), line2);
  playErrorSound();
}

void enrollFingerprint(uint16_t id) {
  if (!sensorReady) {
    reportEnrollmentFailure(F("Leitor biometrico indisponivel"), F("Leitor offline"));
    return;
  }

  bool resumeListening = listeningEnabled;
  stopFingerprintReading();
  showScreen(F("NOVO CADASTRO"), F("Toque o sensor"));
  playReadySound();
  Serial.println(F("ENROLL_STAGE|1|Aguardando primeiro toque"));

  uint8_t result = captureFingerImage(Config::CAPTURE_TIMEOUT_MS);
  if (result == 0xFE) {
    reportEnrollmentFailure(F("Tempo esgotado na primeira leitura"), F("Tempo esgotado"));
    listeningEnabled = resumeListening;
    showOperationalScreen();
    return;
  }
  if (result != FINGERPRINT_OK || fingerprint.image2Tz(1) != FINGERPRINT_OK) {
    reportEnrollmentFailure(F("Falha ao processar primeira leitura"), F("Leia novamente"));
    waitForFingerRemoval(Config::REMOVE_TIMEOUT_MS);
    listeningEnabled = resumeListening;
    showOperationalScreen();
    return;
  }

  showScreen(F("LEITURA 1 OK"), F("Retire o dedo"));
  playReadySound();
  Serial.println(F("ENROLL_STAGE|REMOVE|Retire o dedo"));
  if (!waitForFingerRemoval(Config::REMOVE_TIMEOUT_MS)) {
    reportEnrollmentFailure(F("Dedo nao retirado"), F("Retire o dedo"));
    listeningEnabled = resumeListening;
    showOperationalScreen();
    return;
  }
  delay(300);

  showScreen(F("MESMO DEDO"), F("Toque novamente"));
  playReadySound();
  Serial.println(F("ENROLL_STAGE|2|Aguardando segundo toque"));
  result = captureFingerImage(Config::CAPTURE_TIMEOUT_MS);
  if (result == 0xFE) {
    reportEnrollmentFailure(F("Tempo esgotado na segunda leitura"), F("Tempo esgotado"));
    listeningEnabled = resumeListening;
    showOperationalScreen();
    return;
  }
  if (result != FINGERPRINT_OK || fingerprint.image2Tz(2) != FINGERPRINT_OK) {
    reportEnrollmentFailure(F("Falha ao processar segunda leitura"), F("Leia novamente"));
    waitForFingerRemoval(Config::REMOVE_TIMEOUT_MS);
    listeningEnabled = resumeListening;
    showOperationalScreen();
    return;
  }

  result = fingerprint.createModel();
  if (result != FINGERPRINT_OK) {
    reportEnrollmentFailure(F("As duas leituras nao coincidem"), F("Dedo diferente"));
    waitForFingerRemoval(Config::REMOVE_TIMEOUT_MS);
    listeningEnabled = resumeListening;
    showOperationalScreen();
    return;
  }

  result = fingerprint.storeModel(id);
  if (result == FINGERPRINT_OK) {
    Serial.print(F("ENROLL_OK|"));
    Serial.println(id);
    showTemporaryFeedback(F("OK"), String(F("ID ")) + String(id));
    playSuccessSound();
  } else {
    reportEnrollmentFailure(String(F("Falha ao salvar: ")) + String(result), F("Falha ao salvar"));
  }

  waitForFingerRemoval(Config::REMOVE_TIMEOUT_MS);
  listeningEnabled = resumeListening;
  if (listeningEnabled) {
    showScreen(F("AULA EM ANDAMENTO"), F("Aproxime o dedo"));
  }
}

// ------------------------------ DELETE ------------------------------
void deleteFingerprint(uint16_t id) {
  if (!sensorReady) {
    Serial.println(F("DELETE_FAIL|Leitor biometrico indisponivel"));
    showTemporaryFeedback(F("ERROR"), F("Leitor offline"));
    playErrorSound();
    return;
  }

  uint8_t result = fingerprint.deleteModel(id);
  if (result == FINGERPRINT_OK) {
    Serial.print(F("DELETE_OK|"));
    Serial.println(id);
    showTemporaryFeedback(F("OK"), F("Digital removida"));
    playSuccessSound();
  } else {
    Serial.print(F("DELETE_FAIL|"));
    Serial.println(result);
    showTemporaryFeedback(F("ERROR"), F("Falha ao remover"));
    playErrorSound();
  }
}

// ------------------------------ SERIAL COMMANDS ------------------------------
void sendProtocolError(const String &message) {
  Serial.print(F("ERROR|"));
  Serial.println(message);
  showTemporaryFeedback(F("ERROR"), message);
  playErrorSound();
}

void handleLcdCommand(const String &command) {
  int firstSeparator = command.indexOf('|');
  int secondSeparator = command.indexOf('|', firstSeparator + 1);
  if (secondSeparator < 0) {
    sendProtocolError(F("LCD invalido"));
    return;
  }

  String line1 = command.substring(firstSeparator + 1, secondSeparator);
  String line2 = command.substring(secondSeparator + 1);
  int extraSeparator = line2.indexOf('|');
  if (extraSeparator >= 0) {
    line2 = line2.substring(0, extraSeparator);
  }

  feedbackExpiresAt = 0;
  showScreen(line1, line2);
  Serial.println(F("LCD_OK"));
}

void handleFeedbackCommand(const String &command) {
  int firstSeparator = command.indexOf('|');
  int secondSeparator = command.indexOf('|', firstSeparator + 1);
  if (secondSeparator < 0) {
    sendProtocolError(F("Feedback invalido"));
    return;
  }

  String kind = command.substring(firstSeparator + 1, secondSeparator);
  String message = command.substring(secondSeparator + 1);
  showTemporaryFeedback(kind, message);
  if (kind == F("OK")) {
    playSuccessSound();
  } else if (kind == F("WARN") || kind == F("ERROR")) {
    playErrorSound();
  } else {
    playReadySound();
  }
  Serial.println(F("FEEDBACK_OK"));
}

void handleCommand(String command) {
  command.trim();
  if (command.length() == 0) {
    return;
  }

  if (command == F("PING")) {
    Serial.println(F("PONG"));
    return;
  }
  if (command == F("STATUS")) {
    reportDeviceStatus();
    return;
  }
  if (command == F("IDLE")) {
    sessionPaused = false;
    stopFingerprintReading();
    showOperationalScreen();
    Serial.println(F("IDLE_OK"));
    return;
  }
  if (command == F("PAUSE")) {
    sessionPaused = true;
    stopFingerprintReading();
    feedbackExpiresAt = 0;
    showOperationalScreen();
    Serial.println(F("PAUSED"));
    return;
  }
  if (command == F("LISTEN_ON")) {
    if (!sensorReady) {
      sendProtocolError(F("Leitor biometrico offline"));
      return;
    }
    sessionPaused = false;
    listeningEnabled = true;
    resetReadState();
    showOperationalScreen();
    playReadySound();
    Serial.println(F("LISTENING"));
    return;
  }
  if (command == F("LISTEN_OFF")) {
    sessionPaused = false;
    stopFingerprintReading();
    showScreen(F("CHAMADA ENCERRADA"), F("Registro salvo"));
    feedbackExpiresAt = millis() + 3500;
    Serial.println(F("LISTEN_STOPPED"));
    return;
  }
  if (command == F("CANCEL_SCAN")) {
    resetReadState();
    showOperationalScreen();
    Serial.println(F("SCAN_CANCELLED"));
    return;
  }
  if (command == F("SCAN")) {
    if (!sensorReady) {
      sendProtocolError(F("Leitor biometrico offline"));
      return;
    }
    scanRequested = true;
    waitingForFingerRemoval = false;
    releaseGuardUntil = 0;
    feedbackExpiresAt = 0;
    showOperationalScreen();
    playReadySound();
    Serial.println(F("SCAN_READY"));
    return;
  }
  if (command == F("CLEAR")) {
    currentLine1 = "";
    currentLine2 = "";
    if (lcd != NULL) {
      lcd->clear();
    }
    Serial.println(F("LCD_OK"));
    return;
  }
  if (command.startsWith(F("LCD|"))) {
    handleLcdCommand(command);
    return;
  }
  if (command.startsWith(F("FEEDBACK|"))) {
    handleFeedbackCommand(command);
    return;
  }
  if (command.startsWith(F("ENROLL|"))) {
    uint16_t id = 0;
    if (!parseSensorId(command.substring(7), id)) {
      Serial.println(F("ENROLL_FAIL|ID de cadastro invalido"));
      showTemporaryFeedback(F("ERROR"), F("ID invalido"));
      playErrorSound();
      return;
    }
    enrollFingerprint(id);
    return;
  }
  if (command.startsWith(F("DELETE|"))) {
    uint16_t id = 0;
    if (!parseSensorId(command.substring(7), id)) {
      Serial.println(F("DELETE_FAIL|ID para exclusao invalido"));
      showTemporaryFeedback(F("ERROR"), F("ID invalido"));
      playErrorSound();
      return;
    }
    deleteFingerprint(id);
    return;
  }

  sendProtocolError(F("Comando desconhecido"));
}

void readSerialCommands() {
  while (Serial.available() > 0) {
    char incoming = (char)Serial.read();
    if (incoming == '\r') {
      continue;
    }
    if (incoming == '\n') {
      serialBuffer[serialLength] = '\0';
      handleCommand(String(serialBuffer));
      serialLength = 0;
      continue;
    }

    if (serialLength < Config::SERIAL_BUFFER_SIZE - 1) {
      serialBuffer[serialLength++] = incoming;
    } else {
      serialLength = 0;
      sendProtocolError(F("Comando muito longo"));
    }
  }
}

// ------------------------------ FINGERPRINT SCAN ------------------------------
void sendUnknownFingerprint() {
  Serial.println(F("NO_MATCH"));
  showScreen(F("DIGITAL LIDA"), F("Aguarde resposta"));
  feedbackExpiresAt = millis() + Config::FEEDBACK_DEFAULT_MS;
  playReadySound();
}

void handleFingerFound() {
  uint8_t result = fingerprint.image2Tz();
  if (result != FINGERPRINT_OK) {
    sendUnknownFingerprint();
  } else {
    result = fingerprint.fingerSearch();
    if (result == FINGERPRINT_OK) {
      Serial.print(F("MATCH|"));
      Serial.println(fingerprint.fingerID);
      showScreen(F("DIGITAL LIDA"), F("Aguarde resposta"));
      feedbackExpiresAt = millis() + 2500;
      playReadySound();
    } else {
      sendUnknownFingerprint();
    }
  }

  scanRequested = false;
  waitingForFingerRemoval = true;
  lastReleasePoll = millis();
}

void checkFingerprint() {
  if (!sensorReady) {
    return;
  }

  // Mesmo uma leitura pontual (SCAN) precisa aguardar a retirada do dedo.
  // Isso evita que uma nova tentativa reutilize a mesma impressão digital.
  if (waitingForFingerRemoval) {
    if (millis() - lastReleasePoll >= Config::RELEASE_POLL_MS) {
      lastReleasePoll = millis();
      if (fingerprint.getImage() == FINGERPRINT_NOFINGER) {
        waitingForFingerRemoval = false;
        releaseGuardUntil = millis() + Config::RELEASE_GUARD_MS;
        if (feedbackExpiresAt == 0) {
          showOperationalScreen();
        }
      }
    }
    return;
  }

  if (!listeningEnabled && !scanRequested) {
    return;
  }

  if (releaseGuardUntil != 0 && (long)(millis() - releaseGuardUntil) < 0) {
    return;
  }
  releaseGuardUntil = 0;

  if (millis() - lastFingerPoll < Config::FINGER_POLL_MS) {
    return;
  }
  lastFingerPoll = millis();

  uint8_t result = fingerprint.getImage();
  if (result == FINGERPRINT_NOFINGER) {
    return;
  }
  if (result != FINGERPRINT_OK) {
    if (scanRequested) {
      Serial.print(F("ERROR|Falha de leitura: "));
      Serial.println(result);
      scanRequested = false;
      playErrorSound();
    }
    waitingForFingerRemoval = true;
    lastReleasePoll = millis();
    showTemporaryFeedback(F("ERROR"), F("Falha de leitura"));
    return;
  }

  handleFingerFound();
}

// ------------------------------ DEVICE STATUS ------------------------------
void reportDeviceStatus() {
  if (sensorReady) {
    Serial.print(F("READY|LEITOR_OK|CAPACITY|"));
    Serial.println(sensorCapacity);
  } else {
    Serial.println(F("READY|LEITOR_ERRO"));
  }

  if (lcd != NULL) {
    Wire.beginTransmission(Config::LCD_ADDRESS_PRIMARY);
    bool primaryResponds = Wire.endTransmission() == 0;
    Wire.beginTransmission(Config::LCD_ADDRESS_ALTERNATE);
    bool alternateResponds = Wire.endTransmission() == 0;
    if (primaryResponds) {
      Serial.println(F("DISPLAY|LCD_OK|0x27"));
    } else if (alternateResponds) {
      Serial.println(F("DISPLAY|LCD_OK|0x3F"));
    } else {
      Serial.println(F("DISPLAY|LCD_ERRO"));
    }
  } else {
    Serial.println(F("DISPLAY|LCD_ERRO"));
  }
  Serial.println(F("STATUS_OK"));
}

// ------------------------------ SETUP / LOOP ------------------------------
void setup() {
  pinMode(Config::BUZZER_PIN, OUTPUT);
  digitalWrite(Config::BUZZER_PIN, LOW);

  Serial.begin(Config::USB_BAUD);
  Wire.begin();
  initializeLcd();
  initializeSensor();
  reportDeviceStatus();

  if (sensorReady) {
    showScreen(F("SISTEMA PRONTO"), F("Aguardando app"));
    playReadySound();
  } else {
    showScreen(F("LEITOR OFFLINE"), F("Confira conexoes"));
    playErrorSound();
  }
}

void loop() {
  readSerialCommands();
  checkFingerprint();
  refreshFeedbackTimeout();
}
'''

# ---------------------------------------------------------------------------
# Configuração
# ---------------------------------------------------------------------------
APP_NAME = "Chamada biométrica"
SCHOOL_NAME = "Etec Lauro Gomes"
SCHOOL_PHONE = "(11) 4125-2288 / (11) 4330-2691"
SCHOOL_SITE = "http://www.etelg.com.br"
DB_PATH = os.environ.get("ETEC_DB_PATH", "etec_chamada.db")
CLASS_DURATION_MINUTES = 50
LATE_TOLERANCE_MINUTES = 15
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_SENSOR_ID = 200  # limite superior; o firmware também confere a capacidade anunciada pelo leitor
LOCAL_TZ = "America/Sao_Paulo"

COURSES = [
    "Administração", "Automação Industrial", "Comércio (EAD)",
    "Comércio Exterior (M-Tec-N)", "Contabilidade", "Desenvolvimento de Sistemas",
    "Eletroeletrônica", "Eletrônica", "Ensino Médio - Ciências Humanas e Sociais Aplicadas",
    "Gestão de Projetos (Especialização Técnica - EaD)", "Guia de Turismo (EAD)",
    "Informática para Internet", "Logística", "Marketing", "Mecânica", "Mecatrônica",
    "Meio Ambiente (M-Tec)", "Programação de Jogos Digitais", "Química", "Secretariado",
    "Secretariado (EAD)", "Transações Imobiliárias (EAD)",
]
ROOM_PRESETS = [
    "Sala de aula (informar número)", "Laboratório de informática", "Laboratório de ciências",
    "Biblioteca / sala de leitura", "Oficina / laboratório técnico", "Quadra coberta",
    "Quadra descoberta", "Pátio coberto", "Pátio descoberto", "Refeitório", "Cozinha",
    "Outro ambiente (informar identificação)",
]
BADGES = [
    ("passos_precisos", "Passos Precisos", "Chegou antes do horário em pelo menos cinco aulas", "clock"),
    ("dia_chuvoso", "Coragem na Chuva", "Compareceu em um dia identificado automaticamente como chuvoso", "cloud-rain"),
    ("ofensiva_7", "Uma Semana de Foco", "Conquistou sete dias letivos consecutivos", "flame"),
    ("ofensiva_30", "Constância de Ouro", "Conquistou trinta dias letivos consecutivos", "trophy"),
    ("sem_faltas", "Presença Nota 10", "Ainda não possui faltas registradas", "award"),
]

# ---------------------------------------------------------------------------
# Banco de dados
# ---------------------------------------------------------------------------
@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=20, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=20000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def local_now() -> datetime:
    return datetime.now(ZoneInfo(LOCAL_TZ))


def now_iso() -> str:
    return local_now().isoformat(timespec="seconds")


def date_iso() -> str:
    return local_now().date().isoformat()


def add_years(day: date, years: int) -> date:
    try:
        return day.replace(year=day.year + years)
    except ValueError:  # 29 de fevereiro
        return day.replace(year=day.year + years, day=28)


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    if len(password) < 8:
        raise ValueError("A senha precisa ter pelo menos 8 caracteres.")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return f"pbkdf2_sha256${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, salt_hex, digest_hex = encoded.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 310_000)
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def audit(actor_id: Optional[int], action: str, detail: str = "") -> None:
    with get_db() as conn:
        conn.execute("INSERT INTO audit_logs(actor_user_id,action,detail,created_at) VALUES(?,?,?,?)",
                     (actor_id, action[:80], detail[:500], now_iso()))


def init_db() -> None:
    with get_db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','secretaria','professor','aluno')),
            display_name TEXT NOT NULL,
            photo BLOB,
            enabled INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS classes(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            course TEXT NOT NULL,
            year_module TEXT NOT NULL,
            class_name TEXT NOT NULL,
            room TEXT NOT NULL,
            shift TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(course,year_module,class_name,room,shift)
        );
        CREATE TABLE IF NOT EXISTS students(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
            rm TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            email TEXT,
            age INTEGER,
            phone TEXT,
            year_module TEXT NOT NULL,
            course TEXT NOT NULL,
            class_id INTEGER REFERENCES classes(id) ON DELETE SET NULL,
            room TEXT,
            photo BLOB,
            sensor_id INTEGER UNIQUE,
            streak INTEGER NOT NULL DEFAULT 0,
            points INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS teachers(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
            full_name TEXT NOT NULL,
            photo BLOB,
            sensor_id INTEGER UNIQUE,
            access_without_bio INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS teacher_assignments(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            teacher_id INTEGER NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
            class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
            subject TEXT NOT NULL,
            UNIQUE(teacher_id,class_id,subject)
        );
        CREATE TABLE IF NOT EXISTS sessions(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE RESTRICT,
            teacher_id INTEGER NOT NULL REFERENCES teachers(id) ON DELETE RESTRICT,
            subject TEXT NOT NULL,
            scheduled_start TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            status TEXT NOT NULL CHECK(status IN ('em_andamento','em_pausa','finalizada')),
            rainy INTEGER NOT NULL DEFAULT 0,
            archived INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS attendance(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
            status TEXT NOT NULL CHECK(status IN ('PRESENTE','ATRASADO','FALTA','JUSTIFICADA')),
            recognized_at TEXT,
            late_minutes INTEGER NOT NULL DEFAULT 0,
            early INTEGER NOT NULL DEFAULT 0,
            points_awarded INTEGER NOT NULL DEFAULT 0,
            UNIQUE(session_id,student_id)
        );
        CREATE TABLE IF NOT EXISTS access_requests(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            teacher_id INTEGER NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
            status TEXT NOT NULL DEFAULT 'PENDENTE' CHECK(status IN ('PENDENTE','APROVADA','RECUSADA')),
            requested_at TEXT NOT NULL,
            reviewed_at TEXT,
            reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS chat_messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
            teacher_id INTEGER NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
            sender_role TEXT NOT NULL CHECK(sender_role IN ('aluno','professor')),
            sender_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS certificates(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
            teacher_id INTEGER NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
            session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
            file_name TEXT NOT NULL,
            file_data BLOB NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDENTE' CHECK(status IN ('PENDENTE','APROVADO','RECUSADO')),
            teacher_note TEXT,
            submitted_at TEXT NOT NULL,
            reviewed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS badges(
            code TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            icon TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS student_badges(
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
            badge_code TEXT NOT NULL REFERENCES badges(code) ON DELETE CASCADE,
            awarded_at TEXT NOT NULL,
            PRIMARY KEY(student_id,badge_code)
        );
        CREATE TABLE IF NOT EXISTS audit_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            action TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sensor_deletion_queue(
            sensor_id INTEGER PRIMARY KEY,
            created_at TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at TEXT,
            last_error TEXT
        );
        CREATE TABLE IF NOT EXISTS ranking_control(
            id INTEGER PRIMARY KEY CHECK(id=1),
            active INTEGER NOT NULL DEFAULT 1,
            mode TEXT NOT NULL DEFAULT 'simulacao' CHECK(mode IN ('simulacao','real')),
            started_at TEXT,
            ended_at TEXT,
            started_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            ended_by INTEGER REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS ranking_demo_scores(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            class_id INTEGER REFERENCES classes(id) ON DELETE SET NULL,
            course TEXT NOT NULL,
            class_name TEXT NOT NULL,
            shift TEXT NOT NULL,
            room TEXT NOT NULL,
            points INTEGER NOT NULL,
            participants INTEGER NOT NULL,
            attendance_rate REAL NOT NULL,
            consistency_days INTEGER NOT NULL DEFAULT 0,
            UNIQUE(course,class_name,shift)
        );
        CREATE INDEX IF NOT EXISTS idx_attendance_session ON attendance(session_id);
        CREATE INDEX IF NOT EXISTS idx_attendance_student ON attendance(student_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions(started_at);
        CREATE INDEX IF NOT EXISTS idx_chat_pair ON chat_messages(student_id,teacher_id,created_at);
        CREATE INDEX IF NOT EXISTS idx_cert_status ON certificates(status);
        """)
        # Migração compatível com bancos já criados: adiciona foto no usuário sem apagar dados antigos.
        user_columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "photo" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN photo BLOB")
        semester_start = current_semester_range()[0] + "T00:00:00"
        conn.execute("INSERT OR IGNORE INTO ranking_control(id,active,mode,started_at) VALUES(1,1,'simulacao',?)",
                     (semester_start,))
        for code, title, description, icon in BADGES:
            conn.execute("INSERT OR IGNORE INTO badges(code,title,description,icon) VALUES(?,?,?,?)",
                         (code, title, description, icon))
        # Credenciais iniciais: trocar obrigatoriamente no primeiro acesso.
        defaults = [
            ("admin", "Admin@123", "admin", "Administrador Geral"),
            ("secretaria", "Secretaria@123", "secretaria", "Secretaria"),
        ]
        for username, password, role, display_name in defaults:
            row = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
            if not row:
                conn.execute("INSERT INTO users(username,password_hash,role,display_name,must_change_password,created_at) VALUES(?,?,?,?,1,?)",
                             (username, hash_password(password), role, display_name, now_iso()))


def cleanup_expired_students() -> int:
    cutoff = add_years(local_now().date(), -3).isoformat()
    with get_db() as conn:
        expired = conn.execute("SELECT id,user_id,sensor_id FROM students WHERE substr(created_at,1,10)<=?", (cutoff,)).fetchall()
        count = len(expired)
        if count:
            for row in expired:
                if row["sensor_id"] is not None:
                    conn.execute("INSERT OR IGNORE INTO sensor_deletion_queue(sensor_id,created_at) VALUES(?,?)",
                                 (int(row["sensor_id"]), now_iso()))
            user_ids = [int(row["user_id"]) for row in expired]
            conn.executemany("DELETE FROM users WHERE id=?", [(uid,) for uid in user_ids])
            conn.execute("INSERT INTO audit_logs(actor_user_id,action,detail,created_at) VALUES(NULL,'RETENCAO_LGPD',?,?)",
                         (f"Exclusão automática de {count} cadastro(s) vencido(s) pela política de 3 anos.", now_iso()))
        return count


def fetchone(sql: str, params: tuple = ()):
    with get_db() as conn:
        return conn.execute(sql, params).fetchone()


def fetchall(sql: str, params: tuple = ()):
    with get_db() as conn:
        return conn.execute(sql, params).fetchall()


def create_user(username: str, password: str, role: str, display_name: str) -> int:
    username = username.strip()
    if not username or not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username):
        raise ValueError("Use um login com 3 a 40 caracteres: letras, números, ponto, hífen ou sublinhado.")
    with get_db() as conn:
        cur = conn.execute("INSERT INTO users(username,password_hash,role,display_name,created_at) VALUES(?,?,?,?,?)",
                           (username, hash_password(password), role, display_name.strip(), now_iso()))
        return int(cur.lastrowid)


# ---------------------------------------------------------------------------
# Comunicação serial com o firmware
# Transporte e protocolo ficam neste mesmo arquivo; o sketch está embutido abaixo.
# STATUS/READY/DISPLAY confirmam os dois periféricos antes da operação.
# ---------------------------------------------------------------------------


def serial_enroll(sensor_id: int, timeout: int = 65) -> tuple[bool, str]:
    return _serial_enroll_device(SERIAL, sensor_id, timeout)


def serial_scan(timeout: int = 12) -> tuple[Optional[int], str]:
    return _serial_scan_device(SERIAL, timeout)


def lcd_message(line1: str, line2: str = "", line3: str = "", line4: str = "") -> None:
    _lcd_message_device(SERIAL, line1, line2, line3, line4)


def lcd_feedback(kind: str, message: str = "") -> None:
    _lcd_feedback_device(SERIAL, kind, message)


def set_device_mode(mode: str) -> tuple[bool, str]:
    return _set_device_mode(SERIAL, mode)


@st.cache_resource
def get_shared_runtime() -> dict:
    # Sobrevive aos reruns do Streamlit e compartilha uma única porta serial no processo.
    return {
        "serial": SerialManager(),
        "notices": deque(maxlen=50),
        "notice_lock": threading.Lock(),
        "retention_lock": threading.Lock(),
        "retention_thread": None,
        "sensor_capacity": MAX_SENSOR_ID,
        "sensor_ready": None,
        "lcd_ready": None,
        "lcd_address": None,
    }

RUNTIME = None
SERIAL = None
APP_NOTICES = None
APP_NOTICES_LOCK = None

def push_notice(level: str, message: str) -> None:
    with APP_NOTICES_LOCK:
        APP_NOTICES.append((level, message))

def pop_notices() -> list[tuple[str, str]]:
    with APP_NOTICES_LOCK:
        items = list(APP_NOTICES)
        APP_NOTICES.clear()
        return items











def sync_arduino_state() -> None:
    """Consulta leitor/LCD e aplica no totem o estado real da aula."""
    if not SERIAL.connected:
        return

    # STATUS permite recuperar o estado mesmo quando o Arduino enviou READY
    # antes do Streamlit abrir a porta serial.
    RUNTIME["sensor_ready"] = None
    RUNTIME["lcd_ready"] = None
    RUNTIME["lcd_address"] = None
    try:
        with SERIAL.command_lock:
            # Descarta mensagens de arranque antigas; a resposta seguinte pertence a este STATUS.
            SERIAL.pop_events()
            SERIAL.send("STATUS")
            sensor_status = SERIAL.wait_for(
                ("READY|LEITOR_OK|CAPACITY|", "READY|LEITOR_ERRO"), 2.5
            )
            display_status = SERIAL.wait_for(("DISPLAY|LCD_OK|", "DISPLAY|LCD_ERRO"), 1.5)
            SERIAL.wait_for(("STATUS_OK", "ERROR|"), 1.0)

        if sensor_status and sensor_status.startswith("READY|LEITOR_OK|CAPACITY|"):
            RUNTIME["sensor_ready"] = True
            try:
                RUNTIME["sensor_capacity"] = max(
                    1, min(MAX_SENSOR_ID, int(sensor_status.rsplit("|", 1)[1]))
                )
            except (ValueError, IndexError):
                push_notice("warning", "O leitor não informou uma capacidade válida.")
        elif sensor_status == "READY|LEITOR_ERRO":
            RUNTIME["sensor_ready"] = False

        if display_status and display_status.startswith("DISPLAY|LCD_OK|"):
            RUNTIME["lcd_ready"] = True
            RUNTIME["lcd_address"] = display_status.rsplit("|", 1)[1]
        elif display_status == "DISPLAY|LCD_ERRO":
            RUNTIME["lcd_ready"] = False
            RUNTIME["lcd_address"] = None
    except (RuntimeError, serial.SerialException, OSError) as exc:
        push_notice("warning", f"Não foi possível consultar o estado do equipamento: {exc}")

    active = fetchone("SELECT id,status FROM sessions WHERE status IN ('em_andamento','em_pausa') ORDER BY id DESC LIMIT 1")
    if active and active["status"] == "em_andamento":
        ok, message = set_device_mode("active")
    elif active and active["status"] == "em_pausa":
        ok, message = set_device_mode("paused")
    else:
        ok, message = set_device_mode("idle")
    if not ok:
        push_notice("warning", f"Arduino conectado, mas não confirmou o estado: {message}")
    if RUNTIME.get("sensor_ready") is False:
        push_notice("error", "Arduino conectado, mas o leitor biométrico não respondeu. Confira D2/D3, alimentação e baud rate do sensor.")
        lcd_feedback("ERROR", "Leitor offline")
    if RUNTIME.get("lcd_ready") is False:
        push_notice("warning", "Arduino conectado, mas o LCD I2C não respondeu em 0x27 nem em 0x3F. Confira SDA=A4, SCL=A5, VCC e GND.")

def flush_sensor_deletions() -> None:
    """Apaga no leitor digitais cujos cadastros já venceram a retenção."""
    if not SERIAL.connected:
        return
    pending = fetchall("SELECT * FROM sensor_deletion_queue WHERE next_attempt_at IS NULL OR next_attempt_at<=? ORDER BY created_at", (now_iso(),))
    for item in pending:
        sensor_id = int(item["sensor_id"])
        try:
            with get_db() as conn:
                conn.execute("UPDATE sensor_deletion_queue SET attempts=attempts+1,next_attempt_at=?,last_error=NULL WHERE sensor_id=?",
                             ((local_now() + timedelta(seconds=60)).isoformat(timespec="seconds"), sensor_id))
            with SERIAL.command_lock:
                SERIAL.send(f"DELETE|{sensor_id}")
                result = SERIAL.wait_for((f"DELETE_OK|{sensor_id}", f"DELETE_FAIL|"), 4)
            if result and result.startswith(f"DELETE_OK|{sensor_id}"):
                with get_db() as conn:
                    conn.execute("DELETE FROM sensor_deletion_queue WHERE sensor_id=?", (sensor_id,))
            else:
                error = result or "Sem confirmação do leitor; nova tentativa será feita depois."
                with get_db() as conn:
                    conn.execute("UPDATE sensor_deletion_queue SET last_error=? WHERE sensor_id=?", (error[:300], sensor_id))
        except (RuntimeError, serial.SerialException, sqlite3.Error) as exc:
            with get_db() as conn:
                conn.execute("UPDATE sensor_deletion_queue SET last_error=?,next_attempt_at=? WHERE sensor_id=?",
                             (str(exc)[:300], (local_now() + timedelta(seconds=60)).isoformat(timespec="seconds"), sensor_id))
            break


def _retention_worker_loop() -> None:
    next_retention = time.monotonic() + 3600
    while True:
        time.sleep(0.35)
        try:
            # Processa eventos mesmo fora da tela de chamada: feedback do dispositivo não depende da aba aberta.
            if SERIAL is not None and SERIAL.connected:
                process_serial_events()
            auto_finalize_sessions()
            if time.monotonic() >= next_retention:
                cleanup_expired_students()
                next_retention = time.monotonic() + 3600
            flush_sensor_deletions()
        except Exception:
            # O processo web permanece ativo; a próxima execução tentará novamente.
            pass

def start_retention_worker() -> None:
    with RUNTIME["retention_lock"]:
        thread = RUNTIME["retention_thread"]
        if thread is None or not thread.is_alive():
            thread = threading.Thread(target=_retention_worker_loop, daemon=True, name="etec-retention-worker")
            RUNTIME["retention_thread"] = thread
            thread.start()


# ---------------------------------------------------------------------------
# Regras de negócio: aula, presença, chuva e gamificação
# ---------------------------------------------------------------------------
def weather_is_rainy() -> Optional[bool]:
    """Consulta condição atual para São Bernardo do Campo; None = sem confirmação."""
    try:
        response = requests.get(
            "https://api.open-meteo.com/v1/forecast",
            params={"latitude": -23.6944, "longitude": -46.5654,
                    "current": "precipitation,rain,showers", "timezone": LOCAL_TZ},
            timeout=4,
        )
        response.raise_for_status()
        current = response.json().get("current", {})
        precipitation = float(current.get("precipitation") or 0)
        rain = float(current.get("rain") or 0)
        showers = float(current.get("showers") or 0)
        return (precipitation + rain + showers) > 0.1
    except (requests.RequestException, ValueError, TypeError, KeyError):
        return None


def award_badge(conn: sqlite3.Connection, student_id: int, code: str) -> None:
    conn.execute("INSERT OR IGNORE INTO student_badges(student_id,badge_code,awarded_at) VALUES(?,?,?)",
                 (student_id, code, now_iso()))


def recalculate_streak(conn: sqlite3.Connection, student_id: int) -> int:
    rows = conn.execute("""
        SELECT substr(s.started_at,1,10) AS day,
               MAX(CASE WHEN a.status IN ('FALTA','JUSTIFICADA') THEN 1 ELSE 0 END) AS has_absence,
               MAX(CASE WHEN a.status IN ('PRESENTE','ATRASADO') THEN 1 ELSE 0 END) AS has_presence
        FROM attendance a JOIN sessions s ON s.id=a.session_id
        WHERE a.student_id=? GROUP BY substr(s.started_at,1,10) ORDER BY day
    """, (student_id,)).fetchall()
    streak = 0
    for row in rows:
        # Só contam dias em que houve aula registrada; fins de semana e feriados
        # sem chamada não interrompem uma sequência de dias letivos.
        if row["has_absence"]:
            streak = 0
        elif row["has_presence"]:
            streak += 1
    conn.execute("UPDATE students SET streak=? WHERE id=?", (streak, student_id))
    if streak >= 7:
        award_badge(conn, student_id, "ofensiva_7")
    if streak >= 30:
        award_badge(conn, student_id, "ofensiva_30")
    absence_count = conn.execute("SELECT COUNT(*) n FROM attendance WHERE student_id=? AND status IN ('FALTA','JUSTIFICADA')",
                                 (student_id,)).fetchone()["n"]
    presence_count = conn.execute("SELECT COUNT(*) n FROM attendance WHERE student_id=? AND status IN ('PRESENTE','ATRASADO')",
                                  (student_id,)).fetchone()["n"]
    if presence_count > 0 and absence_count == 0:
        award_badge(conn, student_id, "sem_faltas")
    return streak


def register_attendance(session_id: int, sensor_id: int, recognized_at: Optional[datetime] = None) -> tuple[bool, str]:
    recognized_at = recognized_at or local_now()
    with get_db() as conn:
        session = conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        if not session or session["status"] != "em_andamento":
            return False, "A chamada está pausada ou encerrada."
        student = conn.execute("SELECT * FROM students WHERE sensor_id=? AND active=1", (sensor_id,)).fetchone()
        if not student:
            return False, "Esta digital não está vinculada a um aluno cadastrado."
        if conn.execute("SELECT 1 FROM students WHERE id=? AND class_id=?", (student["id"], session["class_id"])).fetchone() is None:
            return False, f"{student['full_name']} não pertence à turma desta aula."
        existing = conn.execute("SELECT 1 FROM attendance WHERE session_id=? AND student_id=?",
                                (session_id, student["id"])).fetchone()
        if existing:
            return False, f"{student['full_name']}: presença já registrada; segunda leitura ignorada."
        started = datetime.fromisoformat(session["started_at"])
        elapsed = max(0, int((recognized_at - started).total_seconds() // 60))
        status = "PRESENTE" if elapsed <= LATE_TOLERANCE_MINUTES else "ATRASADO"
        scheduled = datetime.fromisoformat(session["scheduled_start"])
        early = int(recognized_at < scheduled)
        same_day_presence = conn.execute("""
            SELECT COUNT(*) n FROM attendance a JOIN sessions se ON se.id=a.session_id
            WHERE a.student_id=? AND substr(se.started_at,1,10)=? AND a.status IN ('PRESENTE','ATRASADO')
        """, (student["id"], recognized_at.date().isoformat())).fetchone()["n"]
        daily_points = 0 if same_day_presence else 10
        points = daily_points + (5 if early else 0) + (3 if session["rainy"] else 0)
        conn.execute("""
            INSERT INTO attendance(session_id,student_id,status,recognized_at,late_minutes,early,points_awarded)
            VALUES(?,?,?,?,?,?,?)
        """, (session_id, student["id"], status, recognized_at.isoformat(timespec="seconds"),
              elapsed if status == "ATRASADO" else 0, early, points))
        conn.execute("UPDATE students SET points=points+? WHERE id=?", (points, student["id"]))
        if early:
            early_count = conn.execute("""
                SELECT COUNT(*) n FROM attendance WHERE student_id=? AND early=1
            """, (student["id"],)).fetchone()["n"]
            if early_count >= 5:
                award_badge(conn, student["id"], "passos_precisos")
        if session["rainy"]:
            award_badge(conn, student["id"], "dia_chuvoso")
        recalculate_streak(conn, student["id"])
        name = student["full_name"]
        if status == "ATRASADO":
            return True, f"{name}: atraso registrado ({elapsed} min após o início da aula)."
        return True, f"{name}: presença confirmada."


def finalize_session(session_id: int, actor_id: Optional[int] = None) -> bool:
    with get_db() as conn:
        session = conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        if not session or session["status"] == "finalizada":
            return False
        roster = conn.execute("SELECT id FROM students WHERE class_id=? AND active=1", (session["class_id"],)).fetchall()
        for student in roster:
            conn.execute(
                "INSERT OR IGNORE INTO attendance(session_id,student_id,status) VALUES(?,?,'FALTA')",
                (session_id, int(student["id"])),
            )
        conn.execute(
            "UPDATE sessions SET status='finalizada',ended_at=?,archived=1 WHERE id=?",
            (now_iso(), session_id),
        )
        for student in roster:
            recalculate_streak(conn, int(student["id"]))
        conn.execute(
            "INSERT INTO audit_logs(actor_user_id,action,detail,created_at) VALUES(?,?,?,?)",
            (actor_id, "AULA_FINALIZADA", f"Aula {session_id} encerrada e chamada arquivada.", now_iso()),
        )

    if SERIAL.connected:
        ok, detail = set_device_mode("closed")
        if not ok:
            push_notice("warning", f"Aula arquivada, mas o Arduino não confirmou: {detail}")
    return True

def process_serial_events() -> None:
    """Consome eventos do firmware e devolve ao LCD o resultado efetivo da chamada."""
    if not SERIAL.connected:
        return
    # Não concorre com operações síncronas de cadastro, exclusão ou leitura avulsa.
    if not SERIAL.command_lock.acquire(blocking=False):
        return
    try:
        events = SERIAL.pop_events()
        active = fetchone(
            "SELECT id FROM sessions WHERE status='em_andamento' ORDER BY id DESC LIMIT 1"
        )
        for event in events:
            if event.startswith(("DELETE_OK|", "DELETE_FAIL|", "ENROLL_OK|", "ENROLL_FAIL|")):
                with SERIAL.condition:
                    SERIAL.events.append(event)
                continue
            if event.startswith("DISPLAY|LCD_OK|"):
                RUNTIME["lcd_ready"] = True
                RUNTIME["lcd_address"] = event.rsplit("|", 1)[1]
            elif event == "DISPLAY|LCD_ERRO":
                RUNTIME["lcd_ready"] = False
                RUNTIME["lcd_address"] = None
                push_notice("warning", "LCD I2C sem resposta. Confira o barramento A4/A5 e o endereco do modulo.")
            elif event.startswith("READY|LEITOR_OK|CAPACITY|"):
                RUNTIME["sensor_ready"] = True
                try:
                    RUNTIME["sensor_capacity"] = max(
                        1, min(MAX_SENSOR_ID, int(event.rsplit("|", 1)[1]))
                    )
                except (ValueError, IndexError):
                    push_notice("warning", "O leitor respondeu, mas informou capacidade inválida.")
            elif event == "READY|LEITOR_ERRO":
                RUNTIME["sensor_ready"] = False
                push_notice("error", "Arduino conectado, mas o sensor biométrico não foi reconhecido.")
                lcd_feedback("ERROR", "Leitor offline")
            elif event.startswith("WARNING|"):
                warning = event.split("|", 1)[1]
                push_notice("warning", warning)
            elif event.startswith("MATCH|"):
                if not active:
                    lcd_feedback("WARN", "Nenhuma aula ativa")
                    continue
                try:
                    sensor_id = int(event.split("|", 1)[1])
                    ok, message = register_attendance(int(active["id"]), sensor_id)
                    push_notice("success" if ok else "warning", message)
                    short_name = message.split(":", 1)[0].strip()
                    if ok:
                        lcd_feedback("OK", short_name)
                    else:
                        feedback_text = "Ja registrado" if "já registrada" in message or "segunda leitura" in message else "Turma/registro"
                        lcd_feedback("WARN", feedback_text)
                except (ValueError, RuntimeError, sqlite3.Error) as exc:
                    push_notice("error", f"Falha ao registrar leitura: {exc}")
                    lcd_feedback("ERROR", "Falha no registro")
            elif event == "NO_MATCH":
                push_notice("warning", "Digital não reconhecida. Posicione o dedo novamente.")
                lcd_feedback("WARN", "Digital nao consta")
            elif event.startswith("ERROR|"):
                detail = event.split("|", 1)[1] if "|" in event else "Falha no equipamento"
                push_notice("error", detail)
                lcd_feedback("ERROR", detail[:16])
            # Respostas de protocolo (PONG, STATUS_OK, LISTENING, LCD_OK e FEEDBACK_OK) não alteram o banco.
    finally:
        SERIAL.command_lock.release()

def auto_finalize_sessions() -> None:
    open_sessions = fetchall("SELECT id,started_at FROM sessions WHERE status IN ('em_andamento','em_pausa')")
    now = local_now()
    for item in open_sessions:
        started = datetime.fromisoformat(item["started_at"])
        if now >= started + timedelta(minutes=CLASS_DURATION_MINUTES):
            finalize_session(int(item["id"]))
            push_notice("info", f"A aula {item['id']} completou 50 minutos e foi arquivada automaticamente.")


def create_session(class_id: int, teacher_id: int, subject: str, scheduled: datetime) -> int:
    rainy = weather_is_rainy()
    with get_db() as conn:
        open_session = conn.execute(
            "SELECT id FROM sessions WHERE status IN ('em_andamento','em_pausa') LIMIT 1"
        ).fetchone()
        if open_session:
            raise ValueError("Já existe uma chamada em andamento. Finalize ou encerre a aula aberta antes de iniciar outra.")
        cur = conn.execute(
            """INSERT INTO sessions(class_id,teacher_id,subject,scheduled_start,started_at,status,rainy,created_at)
               VALUES(?,?,?,?,?,'em_andamento',?,?)""",
            (class_id, teacher_id, subject, scheduled.isoformat(timespec="seconds"), now_iso(),
             int(rainy is True), now_iso()),
        )
        session_id = int(cur.lastrowid)

    if SERIAL.connected:
        ok, detail = set_device_mode("active")
        if not ok:
            push_notice("warning", f"A aula começou, mas a leitura biométrica não foi habilitada: {detail}")
    return session_id

def login_user(user_id: int) -> None:
    user = fetchone("SELECT * FROM users WHERE id=? AND enabled=1", (user_id,))
    if not user:
        raise ValueError("Conta desativada ou não encontrada.")
    st.session_state["user_id"] = int(user["id"])
    st.session_state["role"] = user["role"]
    st.session_state["display_name"] = user["display_name"]
    st.session_state["must_change_password"] = bool(user["must_change_password"])


def get_actor():
    uid = st.session_state.get("user_id")
    return fetchone("SELECT * FROM users WHERE id=? AND enabled=1", (uid,)) if uid else None


def teacher_record(user_id: int):
    return fetchone("SELECT * FROM teachers WHERE user_id=? AND active=1", (user_id,))


def teacher_classes(teacher_id: int):
    return fetchall("""
        SELECT DISTINCT c.* FROM classes c JOIN teacher_assignments a ON a.class_id=c.id
        WHERE a.teacher_id=? ORDER BY c.course,c.class_name
    """, (teacher_id,))


def teacher_students(teacher_id: int):
    return fetchall("""
        SELECT DISTINCT s.*,c.class_name,c.course FROM students s
        JOIN classes c ON c.id=s.class_id JOIN teacher_assignments a ON a.class_id=c.id
        WHERE a.teacher_id=? AND s.active=1 ORDER BY s.full_name
    """, (teacher_id,))


def student_teachers(student_id: int):
    return fetchall("""
        SELECT DISTINCT t.id teacher_id,t.full_name,u.id user_id FROM teachers t
        JOIN users u ON u.id=t.user_id JOIN teacher_assignments a ON a.teacher_id=t.id
        JOIN students s ON s.class_id=a.class_id WHERE s.id=? AND t.active=1 ORDER BY t.full_name
    """, (student_id,))


def get_student(user_id: int):
    return fetchone("SELECT * FROM students WHERE user_id=? AND active=1", (user_id,))


def get_teacher(user_id: int):
    return teacher_record(user_id)


def current_semester_range() -> tuple[str, str]:
    today = local_now().date()
    if today.month <= 6:
        return date(today.year, 1, 1).isoformat(), date(today.year, 6, 30).isoformat()
    return date(today.year, 7, 1).isoformat(), date(today.year, 12, 31).isoformat()


def export_session_excel(session_id: int) -> bytes:
    rows = fetchall("""
        SELECT s.rm AS RM,s.full_name AS Aluno,a.status AS Situacao,
               a.recognized_at AS Horario,a.late_minutes AS Atraso_minutos,
               CASE WHEN a.early=1 THEN 'Sim' ELSE 'Não' END AS Chegou_antes,
               c.course AS Curso,c.class_name AS Turma,c.room AS Ambiente,
               se.subject AS Materia,se.started_at AS Inicio_aula,se.ended_at AS Fim_aula
        FROM attendance a JOIN students s ON s.id=a.student_id
        JOIN sessions se ON se.id=a.session_id JOIN classes c ON c.id=se.class_id
        WHERE se.id=? ORDER BY s.full_name
    """, (session_id,))
    df = pd.DataFrame([dict(row) for row in rows])
    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="Chamada")
        sheet = writer.sheets["Chamada"]
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for column_cells in sheet.columns:
            max_length = max(len(str(cell.value or "")) for cell in column_cells)
            sheet.column_dimensions[column_cells[0].column_letter].width = min(max(max_length + 2, 12), 36)
    return output.getvalue()


def create_demo_data(student_count: int, teacher_count: int) -> tuple[int, int]:
    names = ["Ana Souza", "Bruno Lima", "Carla Santos", "Daniel Oliveira", "Eduarda Costa", "Felipe Almeida",
             "Giovana Martins", "Heitor Pereira", "Isabela Rocha", "João Ferreira", "Kamila Ribeiro",
             "Lucas Gomes", "Mariana Dias", "Nicolas Carvalho", "Olivia Nunes", "Pedro Barros",
             "Rafaela Teixeira", "Samuel Moreira", "Talita Mendes", "Vinicius Cardoso"]
    subjects = ["Matemática", "Língua Portuguesa", "Programação", "Eletrônica", "Gestão", "Química"]
    classes = fetchall("SELECT id FROM classes ORDER BY id")
    if not classes:
        with get_db() as conn:
            cur = conn.execute("INSERT INTO classes(course,year_module,class_name,room,shift,created_at) VALUES(?,?,?,?,?,?)",
                               ("Desenvolvimento de Sistemas", "1º módulo", "1º DS - Teste", "Laboratório de informática", "Noite", now_iso()))
            classes = [ {"id": cur.lastrowid} ]
    created_teachers = 0
    created_students = 0
    for i in range(teacher_count):
        username = f"prof_teste_{int(time.time())}_{i}"
        try:
            uid = create_user(username, "Teste@12345", "professor", f"Professor de Teste {i+1}")
            with get_db() as conn:
                cur = conn.execute("INSERT INTO teachers(user_id,full_name,created_at) VALUES(?,?,?)",
                                   (uid, f"Professor de Teste {i+1}", now_iso()))
                tid = int(cur.lastrowid)
                for class_row in classes:
                    conn.execute("INSERT OR IGNORE INTO teacher_assignments(teacher_id,class_id,subject) VALUES(?,?,?)",
                                 (tid, int(class_row["id"]), subjects[i % len(subjects)]))
            created_teachers += 1
        except sqlite3.IntegrityError:
            continue
    for i in range(student_count):
        rm = str(900000 + i)
        username = rm
        try:
            uid = create_user(username, "Aluno@12345", "aluno", f"Aluno de Teste {names[i % len(names)]}")
            with get_db() as conn:
                conn.execute("""INSERT INTO students(user_id,rm,full_name,email,age,year_module,course,class_id,room,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""", (uid, rm, f"{names[i % len(names)]} (Teste {i+1})", None, 16,
                    "1º módulo", "Desenvolvimento de Sistemas", int(classes[0]["id"]), "Laboratório de informática", now_iso()))
            created_students += 1
        except sqlite3.IntegrityError:
            continue
    return created_students, created_teachers


def seed_demo_data() -> None:
    """Cria uma base demonstrativa uma única vez, sem duplicar cadastros existentes."""
    teacher_user = fetchone("SELECT id FROM users WHERE username='prof.andre'")
    if teacher_user:
        return
    now = local_now()
    with get_db() as conn:
        # Duas turmas demonstrativas para testar filtros e relatórios.
        class_ids = []
        for course, class_name, room, shift in [
            ("Desenvolvimento de Sistemas", "1º DS - Teste", "Laboratório de informática", "Noite"),
            ("Administração", "1º ADM - Teste", "Sala 12", "Manhã"),
        ]:
            row = conn.execute("SELECT id FROM classes WHERE course=? AND class_name=? AND room=? AND shift=?",
                               (course, class_name, room, shift)).fetchone()
            if row:
                class_ids.append(int(row["id"]))
            else:
                cur = conn.execute("INSERT INTO classes(course,year_module,class_name,room,shift,created_at) VALUES(?,?,?,?,?,?)",
                                   (course, "1º módulo", class_name, room, shift, now_iso()))
                class_ids.append(int(cur.lastrowid))
        uid = conn.execute("INSERT INTO users(username,password_hash,role,display_name,created_at) VALUES(?,?,?,?,?)",
                           ("prof.andre", hash_password("Professor@123"), "professor", "André Professor (Demonstração)", now_iso())).lastrowid
        tid = conn.execute("INSERT INTO teachers(user_id,full_name,access_without_bio,created_at) VALUES(?,?,1,?)",
                           (uid, "André Professor (Demonstração)", now_iso())).lastrowid
        conn.execute("INSERT INTO teacher_assignments(teacher_id,class_id,subject) VALUES(?,?,?)", (tid, class_ids[0], "Programação"))
        conn.execute("INSERT INTO teacher_assignments(teacher_id,class_id,subject) VALUES(?,?,?)", (tid, class_ids[1], "Gestão"))
        names = ["Ana Souza", "Bruno Lima", "Carla Santos", "Daniel Oliveira", "Eduarda Costa", "Felipe Almeida",
                 "Giovana Martins", "Heitor Pereira", "Isabela Rocha", "João Ferreira", "Kamila Ribeiro", "Lucas Gomes"]
        student_ids = []
        for i, name in enumerate(names):
            rm = str(2026001 + i)
            existing = conn.execute("SELECT id FROM students WHERE rm=?", (rm,)).fetchone()
            if existing:
                student_ids.append((int(existing["id"]), class_ids[0]))
                continue
            suid = conn.execute("INSERT INTO users(username,password_hash,role,display_name,created_at) VALUES(?,?,?,?,?)",
                                (rm, hash_password("Aluno@12345"), "aluno", name, now_iso())).lastrowid
            class_id = class_ids[0] if i < 8 else class_ids[1]
            sid = conn.execute("""INSERT INTO students(user_id,rm,full_name,age,year_module,course,class_id,room,created_at)
                VALUES(?,?,?,?,?,?,?,?,?)""", (suid, rm, name, 16 + (i % 3), "1º módulo",
                "Desenvolvimento de Sistemas" if i < 8 else "Administração", class_id,
                "Laboratório de informática" if i < 8 else "Sala 12", now_iso())).lastrowid
            student_ids.append((int(sid), class_id))
        # Histórico de demonstração para popular o ranking sem simular leituras biométricas.
        for class_id, subject in [(class_ids[0], "Programação"), (class_ids[1], "Gestão")]:
            for day_offset in range(1, 6):
                started = (now - timedelta(days=day_offset)).replace(hour=19 if class_id == class_ids[0] else 8, minute=0, second=0, microsecond=0)
                session_id = conn.execute("""INSERT INTO sessions(class_id,teacher_id,subject,scheduled_start,started_at,ended_at,status,rainy,archived,created_at)
                    VALUES(?,?,?,?,?,?, 'finalizada',0,1,?)""", (class_id, tid, subject, started.isoformat(), started.isoformat(),
                    (started + timedelta(minutes=50)).isoformat(), now_iso())).lastrowid
                for sid, sid_class in student_ids:
                    if sid_class != class_id:
                        continue
                    idx = next((i for i, pair in enumerate(student_ids) if pair[0] == sid), 0)
                    present = ((idx + day_offset) % 7 != 0)
                    status = "PRESENTE" if present else "FALTA"
                    points = (10 + (5 if idx % 3 == 0 else 0)) if present else 0
                    recognized = (started + timedelta(minutes=idx % 12)).isoformat() if present else None
                    conn.execute("INSERT INTO attendance(session_id,student_id,status,recognized_at,late_minutes,early,points_awarded) VALUES(?,?,?,?,0,?,?)",
                                 (session_id, sid, status, recognized, int(present and idx % 3 == 0), points))
                    if present:
                        conn.execute("UPDATE students SET points=points+? WHERE id=?", (points, sid))
    audit(int(uid), "BASE_DEMONSTRACAO_CRIADA", "Cadastros demonstrativos iniciais.")


def seed_ranking_demo() -> None:
    """Cria pontuações ilustrativas em tabela separada, sem alterar presença real."""
    samples = [
        ("Desenvolvimento de Sistemas", "1º DS - Teste", "Noite", "Laboratório de informática", 3480, 32, 96.5, 14),
        ("Administração", "1º ADM - Teste", "Manhã", "Sala 12", 3260, 30, 94.2, 12),
        ("Automação Industrial", "2º AI - Demonstração", "Noite", "Laboratório técnico", 3015, 28, 91.8, 11),
        ("Mecatrônica", "2º MEC - Demonstração", "Tarde", "Oficina técnica", 2780, 27, 89.4, 10),
        ("Marketing", "1º MKT - Demonstração", "Noite", "Sala 08", 2540, 26, 87.1, 9),
        ("Eletrônica", "3º ELO - Demonstração", "Manhã", "Laboratório de eletrônica", 2310, 25, 84.6, 8),
        ("Logística", "2º LOG - Demonstração", "Tarde", "Sala 15", 2085, 24, 82.3, 7),
        ("Química", "1º QUI - Demonstração", "Noite", "Laboratório de química", 1870, 23, 80.5, 6),
    ]
    with get_db() as conn:
        count = conn.execute("SELECT COUNT(*) n FROM ranking_demo_scores").fetchone()["n"]
        if count:
            return
        for course, class_name, shift, room, points, participants, rate, streak in samples:
            class_row = conn.execute("SELECT id FROM classes WHERE course=? AND class_name=? AND shift=? LIMIT 1",
                                     (course, class_name, shift)).fetchone()
            conn.execute("""INSERT OR IGNORE INTO ranking_demo_scores
                (class_id,course,class_name,shift,room,points,participants,attendance_rate,consistency_days)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (int(class_row["id"]) if class_row else None, course, class_name, shift, room,
                 points, participants, rate, streak))

# ---------------------------------------------------------------------------
# Interface visual
# ---------------------------------------------------------------------------





def initials(name: str) -> str:
    parts = [p for p in name.split() if p]
    return "".join(p[0] for p in parts[:2]).upper() or "ET"


def render_footer() -> None:
    st.markdown(f'<div class="school-footer">Escola Técnica Estadual Lauro Gomes (Etec Lauro Gomes) · {SCHOOL_PHONE} · <a href="{SCHOOL_SITE}" target="_blank">site oficial</a></div>', unsafe_allow_html=True)


def render_header(actor) -> None:
    display = html.escape(str(actor["display_name"]))
    role_map = {"admin": "Administrador (Secretaria)", "secretaria": "Secretaria", "professor": "Professor", "aluno": "Aluno"}
    label = html.escape(role_map.get(actor["role"], actor["role"]))
    photo_data = actor["photo"] if "photo" in actor.keys() else None
    if not photo_data and actor["role"] == "aluno":
        row = fetchone("SELECT photo FROM students WHERE user_id=?", (actor["id"],))
        photo_data = row["photo"] if row else None
    elif not photo_data and actor["role"] == "professor":
        row = fetchone("SELECT photo FROM teachers WHERE user_id=?", (actor["id"],))
        photo_data = row["photo"] if row else None
    if photo_data:
        raw = bytes(photo_data)
        mime = "image/png" if raw.startswith(b"\x89PNG\r\n\x1a\n") else "image/jpeg"
        avatar_html = f'<img src="data:{mime};base64,{base64.b64encode(raw).decode("ascii")}" style="width:38px;height:38px;border-radius:50%;object-fit:cover;vertical-align:middle;border:2px solid rgba(255,255,255,.7)" />'
    else:
        avatar_html = f'<span class="avatar">{html.escape(initials(str(actor["display_name"])))}</span>'
    st.markdown(f"""
      <div class="brandbar"><div><div class="school">{SCHOOL_NAME}</div><div class="sub">Chamada biométrica</div></div>
      <div class="who">{avatar_html}&nbsp; <b>{display}</b><br><span style="font-size:11px;color:#d4e7dd">{label}</span></div></div>
    """, unsafe_allow_html=True)
    c1, c2 = st.columns([7, 1])
    with c2:
        if st.button("Sair", use_container_width=True, key="logout_btn"):
            for key in ["user_id", "role", "display_name", "must_change_password", "active_session_id", "main_nav"]:
                st.session_state.pop(key, None)
            st.rerun()

def show_serial_connection() -> None:
    if SERIAL.connected:
        c1, c2 = st.columns([5, 1])
        with c1:
            sensor_state = RUNTIME.get("sensor_ready")
            lcd_state = RUNTIME.get("lcd_ready")
            if sensor_state is True and lcd_state is True:
                st.caption(f"🟢 Arduino, leitor e LCD 16x2 prontos · {SERIAL.port} · I2C {RUNTIME.get('lcd_address')}")
            elif sensor_state is False:
                st.caption(f"🟠 Arduino conectado em {SERIAL.port}, mas o leitor biométrico está offline")
            elif lcd_state is False:
                st.caption(f"🟠 Arduino e leitor conectados em {SERIAL.port}, mas o LCD não responde")
            else:
                st.caption(f"🔵 Arduino conectado em {SERIAL.port} · verificando leitor e LCD")
        with c2:
            if st.button("Desconectar", key="serial_disconnect", use_container_width=True):
                SERIAL.disconnect()
                RUNTIME["sensor_ready"] = None
                RUNTIME["lcd_ready"] = None
                RUNTIME["lcd_address"] = None
                st.rerun()
    else:
        ports = [p.device for p in list_ports.comports()]
        c1, c2 = st.columns([3, 1])
        with c1:
            port = st.selectbox("Porta do leitor", ports if ports else ["Nenhuma porta encontrada"], key="serial_port_select")
        with c2:
            st.write("")
            st.write("")
            if st.button("Conectar", type="primary", use_container_width=True, disabled=(not ports), key="serial_connect"):
                try:
                    SERIAL.connect(port)
                    sync_arduino_state()
                    st.success(f"Equipamento conectado na porta {port}.")
                    st.rerun()
                except (serial.SerialException, OSError, RuntimeError) as exc:
                    st.error(f"Não foi possível conectar: {exc}")



def render_login() -> None:
    if not SERIAL.connected:
        with st.container(border=True):
            st.markdown("**Conectar equipamento de chamada**")
            st.caption("Conecte o Arduino para habilitar a identificação biométrica dos professores e a chamada dos alunos.")
            ports = [p.device for p in list_ports.comports()]
            c_port, c_button = st.columns([4, 1])
            with c_port:
                selected_port = st.selectbox("Porta USB do Arduino", ports if ports else ["Nenhuma porta encontrada"], key="login_serial_port")
            with c_button:
                st.write("")
                st.write("")
                if st.button("Conectar", type="primary", use_container_width=True, disabled=not ports, key="login_serial_connect"):
                    try:
                        SERIAL.connect(selected_port)
                        sync_arduino_state()
                        st.success("Arduino conectado e respondendo.")
                        st.rerun()
                    except (serial.SerialException, OSError, RuntimeError) as exc:
                        st.error(f"Falha ao conectar: {exc}")
    st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
    left, right = st.columns([1.05, 1], gap="large")
    with left:
        st.markdown(f'''
          <div class="hero"><div><div class="pill">Identificação simples e rápida</div>
          <h1>Chamada por digital,<br>em segundos.</h1>
          <p>Presença organizada, acompanhamento de frequência e conquistas para valorizar a jornada de cada estudante.</p>
          <span class="pill">Leitor de digital</span><span class="pill">Acompanhamento de presença</span><span class="pill">Conquistas e ranking</span></div>
          <div><b>{SCHOOL_NAME}</b><div style="font-size:12px;color:#d4e7dd;margin-top:4px">São Bernardo do Campo · São Paulo</div></div></div>
        ''', unsafe_allow_html=True)
    with right:
        st.markdown("<div class='section-kicker'>Área de acesso</div>", unsafe_allow_html=True)
        st.title("Bem-vindo ao sistema")
        st.caption("Entre com seu perfil para continuar.")
        tab_login, tab_student = st.tabs(["Entrar", "Acesso do aluno"])
        with tab_login:
            st.subheader("Entrar no sistema")
            login_type = st.radio("Como deseja entrar?", ["Professor", "Secretaria / gestão"], horizontal=True, key="login_type")
            if login_type == "Professor":
                with st.form("teacher_login_form"):
                    name = st.text_input("Login do professor", key="teacher_login_name", placeholder="Ex.: prof.andre")
                    scan = st.form_submit_button("Ler minha digital", type="primary", use_container_width=True)
                if scan:
                    st.session_state.pop("teacher_auth_failed", None)
                    teacher = fetchone("SELECT t.*,u.id user_id,u.display_name,u.username FROM teachers t JOIN users u ON u.id=t.user_id WHERE lower(u.username)=lower(?) AND t.active=1 AND u.enabled=1", (name.strip(),))
                    if not teacher:
                        st.error("Não encontramos esse professor. Confira o nome com a Secretaria.")
                    elif teacher["access_without_bio"]:
                        login_user(int(teacher["user_id"]))
                        st.rerun()
                    elif not SERIAL.connected:
                        st.session_state["teacher_auth_failed"] = name.strip()
                        st.warning("O leitor está desconectado. Conecte o equipamento ou peça liberação à Secretaria.")
                    else:
                        with st.spinner("Aproxime sua digital do leitor..."):
                            sensor_id, message = serial_scan()
                        if sensor_id is not None and teacher["sensor_id"] == sensor_id:
                            lcd_feedback("OK", "Acesso liberado")
                            login_user(int(teacher["user_id"]))
                            st.rerun()
                        else:
                            if sensor_id is not None:
                                lcd_feedback("WARN", "Digital nao confere")
                            st.session_state["teacher_auth_failed"] = name.strip()
                            st.error(message if sensor_id is None else "A digital lida não corresponde ao professor informado.")
                failed_name = st.session_state.get("teacher_auth_failed", "")
                if failed_name:
                    st.info("A leitura não funcionou? Você pode solicitar uma liberação temporária à Secretaria.")
                    if st.button("Pedir liberação para a Secretaria", key="teacher_access_request", use_container_width=True):
                        teacher = fetchone("SELECT t.id FROM teachers t JOIN users u ON u.id=t.user_id WHERE lower(u.username)=lower(?) AND t.active=1", (failed_name,))
                        if teacher:
                            with get_db() as conn:
                                pending = conn.execute("SELECT id FROM access_requests WHERE teacher_id=? AND status='PENDENTE'", (teacher["id"],)).fetchone()
                                if not pending:
                                    conn.execute("INSERT INTO access_requests(teacher_id,requested_at) VALUES(?,?)", (teacher["id"], now_iso()))
                            st.success("Solicitação enviada. A Secretaria poderá liberar seu acesso pelo mesmo campo de entrada.")
                        else:
                            st.error("Professor não encontrado.")
            else:
                with st.form("staff_login_form"):
                    username = st.text_input("Login")
                    password = st.text_input("Senha", type="password")
                    submit = st.form_submit_button("Entrar", type="primary", use_container_width=True)
                if submit:
                    user = fetchone("SELECT * FROM users WHERE username=? AND role IN ('admin','secretaria') AND enabled=1", (username.strip(),))
                    if user and verify_password(password, user["password_hash"]):
                        login_user(int(user["id"]))
                        st.rerun()
                    else:
                        st.error("Login ou senha inválidos.")
                with st.expander("Credenciais de demonstração"):
                    st.caption("Professor: prof.andre (acesso demonstrativo liberado sem digital). Alunos: RM 2026001 a 2026012 · senha: Aluno@12345. Gestão inicial: admin / Admin@123 e secretaria / Secretaria@123; a troca de senha é obrigatória no primeiro acesso.")
                with st.expander("Primeiro acesso à gestão"):
                    st.caption("Administrador inicial: admin / Admin@123. Secretaria inicial: secretaria / Secretaria@123. A troca de senha será obrigatória no primeiro acesso.")
        with tab_student:
            st.subheader("Acesso do aluno")
            with st.form("student_login_form"):
                rm = st.text_input("RM", max_chars=6, help="Digite apenas os números da sua matrícula.")
                password = st.text_input("Senha", type="password", key="student_password")
                submit = st.form_submit_button("Acessar meu painel", type="primary", use_container_width=True)
            if submit:
                if not re.fullmatch(r"\d{1,6}", rm.strip()):
                    st.error("O RM deve conter apenas números e ter até 6 dígitos.")
                else:
                    user = fetchone("SELECT u.* FROM users u JOIN students s ON s.user_id=u.id WHERE s.rm=? AND u.role='aluno' AND u.enabled=1", (rm.strip(),))
                    if user and verify_password(password, user["password_hash"]):
                        login_user(int(user["id"]))
                        st.rerun()
                    else:
                        st.error("RM ou senha inválidos.")
    render_footer()


def force_password_change(actor) -> None:
    st.warning("Por segurança, altere a senha inicial antes de usar o sistema.")
    with st.form("mandatory_password_change"):
        current = st.text_input("Senha atual", type="password")
        new1 = st.text_input("Nova senha (mínimo de 8 caracteres)", type="password")
        new2 = st.text_input("Repita a nova senha", type="password")
        submit = st.form_submit_button("Salvar nova senha", type="primary")
    if submit:
        if not verify_password(current, actor["password_hash"]):
            st.error("Senha atual incorreta.")
        elif new1 != new2:
            st.error("As novas senhas não conferem.")
        else:
            try:
                with get_db() as conn:
                    conn.execute("UPDATE users SET password_hash=?,must_change_password=0 WHERE id=?",
                                 (hash_password(new1), actor["id"]))
                st.session_state["must_change_password"] = False
                audit(int(actor["id"]), "ALTERACAO_SENHA", "Senha inicial alterada.")
                st.success("Senha alterada. Entre novamente para continuar.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))


def jump_to_management(tab_name: str) -> None:
    """Abre a área de gestão e coloca a seção solicitada como primeira aba."""
    st.session_state["management_jump"] = tab_name
    st.session_state["main_nav"] = "Gestão da escola"
    # O menu lateral usa uma chave própria do st.radio. Atualizar somente
    # main_nav não altera o valor do widget e faz parecer que o atalho falhou.
    st.session_state["main_nav_display"] = "▦   Gestão da escola"


def page_dashboard_admin(actor=None) -> None:
    actor = actor or get_actor()
    if actor is not None:
        render_profile_hero(actor, get_actor_photo(actor), "Painel de gestão")

    st.title("Visão geral")
    st.subheader("Equipamento de chamada")
    show_serial_connection()

    counts = {
        "Alunos": fetchone("SELECT COUNT(*) n FROM students WHERE active=1")["n"],
        "Professores": fetchone("SELECT COUNT(*) n FROM teachers WHERE active=1")["n"],
        "Turmas": fetchone("SELECT COUNT(*) n FROM classes")["n"],
        "Aulas arquivadas": fetchone("SELECT COUNT(*) n FROM sessions WHERE status='finalizada'")["n"],
    }
    cols = st.columns(4)
    for col, (label, value) in zip(cols, counts.items()):
        with col:
            st.markdown(
                f'<div class="metric"><div class="label">{label}</div><div class="value">{value}</div></div>',
                unsafe_allow_html=True,
            )

    st.write("")
    st.subheader("Atalhos de gestão")
    c1, c2, c3 = st.columns(3)
    shortcuts = [
        (c1, "🎓 Cadastrar aluno", "Crie cadastros, vincule turmas e registre digitais.", "Cadastrar aluno"),
        (c2, "🏫 Turmas e salas", "Organize cursos, salas, turnos e atribuições.", "Turmas e salas"),
        (c3, "🔐 Solicitações", "Revise pedidos de acesso e liberações docentes.", "Solicitações de acesso"),
    ]
    for col, title, desc, target in shortcuts:
        with col:
            with st.container(border=True):
                st.markdown(f"**{title}**")
                st.caption(desc)
                st.button(
                    "Abrir seção  →",
                    key=f"shortcut_{target}",
                    use_container_width=True,
                    on_click=jump_to_management,
                    args=(target,),
                )


def next_sensor_id() -> Optional[int]:
    ids = [r["sensor_id"] for r in fetchall("SELECT sensor_id FROM students WHERE sensor_id IS NOT NULL")]
    ids += [r["sensor_id"] for r in fetchall("SELECT sensor_id FROM teachers WHERE sensor_id IS NOT NULL")]
    used = set(int(x) for x in ids)
    capacity = int(RUNTIME.get("sensor_capacity", MAX_SENSOR_ID))
    for candidate in range(1, min(MAX_SENSOR_ID, capacity) + 1):
        if candidate not in used:
            return candidate
    return None


def management_page(role: str, actor) -> None:
    st.title("Gestão da escola")
    st.caption("Cadastros, organização das turmas e acompanhamento dos acessos.")
    st.subheader("Leitor de digital e visor")
    show_serial_connection()
    tabs = ["Cadastrar aluno", "Turmas e salas", "Solicitações de acesso", "Consultar bancos"]
    if role == "admin":
        tabs += ["Cadastrar professor", "Testes em massa", "Privacidade e dados"]
    jump = st.session_state.pop("management_jump", None)
    if jump in tabs:
        tabs.remove(jump)
        tabs.insert(0, jump)
    selected_tabs = st.tabs(tabs)
    tab_map = dict(zip(tabs, selected_tabs))

    with tab_map["Cadastrar aluno"]:
        st.subheader("Novo aluno")
        classes = fetchall("SELECT * FROM classes ORDER BY course,class_name")
        class_labels = {f"{c['course']} · {c['class_name']} · {c['shift']} · {c['room']}": int(c["id"]) for c in classes}
        if not class_labels:
            st.warning("Cadastre primeiro uma turma na aba ‘Turmas e salas’.")
        with st.form("student_create_form"):
            col1, col2 = st.columns(2)
            with col1:
                full_name = st.text_input("Nome completo*")
                email = st.text_input("E-mail")
                age = st.number_input("Idade", min_value=10, max_value=100, value=16)
                rm = st.text_input("RM (somente números, até 6 dígitos)*", max_chars=6)
                phone = st.text_input("Telefone")
            with col2:
                year_module = st.text_input("Ano / módulo*", placeholder="Ex.: 1º módulo")
                course = st.selectbox("Curso*", COURSES)
                class_label = st.selectbox("Turma / sala*", list(class_labels) if class_labels else ["Cadastre uma turma primeiro"])
                photo = st.file_uploader("Foto (opcional)", type=["png", "jpg", "jpeg"], key="student_photo_upload")
                student_password = st.text_input("Senha inicial do aluno*", type="password")
            submit = st.form_submit_button("Cadastrar aluno", type="primary", disabled=not class_labels)
        if submit:
            if not full_name.strip() or not re.fullmatch(r"\d{1,6}", rm.strip()) or not year_module.strip():
                st.error("Preencha nome, RM numérico de até 6 dígitos e ano/módulo.")
            else:
                try:
                    uid = create_user(rm.strip(), student_password, "aluno", full_name.strip())
                    photo_bytes = photo.getvalue() if photo else None
                    class_id = class_labels[class_label]
                    room_row = fetchone("SELECT room FROM classes WHERE id=?", (class_id,))
                    with get_db() as conn:
                        conn.execute("""INSERT INTO students(user_id,rm,full_name,email,age,phone,year_module,course,class_id,room,photo,created_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", (uid, rm.strip(), full_name.strip(), email.strip(), int(age), phone.strip(),
                            year_module.strip(), course, class_id, room_row["room"], photo_bytes, now_iso()))
                    audit(int(actor["id"]), "ALUNO_CADASTRADO", "Novo cadastro de aluno.")
                    st.success(f"Aluno cadastrado. Login: {rm.strip()}. A senha inicial foi definida no formulário.")
                except (ValueError, sqlite3.IntegrityError) as exc:
                    st.error(f"Não foi possível cadastrar: {exc}")
        st.divider()
        st.subheader("Vincular digital a um aluno")
        unlinked = fetchall("SELECT id,rm,full_name FROM students WHERE sensor_id IS NULL AND active=1 ORDER BY full_name")
        if unlinked:
            labels = {f"{r['full_name']} · RM {r['rm']}": int(r["id"]) for r in unlinked}
            selected = st.selectbox("Aluno", list(labels), key="student_enroll_select")
            if st.button("Cadastrar digital no leitor", type="primary", key="student_enroll_btn"):
                sensor_id = next_sensor_id()
                if sensor_id is None:
                    st.error("A memória disponível para digitais atingiu o limite definido pelo sistema.")
                elif not SERIAL.connected:
                    st.error("Conecte o leitor antes de cadastrar a digital.")
                else:
                    st.info("Siga as instruções no visor. O aluno deverá posicionar o mesmo dedo duas vezes.")
                    with st.spinner("Aguardando as duas leituras..."):
                        ok, message = serial_enroll(sensor_id)
                    if ok:
                        with get_db() as conn:
                            conn.execute("UPDATE students SET sensor_id=? WHERE id=?", (sensor_id, labels[selected]))
                        st.success(message)
                    else:
                        st.error(message)
        else:
            st.caption("Todos os alunos ativos já possuem digital vinculada ou ainda não há alunos cadastrados.")

    with tab_map["Turmas e salas"]:
        st.subheader("Cadastrar turma, horário e ambiente")
        with st.form("class_create_form"):
            c1, c2 = st.columns(2)
            with c1:
                class_course = st.selectbox("Curso", COURSES, key="class_course")
                class_year = st.text_input("Ano / módulo", placeholder="Ex.: 2º módulo")
                class_name = st.text_input("Identificação da turma", placeholder="Ex.: 2º DS - Noite")
            with c2:
                room_choice = st.selectbox("Ambiente", ROOM_PRESETS)
                room_custom = st.text_input("Número / identificação complementar", placeholder="Ex.: Sala 12")
                shift = st.selectbox("Período", ["Manhã", "Tarde", "Noite", "Integral", "EAD"])
            class_submit = st.form_submit_button("Salvar turma", type="primary")
        if class_submit:
            if not class_year.strip() or not class_name.strip():
                st.error("Informe o ano/módulo e a identificação da turma.")
            else:
                room = f"{room_choice} — {room_custom.strip()}" if room_custom.strip() else room_choice
                try:
                    with get_db() as conn:
                        conn.execute("INSERT INTO classes(course,year_module,class_name,room,shift,created_at) VALUES(?,?,?,?,?,?)",
                                     (class_course, class_year.strip(), class_name.strip(), room, shift, now_iso()))
                    audit(int(actor["id"]), "TURMA_CADASTRADA", class_name.strip())
                    st.success("Turma cadastrada.")
                except sqlite3.IntegrityError:
                    st.warning("Essa combinação de curso, turma, ambiente e período já existe.")
        st.caption("Ambientes pré-cadastrados são referências funcionais. A numeração de blocos e salas deve ser confirmada pela escola.")
        data = [dict(r) for r in fetchall("SELECT course AS Curso,year_module AS 'Ano / módulo',class_name AS Turma,room AS Ambiente,shift AS Período FROM classes ORDER BY course,class_name")]
        if data:
            st.dataframe(pd.DataFrame(data), use_container_width=True, hide_index=True)

    with tab_map["Solicitações de acesso"]:
        st.subheader("Pedidos de liberação dos professores")
        requests_rows = fetchall("""
            SELECT ar.id,ar.status,ar.requested_at,t.full_name FROM access_requests ar
            JOIN teachers t ON t.id=ar.teacher_id ORDER BY CASE ar.status WHEN 'PENDENTE' THEN 0 ELSE 1 END,ar.requested_at DESC
        """)
        if not requests_rows:
            st.info("Ainda não há solicitações.")
        for req in requests_rows:
            with st.container(border=True):
                c1, c2, c3 = st.columns([4, 2, 2])
                with c1:
                    st.markdown(f"**{req['full_name']}**")
                    st.caption(f"Pedido em {req['requested_at']}")
                with c2:
                    st.write(req["status"])
                with c3:
                    if req["status"] == "PENDENTE":
                        if st.button("Aprovar", key=f"approve_req_{req['id']}", type="primary"):
                            with get_db() as conn:
                                teacher_id = conn.execute("SELECT teacher_id FROM access_requests WHERE id=?", (req["id"],)).fetchone()["teacher_id"]
                                conn.execute("UPDATE teachers SET access_without_bio=1 WHERE id=?", (teacher_id,))
                                conn.execute("UPDATE access_requests SET status='APROVADA',reviewed_at=?,reviewed_by=? WHERE id=?",
                                             (now_iso(), actor["id"], req["id"]))
                            audit(int(actor["id"]), "LIBERACAO_PROFESSOR", req["full_name"])
                            st.rerun()
                        if st.button("Recusar", key=f"deny_req_{req['id']}"):
                            with get_db() as conn:
                                conn.execute("UPDATE access_requests SET status='RECUSADA',reviewed_at=?,reviewed_by=? WHERE id=?",
                                             (now_iso(), actor["id"], req["id"]))
                            st.rerun()

    with tab_map["Consultar bancos"]:
        st.subheader("Alunos")
        students_rows = fetchall("""
            SELECT s.rm AS RM,s.full_name AS Nome,s.email AS Email,s.phone AS Telefone,s.course AS Curso,
                   c.class_name AS Turma,s.year_module AS Módulo,
                   CASE WHEN s.sensor_id IS NULL THEN 'Não cadastrada' ELSE 'Cadastrada' END AS Digital
            FROM students s LEFT JOIN classes c ON c.id=s.class_id WHERE s.active=1 ORDER BY s.full_name
        """)
        if students_rows:
            st.dataframe(pd.DataFrame([dict(r) for r in students_rows]), use_container_width=True, hide_index=True)
        else:
            st.info("Nenhum aluno cadastrado.")
        st.subheader("Professores")
        teachers_rows = fetchall("""
            SELECT t.full_name AS Nome,u.username AS Login,
                   CASE WHEN t.sensor_id IS NULL THEN 'Não cadastrada' ELSE 'Cadastrada' END AS Digital,
                   CASE WHEN t.access_without_bio=1 THEN 'Liberado sem digital' ELSE 'Digital necessária' END AS Acesso
            FROM teachers t JOIN users u ON u.id=t.user_id WHERE t.active=1 ORDER BY t.full_name
        """)
        if teachers_rows:
            st.dataframe(pd.DataFrame([dict(r) for r in teachers_rows]), use_container_width=True, hide_index=True)
        else:
            st.info("Nenhum professor cadastrado.")

    if role == "admin":
        with tab_map["Cadastrar professor"]:
            st.subheader("Cadastrar professor")
            available_classes = fetchall("SELECT * FROM classes ORDER BY course,class_name")
            class_opts = {f"{c['course']} · {c['class_name']} · {c['shift']}": int(c["id"]) for c in available_classes}
            with st.form("teacher_create_form"):
                c1, c2 = st.columns(2)
                with c1:
                    teacher_name = st.text_input("Nome completo*")
                    teacher_login = st.text_input("Login*")
                    teacher_password = st.text_input("Senha inicial*", type="password")
                with c2:
                    teacher_photo = st.file_uploader("Foto (opcional)", type=["png", "jpg", "jpeg"], key="teacher_photo_upload")
                    assignment_classes = st.multiselect("Turmas / salas que irá lecionar*", list(class_opts))
                    subjects_text = st.text_input("Matérias (separe por ponto e vírgula)*", placeholder="Ex.: Matemática; Física; Projeto")
                create_teacher = st.form_submit_button("Cadastrar professor", type="primary")
            if create_teacher:
                subjects = [x.strip() for x in subjects_text.split(";") if x.strip()]
                if not teacher_name.strip() or not assignment_classes or not subjects:
                    st.error("Preencha nome, pelo menos uma turma e uma matéria.")
                else:
                    try:
                        uid = create_user(teacher_login, teacher_password, "professor", teacher_name.strip())
                        with get_db() as conn:
                            cur = conn.execute("INSERT INTO teachers(user_id,full_name,photo,created_at) VALUES(?,?,?,?)",
                                               (uid, teacher_name.strip(), teacher_photo.getvalue() if teacher_photo else None, now_iso()))
                            tid = int(cur.lastrowid)
                            for class_label in assignment_classes:
                                for subject in subjects:
                                    conn.execute("INSERT INTO teacher_assignments(teacher_id,class_id,subject) VALUES(?,?,?)",
                                                 (tid, class_opts[class_label], subject))
                        audit(int(actor["id"]), "PROFESSOR_CADASTRADO", teacher_login)
                        st.success("Professor cadastrado e vinculado às matérias e turmas selecionadas.")
                    except (ValueError, sqlite3.IntegrityError) as exc:
                        st.error(f"Não foi possível cadastrar: {exc}")
            st.divider()
            no_bio = fetchall("SELECT t.id,t.full_name FROM teachers t WHERE t.sensor_id IS NULL AND t.active=1 ORDER BY t.full_name")
            if no_bio:
                options = {r["full_name"]: int(r["id"]) for r in no_bio}
                chosen = st.selectbox("Professor para cadastrar digital", list(options))
                if st.button("Cadastrar digital do professor", type="primary"):
                    sid = next_sensor_id()
                    if sid is None or not SERIAL.connected:
                        st.error("Conecte o leitor e confira se há espaço para uma nova digital.")
                    else:
                        with st.spinner("Aguardando duas leituras do mesmo dedo..."):
                            ok, message = serial_enroll(sid)
                        if ok:
                            with get_db() as conn:
                                conn.execute("UPDATE teachers SET sensor_id=? WHERE id=?", (sid, options[chosen]))
                            st.success(message)
                        else:
                            st.error(message)

        with tab_map["Testes em massa"]:
            st.subheader("Criar dados de demonstração")
            st.warning("Use somente em ambiente de testes. Os cadastros de demonstração são registros fictícios.")
            c1, c2 = st.columns(2)
            with c1:
                n_students = st.number_input("Quantidade de alunos", min_value=1, max_value=500, value=30)
            with c2:
                n_teachers = st.number_input("Quantidade de professores", min_value=1, max_value=30, value=3)
            if st.button("Gerar dados de teste", type="primary"):
                try:
                    ns, nt = create_demo_data(int(n_students), int(n_teachers))
                    audit(int(actor["id"]), "GERACAO_MASSA", f"{ns} alunos e {nt} professores fictícios.")
                    st.success(f"Criados {ns} alunos e {nt} professores. Senha padrão de teste: Aluno@12345 e Teste@12345.")
                except Exception as exc:
                    st.error(f"Falha ao gerar dados: {exc}")

        with tab_map["Privacidade e dados"]:
            st.subheader("Privacidade e ciclo de vida dos dados")
            st.write("A política configurada neste sistema exclui o cadastro do aluno quando completa três anos da data de cadastro. A exclusão em cascata remove foto, usuário, digitais vinculadas por identificador, chamadas, mensagens e atestados armazenados.")
            cutoff = add_years(local_now().date(), -3).isoformat()
            expired_count = fetchone("SELECT COUNT(*) n FROM students WHERE substr(created_at,1,10)<=?", (cutoff,))["n"]
            st.metric("Cadastros vencidos aguardando limpeza", expired_count)
            if st.button("Executar limpeza agora", type="primary"):
                deleted = cleanup_expired_students()
                flush_sensor_deletions()
                st.success(f"Limpeza concluída. {deleted} cadastro(s) removido(s). As digitais pendentes serão apagadas do leitor quando ele estiver conectado.")
            st.caption("A rotina automática também é executada ao iniciar a aplicação. A política de três anos deve ser validada pela escola com o encarregado de dados, pois documentos acadêmicos e dados biométricos podem ter obrigações legais específicas de conservação.")
            logs = fetchall("SELECT action AS Operação,detail AS Detalhe,created_at AS Data FROM audit_logs ORDER BY id DESC LIMIT 100")
            st.subheader("Registro de operações recentes")
            if logs:
                st.dataframe(pd.DataFrame([dict(r) for r in logs]), use_container_width=True, hide_index=True)
            else:
                st.caption("Nenhuma operação registrada.")


def live_class_page(actor) -> None:
    st.title("Chamada ao vivo")
    teacher = get_teacher(int(actor["id"]))
    if not teacher:
        st.error("Perfil de professor não localizado.")
        return
    show_serial_connection()
    if not SERIAL.connected:
        st.warning("Conecte o leitor de digital para registrar a chamada automaticamente. É possível visualizar e arquivar aulas sem ele.")
    classes = teacher_classes(int(teacher["id"]))
    if not classes:
        st.info("Você ainda não possui turmas vinculadas. Peça à Administração para configurar suas aulas.")
        return
    filter_cols = st.columns(4)
    with filter_cols[0]:
        course_options = sorted({c["course"] for c in classes})
        selected_course = st.selectbox("Curso", course_options, key="live_course_select")
    course_rows = [c for c in classes if c["course"] == selected_course]
    with filter_cols[1]:
        year_options = sorted({c["year_module"] for c in course_rows})
        selected_year = st.selectbox("Ano / módulo", year_options, key="live_year_select")
    year_rows = [c for c in course_rows if c["year_module"] == selected_year]
    with filter_cols[2]:
        room_options = sorted({c["room"] for c in year_rows})
        selected_room = st.selectbox("Sala / ambiente", room_options, key="live_room_select")
    room_rows = [c for c in year_rows if c["room"] == selected_room]
    with filter_cols[3]:
        class_options = {f"{c['class_name']} · {c['shift']}": int(c["id"]) for c in room_rows}
        selected_class = st.selectbox("Turma", list(class_options), key="live_class_select")
    class_id = class_options[selected_class]
    assignments = fetchall("SELECT subject FROM teacher_assignments WHERE teacher_id=? AND class_id=? ORDER BY subject",
                           (teacher["id"], class_id))
    subjects = [a["subject"] for a in assignments]
    if not subjects:
        st.warning("Não há matéria atribuída para esta turma.")
        return
    subject = st.selectbox("Matéria", subjects)
    scheduled_date = st.date_input("Data prevista da aula", value=local_now().date())
    scheduled_time = st.time_input("Horário previsto", value=dtime(7, 0))
    active = fetchone("SELECT * FROM sessions WHERE teacher_id=? AND class_id=? AND status IN ('em_andamento','em_pausa') ORDER BY id DESC LIMIT 1",
                     (teacher["id"], class_id))
    if active:
        session_id = int(active["id"])
        elapsed = max(0, int((local_now() - datetime.fromisoformat(active["started_at"])).total_seconds() // 60))
        state_label = "Em andamento" if active["status"] == "em_andamento" else "Em pausa"
        st.markdown(f"**Estado da aula:** `{state_label}` · início {active['started_at']} · {elapsed}/{CLASS_DURATION_MINUTES} minutos")
        if active["status"] == "em_andamento":
            if st.button("Pausar escuta", key="pause_listening"):
                with get_db() as conn:
                    conn.execute("UPDATE sessions SET status='em_pausa' WHERE id=?", (session_id,))
                if SERIAL.connected:
                    ok, detail = set_device_mode("paused")
                    if not ok:
                        st.warning(f"A aula foi pausada no sistema, mas o Arduino não confirmou: {detail}")
                st.rerun()
        else:
            if st.button("Retomar escuta", type="primary", key="resume_listening"):
                with get_db() as conn:
                    conn.execute("UPDATE sessions SET status='em_andamento' WHERE id=?", (session_id,))
                if SERIAL.connected:
                    ok, detail = set_device_mode("active")
                    if not ok:
                        st.warning(f"A aula foi retomada, mas a leitura biométrica não foi confirmada: {detail}")
                st.rerun()
        roster_count = fetchone("SELECT COUNT(*) n FROM students WHERE class_id=? AND active=1", (class_id,))["n"]
        records = fetchall("SELECT status,COUNT(*) n FROM attendance WHERE session_id=? GROUP BY status", (session_id,))
        grouped = {r["status"]: int(r["n"]) for r in records}
        present_count = grouped.get("PRESENTE", 0)
        late_count = grouped.get("ATRASADO", 0)
        waiting = max(0, roster_count - present_count - late_count - grouped.get("FALTA", 0) - grouped.get("JUSTIFICADA", 0))
        kpis = [("Alunos na turma", roster_count), ("Presentes", present_count), ("Atrasados", late_count), ("Aguardando", waiting)]
        cols = st.columns(4)
        for col, (label, value) in zip(cols, kpis):
            with col:
                st.markdown(f'<div class="metric"><div class="label">{label}</div><div class="value">{value}</div></div>', unsafe_allow_html=True)
        progress = 0 if roster_count == 0 else min(1.0, (present_count + late_count) / roster_count)
        st.write("**Frequência da turma**")
        st.progress(progress, text=f"{round(progress*100)}% registrados")
        roster = fetchall("""
            SELECT s.id,s.rm,s.full_name,s.sensor_id,a.status,a.recognized_at,a.late_minutes
            FROM students s LEFT JOIN attendance a ON a.student_id=s.id AND a.session_id=?
            WHERE s.class_id=? AND s.active=1 ORDER BY s.full_name
        """, (session_id, class_id))
        st.subheader("Lista de chamada")
        for row in roster:
            status = row["status"] or "AGUARDANDO"
            label = {"PRESENTE": "Presente", "ATRASADO": f"Atrasado · {row['late_minutes']} min", "FALTA": "Falta", "JUSTIFICADA": "Falta justificada", "AGUARDANDO": "Aguardando"}.get(status, status)
            with st.container(border=True):
                c1, c2, c3 = st.columns([0.7, 4.5, 2])
                with c1:
                    st.markdown(f'<span class="avatar">{initials(row["full_name"])}</span>', unsafe_allow_html=True)
                with c2:
                    st.markdown(f"**{row['full_name']}**  · RM {row['rm']}")
                    st.caption("Digital vinculada" if row["sensor_id"] else "Digital ainda não cadastrada")
                with c3:
                    if status in ("PRESENTE", "ATRASADO"):
                        st.markdown(f"<span class='status-ok'>{label}</span>", unsafe_allow_html=True)
                    elif status == "FALTA" or status == "JUSTIFICADA":
                        st.markdown(f"<span class='status-warn'>{label}</span>", unsafe_allow_html=True)
                    else:
                        st.caption(label)
        st.write("")
        c1, c2 = st.columns(2)
        with c1:
            if st.button("Salvar e arquivar esta aula", type="primary", use_container_width=True, key="archive_session"):
                finalize_session(session_id, int(actor["id"]))
                st.success("Aula salva e arquivada. As ausências foram registradas.")
                st.session_state.pop("active_session_id", None)
                st.rerun()
        with c2:
            st.download_button("Baixar relatório em Excel", data=export_session_excel(session_id),
                               file_name=f"chamada_aula_{session_id}.xlsx",
                               mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                               use_container_width=True, key=f"excel_{session_id}")
    else:
        st.info("A aula ainda não foi iniciada. Ao iniciar, o contador de 50 minutos começa imediatamente.")
        c1, c2 = st.columns([2, 1])
        with c1:
            st.caption("A tolerância para presença é de 15 minutos contados a partir do início efetivo da aula.")
        with c2:
            if st.button("Iniciar escuta da aula", type="primary", use_container_width=True):
                scheduled = datetime.combine(scheduled_date, scheduled_time, tzinfo=ZoneInfo(LOCAL_TZ))
                other = fetchone("SELECT id FROM sessions WHERE status IN ('em_andamento','em_pausa') LIMIT 1")
                if other:
                    st.error("Você já possui uma aula em aberto. Finalize-a antes de iniciar outra.")
                else:
                    sid = create_session(class_id, int(teacher["id"]), subject, scheduled)
                    st.session_state["active_session_id"] = sid
                    audit(int(actor["id"]), "AULA_INICIADA", f"Aula {sid}, turma {class_id}.")
                    if not SERIAL.connected:
                        st.warning("A aula foi iniciada, mas o leitor está desconectado. Conecte-o para receber as digitais.")
                    else:
                        st.success("Aula iniciada. Aproxime as digitais dos alunos.")
                    st.rerun()
    archived = fetchall("SELECT id,subject,started_at FROM sessions WHERE teacher_id=? AND class_id=? AND status='finalizada' ORDER BY id DESC LIMIT 10",
                        (teacher["id"], class_id))
    if archived:
        st.divider()
        st.subheader("Aulas arquivadas desta turma")
        for row in archived:
            c1, c2 = st.columns([4, 1])
            with c1:
                st.caption(f"Aula {row['id']} · {row['subject']} · {row['started_at']}")
            with c2:
                data = export_session_excel(int(row["id"]))
                st.download_button("Excel", data=data, file_name=f"chamada_{row['id']}.xlsx",
                                   mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", key=f"archived_excel_{row['id']}")


def ranking_page(student_id: Optional[int] = None, actor=None) -> None:
    """Exibe o ranking demonstrativo. A tela é somente visual, sem controles."""
    st.title("🏆 Ranking semestral")

    rows = fetchall(
        """SELECT class_id AS id, course, class_name, shift, room,
                  points, participants, attendance_rate, consistency_days
           FROM ranking_demo_scores
           ORDER BY points DESC, class_name"""
    )
    ranked = [dict(row) for row in rows]
    ranked.sort(key=lambda item: int(item.get("points") or 0), reverse=True)

    st.markdown(
        """<div class="leaderboard-head">
          <div class="eyebrow">✨ RANKING DEMONSTRATIVO · ETEC LAURO GOMES</div>
          <div class="headline">Toda presença conta!</div>
          <div class="subline">Turmas, conquistas e pontuações para visualizar a experiência do ranking</div>
        </div>""",
        unsafe_allow_html=True,
    )

    if ranked:
        top = ranked[:3]
        podium_order = [
            (1, top[1]) if len(top) > 1 else None,
            (0, top[0]) if len(top) > 0 else None,
            (2, top[2]) if len(top) > 2 else None,
        ]
        podium_html = []
        medals = ["🥈", "🥇", "🥉"]
        for display_index, entry in podium_order:
            if entry is None:
                podium_html.append('<div></div>')
                continue
            position = display_index + 1
            title = html.escape(str(entry["class_name"]))
            course = html.escape(str(entry["course"]))
            points = f'{int(entry["points"]):,}'.replace(',', '.')
            podium_html.append(
                f"""<div class="podium-card {'first' if position == 1 else ''}">
                  <div class="podium-medal">{medals[display_index]}</div>
                  <div class="podium-rank">{position}º lugar</div>
                  <div class="podium-name" title="{title}">{title}</div>
                  <div class="podium-course" title="{course}">{course}</div>
                  <div class="podium-points">{points}</div>
                  <div class="podium-course">pontos</div>
                </div>"""
            )
        st.markdown('<div class="podium-grid">' + ''.join(podium_html) + '</div>', unsafe_allow_html=True)

        if len(ranked) > 3:
            rows_html = []
            for index, entry in enumerate(ranked[3:], start=4):
                title = html.escape(str(entry["class_name"]))
                course = html.escape(str(entry["course"]))
                shift = html.escape(str(entry["shift"]))
                points = f'{int(entry["points"]):,}'.replace(',', '.')
                participants = int(entry.get("participants") or 0)
                rate = float(entry.get("attendance_rate") or 0)
                rows_html.append(
                    f"""<div class="rank-row">
                      <div class="rank-number">{index}</div>
                      <div class="rank-avatar">🎓</div>
                      <div><div class="rank-title">{title}</div>
                      <div class="rank-meta">{course} · {shift} · {participants} participantes · {rate:.0f}% de presença</div></div>
                      <div class="rank-score">{points}<small>PONTOS</small></div>
                    </div>"""
                )
            st.markdown('<div class="rank-list">' + ''.join(rows_html) + '</div>', unsafe_allow_html=True)

        st.caption("As três primeiras turmas recebem o destaque do pódio. As demais aparecem em cartões arredondados.")
    else:
        st.info("O ranking demonstrativo será exibido assim que houver turmas de apresentação.")

    if student_id:
        student = fetchone("SELECT class_id FROM students WHERE id=?", (student_id,))
        if student and student["class_id"]:
            position = next(
                (index for index, row in enumerate(ranked, start=1)
                 if row.get("id") is not None and int(row["id"]) == int(student["class_id"])),
                None,
            )
            own_class = fetchone("SELECT class_name FROM classes WHERE id=?", (student["class_id"],))
            st.subheader("Sua posição")
            if position:
                st.success(f"Sua turma, {own_class['class_name']}, está em {position}º lugar, de {len(ranked)}.")
            else:
                st.info("Sua turma ainda não está vinculada a uma das turmas demonstrativas deste ranking.")


def student_dashboard(student, actor) -> None:
    photo = get_actor_photo(actor, student["photo"])
    render_profile_hero(actor, photo, "Meu painel · Jornada do estudante")

    absences = int(fetchone(
        "SELECT COUNT(*) n FROM attendance WHERE student_id=? AND status IN ('FALTA','JUSTIFICADA')",
        (student["id"],),
    )["n"])
    presences = int(fetchone(
        "SELECT COUNT(*) n FROM attendance WHERE student_id=? AND status IN ('PRESENTE','ATRASADO')",
        (student["id"],),
    )["n"])
    metrics = [
        ("Presenças", presences), ("Faltas", absences),
        ("Ofensiva atual", f"{student['streak']} dias"), ("Pontos", student["points"]),
    ]
    cols = st.columns(4)
    for col, (label, value) in zip(cols, metrics):
        with col:
            st.markdown(
                f'<div class="metric"><div class="label">{html.escape(label)}</div><div class="value">{html.escape(str(value))}</div></div>',
                unsafe_allow_html=True,
            )

    st.write("")
    early_count = int(fetchone("SELECT COUNT(*) n FROM attendance WHERE student_id=? AND early=1", (student["id"],))["n"])
    rainy_count = int(fetchone(
        """SELECT COUNT(*) n FROM attendance a JOIN sessions se ON se.id=a.session_id
           WHERE a.student_id=? AND se.rainy=1 AND a.status IN ('PRESENTE','ATRASADO')""",
        (student["id"],),
    )["n"])
    unlocked_rows = fetchall("SELECT badge_code,awarded_at FROM student_badges WHERE student_id=?", (student["id"],))
    unlocked = {row["badge_code"] for row in unlocked_rows}
    streak = int(student["streak"])
    badge_specs = {
        "passos_precisos": ("⏱️", min(1.0, early_count / 5), f"{min(early_count, 5)}/5 chegadas antecipadas"),
        "dia_chuvoso": ("🌧️", 1.0 if rainy_count else 0.0, "Conquiste presença em um dia chuvoso"),
        "ofensiva_7": ("🔥", min(1.0, streak / 7), f"{min(streak, 7)}/7 dias consecutivos"),
        "ofensiva_30": ("🏆", min(1.0, streak / 30), f"{min(streak, 30)}/30 dias consecutivos"),
        "sem_faltas": ("🌟", 1.0 if presences > 0 and absences == 0 else (0.35 if presences else 0.0), "Mantenha zero faltas registradas"),
    }
    st.subheader("Coleção de emblemas")
    st.caption(f"{len(unlocked)} de {len(BADGES)} conquistas desbloqueadas. Continue avançando para liberar novas conquistas.")
    cards = []
    for code, title, description, _icon in BADGES:
        emoji, progress, progress_text = badge_specs[code]
        achieved = (
            code in unlocked or
            (code == "passos_precisos" and early_count >= 5) or
            (code == "dia_chuvoso" and rainy_count > 0) or
            (code == "ofensiva_7" and streak >= 7) or
            (code == "ofensiva_30" and streak >= 30) or
            (code == "sem_faltas" and presences > 0 and absences == 0)
        )
        css_state = "unlocked" if achieved else "locked"
        pct = 100 if achieved else int(progress * 100)
        cards.append(
            f'<div class="badge-card {css_state}"><div class="badge-icon">{emoji}</div>'
            f'<div class="badge-title">{html.escape(title)}</div><div class="badge-desc">{html.escape(description)}</div>'
            f'<div class="badge-state">{"✓ Conquistado" if achieved else "🔒 Em progresso"}</div>'
            f'<div class="badge-progress"><span style="width:{pct}%"></span></div>'
            f'<div class="badge-desc">{html.escape(progress_text)}</div></div>'
        )
    st.markdown('<div class="badge-grid">' + "".join(cards) + '</div>', unsafe_allow_html=True)

    st.subheader("Frequência recente")
    recent = fetchall(
        """SELECT se.started_at,se.subject,c.class_name,a.status,a.late_minutes
           FROM attendance a JOIN sessions se ON se.id=a.session_id JOIN classes c ON c.id=se.class_id
           WHERE a.student_id=? ORDER BY se.started_at DESC LIMIT 10""",
        (student["id"],),
    )
    if recent:
        recent_df = pd.DataFrame([dict(row) for row in recent]).rename(columns={
            "started_at": "Data", "subject": "Matéria", "class_name": "Turma",
            "status": "Situação", "late_minutes": "Atraso (min)",
        })
        st.dataframe(recent_df, use_container_width=True, hide_index=True)
    else:
        st.caption("Ainda não há chamadas registradas.")

def chat_page(actor) -> None:
    """Mensagens com seleção clara de contato, balões alinhados e atualização automática."""
    st.title("Mensagens")
    role = actor["role"]

    if role == "aluno":
        student = get_student(int(actor["id"]))
        if not student:
            st.error("Cadastro de aluno não encontrado.")
            return
        contacts = student_teachers(int(student["id"]))
        choices = {row["full_name"]: int(row["teacher_id"]) for row in contacts}
        student_id = int(student["id"])
        contact_label = "Professor"
    else:
        teacher = get_teacher(int(actor["id"]))
        if not teacher:
            st.error("Perfil de professor não encontrado.")
            return
        contacts = teacher_students(int(teacher["id"]))
        choices = {f"{row['full_name']} · RM {row['rm']}": int(row["id"]) for row in contacts}
        teacher_id = int(teacher["id"])
        contact_label = "Aluno"

    if not choices:
        st.info("Ainda não há conversas disponíveis para sua conta.")
        return

    list_col, conversation_col = st.columns([1, 2.35], gap="large")
    with list_col:
        st.markdown('<div class="side-section-label" style="color:#61718c;padding-left:0">Conversas</div>', unsafe_allow_html=True)
        chosen = st.radio(contact_label, list(choices), key="chat_contact_choice", label_visibility="collapsed")
        st.caption("As mensagens são atualizadas automaticamente enquanto esta aba estiver aberta.")
        st.markdown("<div class='small-muted'>Conversa individual · Ambiente escolar</div>", unsafe_allow_html=True)

    if role == "aluno":
        teacher_id = choices[chosen]
    else:
        student_id = choices[chosen]

    messages = fetchall(
        """SELECT m.*,u.display_name FROM chat_messages m JOIN users u ON u.id=m.sender_user_id
           WHERE m.student_id=? AND m.teacher_id=? ORDER BY m.id ASC""",
        (student_id, teacher_id),
    )
    with conversation_col:
        with st.container(border=True):
            st.markdown(
                f'<div class="chat-topbar"><div class="chat-contact-dot">{html.escape(initials(chosen))}</div>'
                f'<div><div class="chat-contact-name">{html.escape(chosen)}</div>'
                f'<div class="chat-contact-sub">Conversa privada · Etec Lauro Gomes</div></div></div>',
                unsafe_allow_html=True,
            )
            if messages:
                for message in messages[-80:]:
                    mine = int(message["sender_user_id"]) == int(actor["id"])
                    side = "mine" if mine else "theirs"
                    sender = "Você" if mine else html.escape(str(message["display_name"]))
                    body = html.escape(str(message["message"]))
                    timestamp = html.escape(str(message["created_at"]))
                    st.markdown(
                        f'<div class="chat-bubble-row {side}"><div class="chat-bubble">{body}'
                        f'<div class="chat-meta">{sender} · {timestamp}</div></div></div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.markdown(
                    '<div class="chat-empty">💬<br><b>Esta conversa está começando</b><br>'
                    'Envie uma mensagem para iniciar o contato.</div>',
                    unsafe_allow_html=True,
                )

        with st.form("send_chat_message", clear_on_submit=True):
            message_text = st.text_area("Sua mensagem", max_chars=2000, height=90, placeholder="Escreva sua mensagem...")
            send = st.form_submit_button("Enviar mensagem  ➜", type="primary", use_container_width=True)
        if send:
            if not message_text.strip():
                st.warning("Digite uma mensagem antes de enviar.")
            else:
                with get_db() as conn:
                    conn.execute(
                        "INSERT INTO chat_messages(student_id,teacher_id,sender_role,sender_user_id,message,created_at) VALUES(?,?,?,?,?,?)",
                        (student_id, teacher_id, role, actor["id"], message_text.strip(), now_iso()),
                    )
                st.rerun()

    st_autorefresh(interval=3500, key="chat_realtime_refresh")

def certificates_student_page(actor) -> None:
    st.title("Justificar falta")
    student = get_student(int(actor["id"]))
    if not student:
        st.error("Cadastro de aluno não encontrado.")
        return
    missed = fetchall("""SELECT a.id attendance_id,se.id session_id,se.subject,se.started_at,t.id teacher_id,t.full_name
        FROM attendance a JOIN sessions se ON se.id=a.session_id JOIN teachers t ON t.id=se.teacher_id
        WHERE a.student_id=? AND a.status='FALTA' ORDER BY se.started_at DESC""", (student["id"],))
    if not missed:
        st.info("Você não possui faltas pendentes de justificativa.")
    else:
        choices = {f"{r['started_at']} · {r['subject']} · {r['full_name']}": r for r in missed}
        with st.form("upload_certificate_form"):
            chosen = st.selectbox("Aula que deseja justificar", list(choices))
            uploaded = st.file_uploader("Atestado em PDF", type=["pdf"])
            submit = st.form_submit_button("Enviar atestado", type="primary")
        if submit:
            item = choices[chosen]
            if not uploaded:
                st.error("Selecione um arquivo PDF.")
            elif uploaded.size > MAX_UPLOAD_BYTES:
                st.error("O arquivo ultrapassa o limite de 10 MB.")
            elif not uploaded.getvalue().startswith(b"%PDF"):
                st.error("O arquivo selecionado não parece ser um PDF válido.")
            else:
                with get_db() as conn:
                    conn.execute("INSERT INTO certificates(student_id,teacher_id,session_id,file_name,file_data,submitted_at) VALUES(?,?,?,?,?,?)",
                                 (student["id"], item["teacher_id"], item["session_id"], uploaded.name, uploaded.getvalue(), now_iso()))
                audit(int(actor["id"]), "ATESTADO_ENVIADO", f"Atestado para a aula {item['session_id']}.")
                st.success("Atestado enviado ao professor responsável. A falta só será alterada após a análise.")
    st.subheader("Meus atestados")
    rows = fetchall("SELECT c.id,c.file_name,c.status,c.submitted_at,c.teacher_note,t.full_name FROM certificates c JOIN teachers t ON t.id=c.teacher_id WHERE c.student_id=? ORDER BY c.id DESC", (student["id"],))
    if rows:
        st.dataframe(pd.DataFrame([dict(r) for r in rows]), use_container_width=True, hide_index=True)
    else:
        st.caption("Nenhum atestado enviado.")


def certificates_teacher_page(actor) -> None:
    st.title("Análise de atestados")
    teacher = get_teacher(int(actor["id"]))
    if not teacher:
        st.error("Perfil de professor não encontrado.")
        return
    rows = fetchall("""SELECT c.id,c.file_name,c.file_data,c.status,c.submitted_at,c.teacher_note,
        s.full_name,s.rm,se.subject,se.started_at,se.id session_id,s.id student_id,a.id attendance_id
        FROM certificates c JOIN students s ON s.id=c.student_id
        JOIN sessions se ON se.id=c.session_id LEFT JOIN attendance a ON a.session_id=c.session_id AND a.student_id=c.student_id
        WHERE c.teacher_id=? ORDER BY CASE c.status WHEN 'PENDENTE' THEN 0 ELSE 1 END,c.id DESC""", (teacher["id"],))
    if not rows:
        st.info("Não há atestados enviados para suas aulas.")
    for row in rows:
        with st.container(border=True):
            st.markdown(f"**{row['full_name']} · RM {row['rm']}**")
            st.caption(f"{row['subject']} · {row['started_at']} · enviado em {row['submitted_at']} · {row['status']}")
            st.download_button("Baixar PDF", data=bytes(row["file_data"]), file_name=row["file_name"], mime="application/pdf", key=f"cert_pdf_{row['id']}")
            if row["status"] == "PENDENTE":
                note = st.text_input("Observação (opcional)", key=f"cert_note_{row['id']}")
                c1, c2 = st.columns(2)
                with c1:
                    if st.button("Aprovar atestado", type="primary", key=f"cert_approve_{row['id']}"):
                        with get_db() as conn:
                            conn.execute("UPDATE certificates SET status='APROVADO',teacher_note=?,reviewed_at=? WHERE id=?",
                                         (note.strip(), now_iso(), row["id"]))
                            conn.execute("UPDATE attendance SET status='JUSTIFICADA' WHERE session_id=? AND student_id=? AND status='FALTA'",
                                         (row["session_id"], row["student_id"]))
                            recalculate_streak(conn, int(row["student_id"]))
                        st.success("Atestado aprovado. A falta foi marcada como justificada; a regra de ofensiva considera essa ausência.")
                        st.rerun()
                with c2:
                    if st.button("Recusar atestado", key=f"cert_reject_{row['id']}"):
                        with get_db() as conn:
                            conn.execute("UPDATE certificates SET status='RECUSADO',teacher_note=?,reviewed_at=? WHERE id=?",
                                         (note.strip(), now_iso(), row["id"]))
                        st.rerun()
            elif row["teacher_note"]:
                st.caption(f"Observação: {row['teacher_note']}")



def get_actor_photo(actor, fallback_photo=None):
    photo = actor["photo"] if "photo" in actor.keys() else None
    return photo or fallback_photo






def render_profile_hero(actor, photo=None, subtitle="Conta escolar"):
    name = html.escape(str(actor["display_name"]))
    username = html.escape(str(actor["username"]))
    role_label = {"admin": "Administrador", "secretaria": "Secretaria", "professor": "Professor", "aluno": "Aluno"}.get(actor["role"], actor["role"])
    if photo:
        raw = bytes(photo)
        mime = "image/png" if raw.startswith(b"\x89PNG\r\n\x1a\n") else "image/jpeg"
        photo_markup = (
            f'<img class="profile-hero-photo" src="data:{mime};base64,{base64.b64encode(raw).decode("ascii")}" '
            f'alt="Foto de perfil de {name}" />'
        )
    else:
        photo_markup = f'<div class="avatar-large-fallback">{html.escape(initials(str(actor["display_name"])))}</div>'
    st.markdown(
        f'<div class="profile-hero"><div class="profile-hero-copy">'
        f'<div class="profile-eyebrow">{html.escape(subtitle)}</div>'
        f'<h1 class="profile-heading">{name}</h1>'
        f'<div class="profile-meta">{html.escape(role_label)} · @{username}</div>'
        f'<div class="profile-photo-note">Acompanhe sua jornada, suas atividades e suas conquistas.</div>'
        f'</div><div class="profile-hero-image">{photo_markup}</div></div>',
        unsafe_allow_html=True,
    )


def profile_page(actor) -> None:
    st.title("Meu perfil")
    student_row = fetchone("SELECT id,photo FROM students WHERE user_id=?", (actor["id"],))
    teacher_row = fetchone("SELECT id,photo FROM teachers WHERE user_id=?", (actor["id"],))
    current_photo = get_actor_photo(
        actor,
        (student_row["photo"] if student_row else None) or (teacher_row["photo"] if teacher_row else None),
    )
    render_profile_hero(actor, current_photo, "Perfil e preferências")

    photo_tab, security_tab = st.tabs(["Foto de perfil", "Segurança"])
    with photo_tab:
        st.subheader("Atualize sua imagem")
        st.caption("Envie uma foto ou use a câmera. Ajuste o zoom e o enquadramento antes de salvar.")

        source_type = st.radio(
            "Como deseja adicionar a foto?",
            ["Enviar arquivo", "Tirar foto"],
            horizontal=True,
            key="profile_photo_source_type",
        )
        source = None
        if source_type == "Enviar arquivo":
            source = st.file_uploader(
                "Escolha uma imagem do seu dispositivo",
                type=["jpg", "jpeg", "png", "webp"],
                key="profile_photo_upload",
            )
        else:
            source = st.camera_input("Tirar foto agora", key="profile_camera_input")

        if source is not None:
            try:
                raw_image = source.getvalue()
                if len(raw_image) > MAX_UPLOAD_BYTES:
                    st.error("A imagem ultrapassa o limite de 10 MB.")
                else:
                    original = ImageOps.exif_transpose(Image.open(io.BytesIO(raw_image))).convert("RGB")
                    if original.width < 80 or original.height < 80:
                        st.error("Escolha uma imagem com pelo menos 80 × 80 pixels.")
                    else:
                        zoom = st.slider(
                            "Zoom da foto",
                            min_value=0.5,
                            max_value=3.0,
                            value=1.0,
                            step=0.1,
                            key="profile_avatar_zoom",
                            help="Abaixo de 1, afasta a imagem. Acima de 1, aproxima.",
                        )
                        zoomed = zoom_image(original, zoom)
                        st.markdown("**Ajuste o recorte quadrado. A foto será salva em formato circular.**")

                        cropped = None
                        if st_cropper is not None:
                            try:
                                cropped = st_cropper(
                                    zoomed,
                                    realtime_update=True,
                                    box_color="#3568d4",
                                    aspect_ratio=(1, 1),
                                    key="profile_avatar_cropper",
                                )
                            except Exception:
                                # Se o componente visual não carregar nesta versão do Streamlit,
                                # os controles de posição abaixo continuam permitindo o recorte.
                                cropped = None

                        if cropped is None:
                            st.caption("Posicione o enquadramento usando os controles abaixo.")
                            horizontal_col, vertical_col = st.columns(2)
                            with horizontal_col:
                                horizontal = st.slider(
                                    "Mover para os lados",
                                    min_value=0,
                                    max_value=100,
                                    value=50,
                                    step=1,
                                    key="profile_avatar_horizontal",
                                )
                            with vertical_col:
                                vertical = st.slider(
                                    "Mover para cima ou para baixo",
                                    min_value=0,
                                    max_value=100,
                                    value=50,
                                    step=1,
                                    key="profile_avatar_vertical",
                                )
                            cropped = crop_avatar_with_position(zoomed, horizontal, vertical)

                        if cropped is not None:
                            avatar_bytes = make_circle_avatar(cropped)
                            preview_col, action_col = st.columns([1, 2], vertical_alignment="center")
                            with preview_col:
                                st.image(avatar_bytes, width=170, caption="Prévia circular")
                            with action_col:
                                st.caption("Confira o resultado antes de salvar. A nova imagem será aplicada em toda a conta.")
                                if st.button(
                                    "Salvar esta foto",
                                    type="primary",
                                    use_container_width=True,
                                    key="save_profile_photo",
                                ):
                                    with get_db() as conn:
                                        conn.execute("UPDATE users SET photo=? WHERE id=?", (avatar_bytes, actor["id"]))
                                        if student_row:
                                            conn.execute(
                                                "UPDATE students SET photo=? WHERE id=?",
                                                (avatar_bytes, student_row["id"]),
                                            )
                                        if teacher_row:
                                            conn.execute(
                                                "UPDATE teachers SET photo=? WHERE id=?",
                                                (avatar_bytes, teacher_row["id"]),
                                            )
                                    audit(int(actor["id"]), "FOTO_PERFIL_ATUALIZADA", "Foto de perfil circular atualizada.")
                                    st.success("Foto de perfil atualizada em toda a conta.")
                                    st.rerun()
            except (OSError, ValueError) as exc:
                st.error(f"Não foi possível abrir essa imagem: {exc}")
        elif current_photo:
            st.image(bytes(current_photo), width=180, caption="Foto atual")
            st.caption("Escolha enviar um arquivo ou tirar uma foto para substituir o avatar atual.")
        else:
            st.info("Sua conta ainda não tem foto de perfil.")

    with security_tab:
        st.subheader("Alterar senha")
        with st.form("change_password_form"):
            current = st.text_input("Senha atual", type="password")
            new = st.text_input("Nova senha", type="password")
            confirm = st.text_input("Repita a nova senha", type="password")
            submit = st.form_submit_button("Alterar senha", type="primary")
        if submit:
            if not verify_password(current, actor["password_hash"]):
                st.error("Senha atual incorreta.")
            elif new != confirm:
                st.error("As senhas novas não conferem.")
            else:
                try:
                    with get_db() as conn:
                        conn.execute(
                            "UPDATE users SET password_hash=?,must_change_password=0 WHERE id=?",
                            (hash_password(new), actor["id"]),
                        )
                    audit(int(actor["id"]), "ALTERACAO_SENHA", "Senha alterada pelo usuário.")
                    st.success("Senha atualizada.")
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))


def teacher_dashboard(actor) -> None:
    teacher = get_teacher(int(actor["id"]))
    if not teacher:
        st.error("Seu cadastro docente não foi localizado.")
        return
    render_profile_hero(actor, get_actor_photo(actor, teacher["photo"]), "Meu painel · Área docente")
    assignments = fetchall(
        """SELECT c.course,c.class_name,c.room,a.subject FROM teacher_assignments a
           JOIN classes c ON c.id=a.class_id WHERE a.teacher_id=? ORDER BY c.course,c.class_name,a.subject""",
        (teacher["id"],),
    )
    pending = int(fetchone("SELECT COUNT(*) n FROM certificates WHERE teacher_id=? AND status='PENDENTE'", (teacher["id"],))["n"])
    msgs = int(fetchone("SELECT COUNT(*) n FROM chat_messages WHERE teacher_id=? AND sender_role='aluno'", (teacher["id"],))["n"])
    metrics = [("Turmas vinculadas", len({row["class_name"] for row in assignments})),
               ("Atestados pendentes", pending), ("Mensagens recebidas", msgs)]
    cols = st.columns(3)
    for col, (label, value) in zip(cols, metrics):
        with col:
            st.markdown(f'<div class="metric"><div class="label">{html.escape(label)}</div><div class="value">{value}</div></div>', unsafe_allow_html=True)
    st.subheader("Suas aulas")
    if assignments:
        assignments_df = pd.DataFrame([dict(row) for row in assignments]).rename(columns={
            "course": "Curso", "class_name": "Turma", "room": "Sala", "subject": "Matéria",
        })
        st.dataframe(assignments_df, use_container_width=True, hide_index=True)
    else:
        st.info("Nenhuma turma vinculada. Peça à Secretaria para configurar suas atribuições.")

def main() -> None:
    global RUNTIME, SERIAL, APP_NOTICES, APP_NOTICES_LOCK
    st.set_page_config(page_title=f"{SCHOOL_NAME} · {APP_NAME}", page_icon="🎓", layout="wide")
    RUNTIME = get_shared_runtime()
    SERIAL = RUNTIME["serial"]
    APP_NOTICES = RUNTIME["notices"]
    APP_NOTICES_LOCK = RUNTIME["notice_lock"]
    apply_styles()
    apply_refined_styles()
    init_db()
    seed_demo_data()
    seed_ranking_demo()
    start_retention_worker()
    # A limpeza é idempotente e aplicada automaticamente ao iniciar o sistema.
    if not st.session_state.get("retention_checked"):
        deleted = cleanup_expired_students()
        st.session_state["retention_checked"] = True
        if deleted:
            st.session_state["retention_notice"] = deleted
    process_serial_events()
    auto_finalize_sessions()
    flush_sensor_deletions()
    notices = pop_notices()
    actor = get_actor()
    if not actor:
        render_login()
        return
    render_header(actor)
    for level, message in notices[-5:]:
        if level in ("success", "warning", "error", "info"):
            getattr(st, level)(message)
    if st.session_state.get("retention_notice"):
        st.info(f"A rotina de privacidade removeu {st.session_state['retention_notice']} cadastro(s) que ultrapassaram três anos.")
        st.session_state.pop("retention_notice", None)
    if actor["must_change_password"]:
        force_password_change(actor)
        render_footer()
        return

    role = actor["role"]
    if role == "admin":
        pages = ["Visão geral", "Gestão da escola", "Ranking semestral", "Meu perfil"]
    elif role == "secretaria":
        pages = ["Visão geral", "Gestão da escola", "Ranking semestral", "Meu perfil"]
    elif role == "professor":
        pages = ["Meu painel", "Chamada ao vivo", "Ranking semestral", "Mensagens", "Atestados", "Meu perfil"]
    else:
        pages = ["Meu painel", "Ranking semestral", "Mensagens", "Justificar falta", "Meu perfil"]
    with st.sidebar:
        st.markdown(
            f'<div class="side-brand"><div class="side-logo">E</div><div>'
            f'<div class="side-brand-title">{html.escape(SCHOOL_NAME)}</div>'
            f'<div class="side-brand-sub">CHAMADA BIOMÉTRICA</div></div></div>',
            unsafe_allow_html=True,
        )
        st.markdown('<div class="side-section-label">Menu principal</div>', unsafe_allow_html=True)
        if st.session_state.get("main_nav") not in pages:
            st.session_state["main_nav"] = pages[0]
        icons = {
            "Visão geral": "◈", "Gestão da escola": "▦", "Ranking semestral": "🏆",
            "Meu painel": "⌂", "Chamada ao vivo": "◉", "Mensagens": "✉",
            "Atestados": "▤", "Justificar falta": "＋", "Meu perfil": "◎",
        }
        display_options = [f"{icons.get(item, '•')}   {item}" for item in pages]
        current_display = f"{icons.get(st.session_state['main_nav'], '•')}   {st.session_state['main_nav']}"
        if st.session_state.get("main_nav_display") not in display_options:
            st.session_state["main_nav_display"] = current_display
        selected_display = st.radio(
            "Navegação", display_options, key="main_nav_display", label_visibility="collapsed"
        )
        page = pages[display_options.index(selected_display)]
        st.session_state["main_nav"] = page
        st.markdown(
            f'<div class="side-user"><div class="side-user-avatar">{html.escape(initials(str(actor["display_name"])))}</div>'
            f'<div><div class="side-user-name">{html.escape(str(actor["display_name"]))}</div>'
            f'<div class="side-user-role">{html.escape(actor["role"].capitalize())}</div></div></div>',
            unsafe_allow_html=True,
        )
        if SERIAL.connected:
            sensor_state = RUNTIME.get("sensor_ready")
            lcd_state = RUNTIME.get("lcd_ready")
            sidebar_status = "Leitor biométrico pronto" if sensor_state is True else ("Leitor biométrico offline" if sensor_state is False else "Verificando leitor")
            lcd_label = "LCD 16x2 pronto" if lcd_state is True else ("LCD sem resposta" if lcd_state is False else "Verificando LCD")
            st.caption(f"🟢 Arduino · {SERIAL.port}")
            st.caption(sidebar_status)
            st.caption(lcd_label)
            if st.button("Desconectar equipamento", key="sidebar_serial_disconnect", use_container_width=True):
                SERIAL.disconnect()
                RUNTIME["sensor_ready"] = None
                RUNTIME["lcd_ready"] = None
                RUNTIME["lcd_address"] = None
                st.rerun()
        else:
            st.caption("⚪ Equipamento desconectado")
    if page == "Visão geral":
        page_dashboard_admin(actor)
    elif page == "Gestão da escola":
        management_page(role, actor)
    elif page == "Chamada ao vivo":
        live_class_page(actor)
    elif page == "Ranking semestral":
        if role == "aluno":
            student = get_student(int(actor["id"]))
            ranking_page(int(student["id"]) if student else None, actor)
        else:
            ranking_page(actor=actor)
    elif page == "Mensagens":
        chat_page(actor)
    elif page == "Atestados":
        certificates_teacher_page(actor)
    elif page == "Justificar falta":
        certificates_student_page(actor)
    elif page == "Meu painel":
        if role == "professor":
            teacher_dashboard(actor)
        else:
            student = get_student(int(actor["id"]))
            if student:
                student_dashboard(student, actor)
    elif page == "Meu perfil":
        profile_page(actor)
    # Atualização periódica para receber digitais e fechar automaticamente a aula aos 50 min.
    if role in ("professor", "admin") and page == "Chamada ao vivo":
        st_autorefresh(interval=2000, key="etec_live_refresh")
    render_footer()


if __name__ == "__main__":
    main()
