import sys, os, ssl, socket, struct, json, threading, time, hashlib, secrets, base64
from pathlib import Path

def initialize_windows_com():
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ole32 = ctypes.WinDLL("ole32")
        ole32.OleInitialize.restype = ctypes.c_long
        ole32.OleInitialize.argtypes = [ctypes.c_void_p]
        hr = ole32.OleInitialize(None)
        if hr not in (0, 1):
            raise OSError(f"COM初期化に失敗しました: 0x{hr & 0xffffffff:08X}")
    except (OSError, AttributeError) as error:
        print("Windows COM初期化警告:", error)

initialize_windows_com()

import cv2
import mss
import numpy as np
import soundcard as sc
from pynput.mouse import Controller as MouseController, Button
from pynput.keyboard import Controller as KeyboardController, Key, KeyCode

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QSettings
from PySide6.QtGui import QImage, QPixmap
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QFormLayout,
    QLineEdit, QPushButton, QLabel, QSpinBox, QCheckBox, QTabWidget,
    QMessageBox, QGroupBox, QComboBox, QFileDialog
)

if sys.platform == "darwin":
    APP_DIR = Path.home() / "Library" / "Application Support" / "PyRemoteDesktop"
elif os.getenv("APPDATA"):
    APP_DIR = Path(os.getenv("APPDATA")) / "PyRemoteDesktop"
else:
    APP_DIR = Path.home() / ".config" / "PyRemoteDesktop"
APP_DIR.mkdir(parents=True, exist_ok=True)
CERT_FILE = APP_DIR / "host_cert.pem"
KEY_FILE = APP_DIR / "host_key.pem"
DEFAULT_PORT = 51888
MAX_PACKET = 32 * 1024 * 1024

def send_packet(sock, obj, lock=None):
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_PACKET:
        raise ValueError("packet too large")
    packet = struct.pack("!I", len(data)) + data
    if lock:
        with lock:
            sock.sendall(packet)
    else:
        sock.sendall(packet)

def recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("接続が切断されました")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

def recv_packet(sock):
    size = struct.unpack("!I", recv_exact(sock, 4))[0]
    if size <= 0 or size > MAX_PACKET:
        raise ValueError("不正なパケットサイズ")
    return json.loads(recv_exact(sock, size).decode("utf-8"))

def create_certificate():
    if CERT_FILE.exists() and KEY_FILE.exists():
        return
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from datetime import datetime, timedelta, timezone
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PyRemoteDesktop Host")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
                .not_valid_after(datetime.now(timezone.utc) + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        KEY_FILE.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
        CERT_FILE.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    except Exception as e:
        raise RuntimeError("証明書の作成に失敗しました: " + str(e))

def certificate_fingerprint():
    pem = CERT_FILE.read_bytes()
    der = ssl.PEM_cert_to_DER_cert(pem.decode())
    return hashlib.sha256(der).hexdigest().upper()

def normalize_fingerprint(text):
    fingerprint = str(text).replace(":", "").replace(" ", "").replace("-", "").strip().upper()
    if len(fingerprint) == 64:
        try:
            int(fingerprint, 16)
            return fingerprint
        except ValueError:
            pass
    return ""

def fingerprint_from_pem(pem_bytes):
    der = ssl.PEM_cert_to_DER_cert(pem_bytes.decode("ascii"))
    return hashlib.sha256(der).hexdigest().upper()

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()

def resolve_key(name):
    if sys.platform == "darwin":
        eisu_key = KeyCode.from_vk(102)
        kana_key = KeyCode.from_vk(104)
    elif sys.platform == "win32":
        eisu_key = KeyCode.from_vk(0xF0)
        kana_key = KeyCode.from_vk(0x15)
    else:
        eisu_key = KeyCode.from_char(" ")
        kana_key = KeyCode.from_char(" ")
    special = {
        "enter": Key.enter, "space": Key.space, "tab": Key.tab,
        "backspace": Key.backspace, "delete": Key.delete, "esc": Key.esc,
        "up": Key.up, "down": Key.down, "left": Key.left, "right": Key.right,
        "shift": Key.shift, "ctrl": Key.ctrl, "alt": Key.alt,
        "home": Key.home, "end": Key.end, "pageup": Key.page_up,
        "pagedown": Key.page_down, "capslock": Key.caps_lock,
        "insert": Key.insert, "printscreen": Key.print_screen,
        "scrolllock": Key.scroll_lock, "pause": Key.pause,
        "win": Key.cmd, "meta": Key.cmd, "cmd": Key.cmd, "super": Key.cmd,
        "menu": Key.menu,
        "eisu": eisu_key, "alphanumeric": eisu_key,
        "kana": kana_key, "kanji": kana_key,
        "convert": KeyCode.from_vk(0x1C),
        "non_convert": KeyCode.from_vk(0x1D)
    }
    special.update({f"f{number}": getattr(Key, f"f{number}") for number in range(1, 13)})
    return special.get(name.lower(), name)

class HostServer(QThread):
    status = Signal(str)
    approval = Signal(str)
    connected = Signal(bool)
    fingerprint = Signal(str)

    def __init__(self, password, port, parent=None):
        super().__init__(parent)
        self.password = password
        self.port = port
        self.running = True
        self.client = None
        self.server_socket = None
        self.send_lock = threading.Lock()
        self.approval_event = threading.Event()
        self.approved = False
        self.mouse = MouseController()
        self.keyboard = KeyboardController()
        self.allow_control = False

    def decide(self, allowed):
        self.approved = bool(allowed)
        self.approval_event.set()

    def stop(self):
        self.running = False
        self.approval_event.set()
        for sock in (self.client, self.server_socket):
            try:
                if sock:
                    sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                if sock:
                    sock.close()
            except OSError:
                pass

    def run(self):
        try:
            create_certificate()
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(CERT_FILE), str(KEY_FILE))
            self.fingerprint.emit(certificate_fingerprint())
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket = server
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("0.0.0.0", self.port))
            server.listen(1)
            server.settimeout(1)
            self.status.emit(f"待受中 :{self.port}")
            while self.running:
                try:
                    raw, addr = server.accept()
                except socket.timeout:
                    continue
                try:
                    raw.settimeout(15)
                    self.client = raw
                    conn = ctx.wrap_socket(raw, server_side=True)
                    self.client = conn
                    hello = recv_packet(conn)
                    if hello.get("type") != "auth":
                        raise ValueError("認証要求が不正です")
                    supplied = str(hello.get("password", ""))
                    if not secrets.compare_digest(supplied, self.password):
                        send_packet(conn, {"type": "auth_result", "ok": False, "message": "パスワードが違います"})
                        conn.close()
                        self.client = None
                        continue
                    self.approval_event.clear()
                    self.approved = False
                    self.approval.emit(f"{addr[0]} から接続要求")
                    self.status.emit(f"{addr[0]} の承認待ち")
                    if not self.approval_event.wait(60) or not self.approved:
                        send_packet(conn, {"type": "auth_result", "ok": False, "message": "接続が拒否またはタイムアウトしました"})
                        conn.close()
                        self.client = None
                        continue
                    send_packet(conn, {
                        "type": "auth_result",
                        "ok": True,
                        "message": "接続しました",
                        "certificate_fingerprint": certificate_fingerprint(),
                        "certificate_pem": CERT_FILE.read_text(encoding="ascii")
                    })
                    conn.settimeout(None)
                    self.connected.emit(True)
                    self.status.emit(f"接続中: {addr[0]}")
                    rx = threading.Thread(target=self.receive_loop, args=(conn,), daemon=True)
                    tx = threading.Thread(target=self.capture_loop, args=(conn,), daemon=True)
                    rx.start()
                    tx.start()
                    while self.running and conn.fileno() != -1 and (rx.is_alive() or tx.is_alive()):
                        time.sleep(.2)
                    try: conn.close()
                    except OSError: pass
                    self.client = None
                    self.connected.emit(False)
                    self.status.emit("待受中")
                except Exception as e:
                    self.status.emit("接続エラー: " + str(e))
                    try: raw.close()
                    except Exception: pass
                    self.client = None
            server.close()
            self.server_socket = None
        except Exception as e:
            if self.running:
                self.status.emit("サーバーエラー: " + str(e))
            try:
                if self.server_socket:
                    self.server_socket.close()
            except OSError:
                pass
            self.server_socket = None

    def capture_loop(self, conn):
        try:
            with mss.MSS() as sct:
                monitor = sct.monitors[1]
                while self.running and conn.fileno() != -1:
                    start = time.time()
                    frame = np.array(sct.grab(monitor))
                    frame = cv2.cvtColor(frame, cv2.COLOR_BGRA2BGR)
                    h, w = frame.shape[:2]
                    scale = min(1.0, 2560 / w, 1440 / h)
                    if scale < 1:
                        frame = cv2.resize(frame, (int(w*scale), int(h*scale)), interpolation=cv2.INTER_AREA)
                    ok, encoded = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 92])
                    if ok:
                        send_packet(conn, {"type": "frame", "w": frame.shape[1], "h": frame.shape[0],
                                           "jpg": base64.b64encode(encoded).decode("ascii")}, self.send_lock)
                    delay = 1/30 - (time.time()-start)
                    if delay > 0: time.sleep(delay)
        except Exception:
            pass

    def receive_loop(self, conn):
        try:
            while self.running and conn.fileno() != -1:
                msg = recv_packet(conn)
                typ = msg.get("type")
                if typ == "control":
                    self.allow_control = bool(msg.get("enabled"))
                elif typ == "mouse" and self.allow_control:
                    with mss.MSS() as sct:
                        mon = sct.monitors[1]
                        x = max(0, min(mon["width"]-1, int(float(msg["x"]) * mon["width"])))
                        y = max(0, min(mon["height"]-1, int(float(msg["y"]) * mon["height"])))
                    self.mouse.position = (x, y)
                    action = msg.get("action")
                    btn = {"left": Button.left, "right": Button.right, "middle": Button.middle}.get(msg.get("button"))
                    if btn and action == "down": self.mouse.press(btn)
                    elif btn and action == "up": self.mouse.release(btn)
                    elif action == "scroll": self.mouse.scroll(0, int(msg.get("delta", 0)))
                elif typ == "key" and self.allow_control:
                    key = resolve_key(str(msg.get("key", "")))
                    if msg.get("action") == "down": self.keyboard.press(key)
                    else: self.keyboard.release(key)
        except Exception:
            pass

class ClientConnection(QThread):
    status = Signal(str)
    frame = Signal(object)
    disconnected = Signal()
    certificate = Signal(str, str)

    def __init__(self, host, port, password, fingerprint, parent=None):
        super().__init__(parent)
        self.host, self.port, self.password = host, port, password
        self.expected_fp = fingerprint.replace(":", "").replace(" ", "").upper()
        self.sock = None
        self.send_lock = threading.Lock()
        self.running = True

    def send(self, obj):
        if self.sock:
            send_packet(self.sock, obj, self.send_lock)

    def stop(self):
        self.running = False
        try:
            if self.sock:
                self.sock.shutdown(socket.SHUT_RDWR)
                self.sock.close()
        except OSError: pass

    def run(self):
        try:
            raw = socket.create_connection((self.host, self.port), timeout=10)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
            cert = self.sock.getpeercert(binary_form=True)
            actual = hashlib.sha256(cert).hexdigest().upper()
            if self.expected_fp and not secrets.compare_digest(actual, self.expected_fp):
                raise RuntimeError("証明書フィンガープリントが一致しません。接続先PCに表示された値を確認してください。")
            send_packet(self.sock, {"type": "auth", "password": self.password})
            result = recv_packet(self.sock)
            if not result.get("ok"):
                raise RuntimeError(result.get("message", "認証に失敗しました"))
            delivered_fp = normalize_fingerprint(
                result.get("certificate_fingerprint", actual)
            )
            if delivered_fp:
                if not secrets.compare_digest(delivered_fp, actual):
                    raise RuntimeError("ホストから配信された証明書がTLS証明書と一致しません。")
                delivered_pem = str(result.get("certificate_pem", ""))
                self.certificate.emit(delivered_fp, delivered_pem)
            self.sock.settimeout(None)
            self.status.emit("接続完了")
            while self.running:
                try:
                    msg = recv_packet(self.sock)
                except socket.timeout:
                    continue
                if msg.get("type") == "frame":
                    jpg = base64.b64decode(msg["jpg"])
                    arr = np.frombuffer(jpg, dtype=np.uint8)
                    image = cv2.imdecode(arr, cv2.IMREAD_COLOR)
                    if image is not None:
                        rgb = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
                        h, w, ch = rgb.shape
                        qimg = QImage(rgb.data, w, h, ch*w, QImage.Format_RGB888).copy()
                        self.frame.emit(qimg)
        except Exception as e:
            self.status.emit("切断: " + str(e))
        finally:
            self.running = False
            try:
                if self.sock: self.sock.close()
            except OSError: pass
            self.disconnected.emit()

class ScreenView(QLabel):
    input_event = Signal(dict)
    def __init__(self):
        super().__init__("接続すると相手の画面が表示されます")
        self.setAlignment(Qt.AlignCenter)
        self.setMinimumSize(640, 360)
        self.setStyleSheet("background:#111;color:#ddd;border:1px solid #444;")
        self.current_size = (1920, 1080)
        self.control_enabled = False
        self.source_image = None
        self.setFocusPolicy(Qt.StrongFocus)
        self.setMouseTracking(True)

    def set_frame(self, qimg):
        self.current_size = (qimg.width(), qimg.height())
        self.source_image = qimg
        self._refresh_pixmap()

    def _refresh_pixmap(self):
        if self.source_image is None:
            return
        scaled = QPixmap.fromImage(self.source_image).scaled(
            self.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation
        )
        self.setPixmap(scaled)

    def _coords(self, pos):
        pix = self.pixmap()
        if not pix: return 0.5, 0.5
        x0 = (self.width()-pix.width())/2
        y0 = (self.height()-pix.height())/2
        x = min(1, max(0, (pos.x()-x0)/max(1,pix.width())))
        y = min(1, max(0, (pos.y()-y0)/max(1,pix.height())))
        return x, y

    def mouseMoveEvent(self, ev):
        if self.control_enabled:
            x,y = self._coords(ev.position())
            self.input_event.emit({"type":"mouse","x":x,"y":y,"action":"move"})
    def mousePressEvent(self, ev):
        if self.control_enabled:
            x,y = self._coords(ev.position())
            b = {Qt.LeftButton:"left", Qt.RightButton:"right", Qt.MiddleButton:"middle"}.get(ev.button())
            if b: self.input_event.emit({"type":"mouse","x":x,"y":y,"action":"down","button":b})
    def mouseReleaseEvent(self, ev):
        if self.control_enabled:
            x,y = self._coords(ev.position())
            b = {Qt.LeftButton:"left", Qt.RightButton:"right", Qt.MiddleButton:"middle"}.get(ev.button())
            if b: self.input_event.emit({"type":"mouse","x":x,"y":y,"action":"up","button":b})
    def wheelEvent(self, ev):
        if self.control_enabled:
            self.input_event.emit({"type":"mouse","x":.5,"y":.5,"action":"scroll","delta":int(ev.angleDelta().y()/120)})
    def keyPressEvent(self, ev):
        if ev.key() == Qt.Key_Escape:
            window = self.window()
            if isinstance(window, MainWindow) and window.isFullScreen():
                window.toggle_fullscreen()
                return
        if self.control_enabled and not ev.isAutoRepeat():
            key = self._key_name(ev)
            if key: self.input_event.emit({"type":"key","key":key,"action":"down"})
    def keyReleaseEvent(self, ev):
        if self.control_enabled and not ev.isAutoRepeat():
            key = self._key_name(ev)
            if key: self.input_event.emit({"type":"key","key":key,"action":"up"})
    def _key_name(self, ev):
        try:
            native_key = ev.nativeVirtualKey()
        except (AttributeError, RuntimeError):
            native_key = 0
        if sys.platform == "darwin":
            if native_key == 102:
                return "eisu"
            if native_key == 104:
                return "kana"
        elif sys.platform == "win32":
            if native_key == 0xF0:
                return "eisu"
            if native_key == 0x15:
                return "kana"
            if native_key == 0x19:
                return "kanji"
        mapping = {Qt.Key_Return:"enter",Qt.Key_Enter:"enter",Qt.Key_Space:"space",
                   Qt.Key_Tab:"tab",Qt.Key_Backspace:"backspace",Qt.Key_Delete:"delete",
                   Qt.Key_Escape:"esc",Qt.Key_Up:"up",Qt.Key_Down:"down",
                   Qt.Key_Left:"left",Qt.Key_Right:"right",Qt.Key_Shift:"shift",
                   Qt.Key_Control:"ctrl",Qt.Key_Alt:"alt",Qt.Key_Home:"home",
                   Qt.Key_End:"end",Qt.Key_PageUp:"pageup",Qt.Key_PageDown:"pagedown",
                   Qt.Key_Meta:"win",Qt.Key_CapsLock:"capslock",Qt.Key_Insert:"insert",
                   Qt.Key_Print:"printscreen",Qt.Key_ScrollLock:"scrolllock",
                   Qt.Key_Pause:"pause"}
        if Qt.Key_F1 <= ev.key() <= Qt.Key_F12:
            return f"f{ev.key() - Qt.Key_F1 + 1}"
        return mapping.get(ev.key(), ev.text() if ev.text() else None)

    def resizeEvent(self, ev):
        if self.pixmap():
            self._refresh_pixmap()
        super().resizeEvent(ev)



MOBILE_HTML = r"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>Py Remote Desktop Mobile</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#101318;color:#eee;font-family:system-ui,sans-serif}
header{padding:12px;background:#202733;display:flex;justify-content:space-between;align-items:center}
main{padding:10px;max-width:900px;margin:auto}input,button{font:inherit;border-radius:9px;border:1px solid #526071;padding:12px;background:#202936;color:#fff}
button{background:#2765bd;border:0;font-weight:600}.danger{background:#8b3030}.row{display:flex;gap:8px;margin:8px 0}.row>*{min-width:0;flex:1}
#login{display:grid;gap:10px;max-width:420px;margin:35px auto}#screen{display:block;width:100%;height:min(68vh,720px);object-fit:contain;background:#000;touch-action:none;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none;border-radius:10px}
#controls{display:none}#status{font-size:13px;color:#aab7c8}#keyboard{width:100%}.hint{font-size:12px;color:#aab7c8}
body.fullscreen{overflow:hidden}body.fullscreen main{padding:4px;max-width:none}
body.fullscreen #screen{width:100vw;height:calc(100dvh - 112px);max-height:none;border-radius:0}
body.fullscreen header{padding:6px 10px}body.fullscreen .hint{display:none}
</style></head><body>
<header><b>Py Remote Desktop</b><span id="status">未接続</span></header>
<main>
<section id="login"><h3>ホストに接続</h3><input id="pw" type="password" placeholder="接続パスワード" autocomplete="current-password">
<button id="connect">接続する</button><p class="hint">接続先PCで許可されるまでお待ちください。</p></section>
<section id="controls"><div class="row"><button id="view">画面を見る</button><button id="control">遠隔操作 ON</button><button id="fullscreen">全画面表示</button><button class="danger" id="close">切断</button></div>
<div class="row"><button id="scrollup">上へスクロール</button><button id="scrolldown">下へスクロール</button></div>
<div class="row"><button id="audio">音声を聞く</button></div>
<canvas id="screen" aria-label="リモート画面"></canvas><div class="row"><input id="typing" placeholder="文字入力（送信）"><button id="sendtext">入力</button></div>
<div class="row"><button data-key="enter">Enter</button><button data-key="backspace">Backspace</button><button data-key="esc">Esc</button><button data-key="tab">Tab</button></div>
<p class="hint">1本指でカーソル移動、タップで左クリック。2本指で上下・左右スクロール、長押しして移動でドラッグ。上下スクロールボタンも使えます。</p></section>
</main>
<script>
let ws=null, enabled=false, canvas=document.getElementById('screen'), naturalW=1,naturalH=1;
let frameGeneration=0,lastDrawnGeneration=0;
const canvasContext=canvas.getContext('2d',{alpha:false});
const pointers=new Map(), LONG_PRESS_MS=500, MOVE_THRESHOLD=8, SCROLL_PIXELS_PER_TICK=40;
let gesture=null;
let audioEnabled=false,audioContext=null,nextAudioTime=0;
const audioSources=new Set();
const status=t=>document.getElementById('status').textContent=t;
function send(o){if(ws&&ws.readyState===1)ws.send(JSON.stringify(o))}
function drawFrame(source,width,height){
 naturalW=width;naturalH=height;
 if(canvas.width!==width)canvas.width=width;
 if(canvas.height!==height)canvas.height=height;
 canvasContext.drawImage(source,0,0,width,height);
}
function receiveFrame(blob){
 const generation=++frameGeneration;
 if(typeof createImageBitmap==='function'){
  createImageBitmap(blob).then(bitmap=>{
   if(generation<=lastDrawnGeneration){bitmap.close();return}
   lastDrawnGeneration=generation;
   try{drawFrame(bitmap,bitmap.width,bitmap.height)}
   finally{bitmap.close()}
  }).catch(error=>{
   if(generation===frameGeneration)status('画面のデコードに失敗しました: '+error.message);
  });
  return;
 }
 const frame=new Image(),url=URL.createObjectURL(blob);
 frame.onload=()=>{
  if(generation>lastDrawnGeneration){
   lastDrawnGeneration=generation;drawFrame(frame,frame.naturalWidth,frame.naturalHeight);
  }
  URL.revokeObjectURL(url);
 };
 frame.onerror=()=>{
  URL.revokeObjectURL(url);
  if(generation===frameGeneration)status('画面のデコードに失敗しました');
 };
 frame.src=url;
}
function stopAudioPlayback(){
 for(const source of audioSources){
  try{source.stop()}catch(error){if(error.name!=='InvalidStateError')throw error}
  source.disconnect();
 }
 audioSources.clear();nextAudioTime=0;
}
function playAudioFrame(buffer){
 if(!audioEnabled||!audioContext||audioContext.state!=='running'||buffer.byteLength<10)return;
 const header=new DataView(buffer);
 const sampleRate=header.getUint32(4,true),channels=header.getUint8(8);
 const samples=new Int16Array(buffer,10);
 if(!sampleRate||!channels||samples.length%channels!==0)return;
 const frameCount=samples.length/channels;
 const audioBuffer=audioContext.createBuffer(channels,frameCount,sampleRate);
 for(let channel=0;channel<channels;channel++){
  const output=audioBuffer.getChannelData(channel);
  for(let frame=0;frame<frameCount;frame++)output[frame]=samples[frame*channels+channel]/32768;
 }
 const source=audioContext.createBufferSource();
 source.buffer=audioBuffer;source.connect(audioContext.destination);
 source.onended=()=>{audioSources.delete(source);source.disconnect()};
 audioSources.add(source);
 const now=audioContext.currentTime;
 if(nextAudioTime>now+.5)nextAudioTime=now;
 const startAt=Math.max(now+.02,nextAudioTime);
 source.start(startAt);nextAudioTime=startAt+audioBuffer.duration;
}
function handleBinaryMessage(buffer){
 const bytes=new Uint8Array(buffer);
 if(bytes.length>=4&&bytes[0]===65&&bytes[1]===85&&bytes[2]===68&&bytes[3]===48){
  playAudioFrame(buffer);
 }else receiveFrame(new Blob([buffer],{type:'image/jpeg'}));
}
document.getElementById('connect').onclick=()=>{
 const pw=document.getElementById('pw').value;
 if(!pw){status('パスワードを入力してください');return}
 const scheme=location.protocol==='https:'?'wss':'ws';
 ws=new WebSocket(`${scheme}://${location.host}/ws`);
 ws.binaryType='arraybuffer';
 status('接続中…');
 ws.onopen=()=>send({type:'auth',password:pw});
 ws.onmessage=e=>{
  if(typeof e.data==='string'){
   let m;try{m=JSON.parse(e.data)}catch{return}
   if(m.type==='auth_result'){if(!m.ok){status(m.message||'認証失敗');ws.close();return}
    document.getElementById('login').style.display='none';document.getElementById('controls').style.display='block';status('接続済み（閲覧モード）')}
   if(m.type==='status')status(m.message);
   if(m.type==='audio_error'){
    audioEnabled=false;stopAudioPlayback();document.getElementById('audio').textContent='音声を聞く';
    send({type:'audio',enabled:false});status(m.message||'音声を取得できません');
   }
  }else if(e.data instanceof ArrayBuffer)handleBinaryMessage(e.data);
  else e.data.arrayBuffer().then(handleBinaryMessage).catch(error=>status('受信データの読み込みに失敗しました: '+error.message));
 };
 ws.onclose=()=>{lastDrawnGeneration=++frameGeneration;cancelGesture();audioEnabled=false;stopAudioPlayback();document.getElementById('audio').textContent='音声を聞く';status('切断');document.getElementById('login').style.display='grid';document.getElementById('controls').style.display='none';enabled=false};
 ws.onerror=()=>status('通信エラー');
};
document.getElementById('view').onclick=()=>{cancelGesture();enabled=false;send({type:'control',enabled:false});status('閲覧モード')};
document.getElementById('control').onclick=()=>{if(enabled)cancelGesture();enabled=!enabled;send({type:'control',enabled});status(enabled?'遠隔操作 ON':'閲覧モード')};
document.getElementById('scrollup').onclick=()=>{if(enabled)send({type:'mouse',action:'scroll',delta:1})};
document.getElementById('scrolldown').onclick=()=>{if(enabled)send({type:'mouse',action:'scroll',delta:-1})};
document.getElementById('audio').onclick=async()=>{
 if(audioEnabled){
  audioEnabled=false;send({type:'audio',enabled:false});stopAudioPlayback();
  document.getElementById('audio').textContent='音声を聞く';status('音声を停止しました');return;
 }
 try{
  const AudioContextClass=window.AudioContext||window.webkitAudioContext;
  if(!AudioContextClass)throw new Error('このブラウザーは音声再生に対応していません');
  if(!audioContext)audioContext=new AudioContextClass();
  await audioContext.resume();
  if(audioContext.state!=='running')throw new Error('音声再生を開始できませんでした');
  audioEnabled=true;send({type:'audio',enabled:true});
  document.getElementById('audio').textContent='音声を停止';status('PCの音声を再生中');
 }catch(error){status('音声を開始できません: '+error.message)}
};
document.getElementById('close').onclick=()=>{if(ws)ws.close()};
// object-fit:contain の余白を除外して、実際の映像上の座標を計算
function coords(e, clamp=false){
 const r=canvas.getBoundingClientRect(), bw=r.width, bh=r.height;
 const aspect=naturalW/naturalH, boxAspect=bw/bh;
 let sw,sh,ox,oy;
 if(boxAspect>aspect){sh=bh;sw=sh*aspect;ox=(bw-sw)/2;oy=0}
 else{sw=bw;sh=sw/aspect;ox=0;oy=(bh-sh)/2}
 const px=e.clientX-r.left-ox, py=e.clientY-r.top-oy;
 if(!clamp&&(px<0||py<0||px>sw||py>sh))return null;
 return{x:Math.max(0,Math.min(1,px/sw)),y:Math.max(0,Math.min(1,py/sh))};
}
function sendMouse(action, pos, button){
 if(!pos)return;
 const message={type:'mouse',...pos,action};
 if(button)message.button=button;
 send(message);
}
function pointerCentroid(){
 let x=0,y=0;
 for(const pointer of pointers.values()){x+=pointer.x;y+=pointer.y}
 return{x:x/pointers.size,y:y/pointers.size};
}
function clearGestureTimer(){
 if(gesture&&gesture.timer!==null){clearTimeout(gesture.timer);gesture.timer=null}
}
function cancelGesture(){
 clearGestureTimer();
 if(gesture&&gesture.mode==='one'&&gesture.dragging)sendMouse('up',gesture.lastPos,'left');
 for(const pointerId of pointers.keys()){
  if(typeof pointerId==='number'&&typeof canvas.hasPointerCapture==='function'&&canvas.hasPointerCapture(pointerId))canvas.releasePointerCapture(pointerId);
 }
 pointers.clear();gesture=null;
}
function finishPointer(e, cancelled=false){
 const pointer=pointers.get(e.pointerId);
 if(!pointer)return;
 e.preventDefault();
 if(gesture&&gesture.mode==='one'&&gesture.pointerId===e.pointerId){
  clearGestureTimer();
  const pos=coords(e,true)||gesture.lastPos;
  if(gesture.dragging){
   sendMouse('move',pos);sendMouse('up',pos,'left');
  }else if(!cancelled&&!gesture.moved){
   sendMouse('move',gesture.startPos);
   sendMouse('down',gesture.startPos,'left');sendMouse('up',gesture.startPos,'left');
  }
 }
 pointers.delete(e.pointerId);
 if(pointers.size===0)gesture=null;
 else if(gesture&&gesture.mode==='two')gesture.mode='multi';
 if(typeof e.pointerId==='number'&&typeof canvas.hasPointerCapture==='function'&&canvas.hasPointerCapture(e.pointerId))canvas.releasePointerCapture(e.pointerId);
}
function startPointer(e){
 if(!enabled)return;
 const pos=coords(e);if(!pos)return;
 e.preventDefault();
 if(!e.isTouch)canvas.setPointerCapture(e.pointerId);
 pointers.set(e.pointerId,{x:e.clientX,y:e.clientY});
 if(pointers.size===1){
  gesture={mode:'one',pointerId:e.pointerId,startX:e.clientX,startY:e.clientY,
   startPos:pos,lastPos:pos,moved:false,dragging:false,timer:null};
  sendMouse('move',pos);
  const currentGesture=gesture;
  currentGesture.timer=setTimeout(()=>{
   if(gesture===currentGesture&&gesture.mode==='one'&&!gesture.moved&&enabled){
    gesture.timer=null;gesture.dragging=true;sendMouse('down',gesture.startPos,'left');
   }
  },LONG_PRESS_MS);
 }else if(pointers.size===2){
  clearGestureTimer();
  if(gesture&&gesture.mode==='one'&&gesture.dragging)sendMouse('up',gesture.lastPos,'left');
  gesture={mode:'two',lastCentroid:pointerCentroid(),scrollX:0,scrollY:0};
 }else{
  clearGestureTimer();
  if(gesture&&gesture.mode==='one'&&gesture.dragging)sendMouse('up',gesture.lastPos,'left');
  gesture={mode:'multi'};
 }
}
function movePointer(e){
 const pointer=pointers.get(e.pointerId);
 if(!enabled||!pointer||!gesture)return;
 e.preventDefault();pointer.x=e.clientX;pointer.y=e.clientY;
 if(gesture.mode==='one'&&gesture.pointerId===e.pointerId){
  if(!gesture.moved&&Math.hypot(e.clientX-gesture.startX,e.clientY-gesture.startY)>MOVE_THRESHOLD){
   gesture.moved=true;clearGestureTimer();
  }
  const pos=coords(e,true);gesture.lastPos=pos;sendMouse('move',pos);
 }else if(gesture.mode==='two'&&pointers.size===2){
  const centroid=pointerCentroid();
  gesture.scrollX+=gesture.lastCentroid.x-centroid.x;
  gesture.scrollY+=gesture.lastCentroid.y-centroid.y;
  gesture.lastCentroid=centroid;
  const dx=Math.trunc(gesture.scrollX/SCROLL_PIXELS_PER_TICK);
  const dy=Math.trunc(gesture.scrollY/SCROLL_PIXELS_PER_TICK);
  if(dx||dy){
   gesture.scrollX-=dx*SCROLL_PIXELS_PER_TICK;gesture.scrollY-=dy*SCROLL_PIXELS_PER_TICK;
   send({type:'mouse',action:'scroll',dx,delta:dy});
  }
 }
}
function handleTouchEvent(event,handler,cancelled=false){
 for(const touch of event.changedTouches){
  handler({
   pointerId:'touch-'+touch.identifier,clientX:touch.clientX,clientY:touch.clientY,isTouch:true,
   preventDefault:()=>event.preventDefault()
  },cancelled);
 }
}
if(typeof window!=='undefined'&&typeof window.PointerEvent==='function'&&
 typeof canvas.setPointerCapture==='function'&&typeof canvas.hasPointerCapture==='function'){
 canvas.addEventListener('pointerdown',startPointer);
 canvas.addEventListener('pointermove',movePointer);
 canvas.addEventListener('pointerup',e=>finishPointer(e));
 canvas.addEventListener('pointercancel',e=>finishPointer(e,true));
 canvas.addEventListener('lostpointercapture',e=>finishPointer(e,true));
}else{
 canvas.addEventListener('touchstart',e=>handleTouchEvent(e,startPointer),{passive:false});
 document.addEventListener('touchmove',e=>handleTouchEvent(e,movePointer),{passive:false});
 document.addEventListener('touchend',e=>handleTouchEvent(e,finishPointer),{passive:false});
 document.addEventListener('touchcancel',e=>handleTouchEvent(e,finishPointer,true),{passive:false});
}
document.getElementById('fullscreen').onclick=async()=>{
 try{if(!document.fullscreenElement){await document.documentElement.requestFullscreen()}
 else{await document.exitFullscreen()}}
 catch(e){status('全画面表示に対応していません')}
};
document.addEventListener('fullscreenchange',()=>{
 const active=!!document.fullscreenElement;document.body.classList.toggle('fullscreen',active);
 document.getElementById('fullscreen').textContent=active?'全画面終了':'全画面表示';
});
canvas.addEventListener('contextmenu',e=>{e.preventDefault();if(enabled){const p=coords(e);send({type:'mouse',...p,action:'down',button:'right'});send({type:'mouse',...p,action:'up',button:'right'})}});
document.getElementById('sendtext').onclick=()=>{if(!enabled)return alert('先に遠隔操作をONにしてください');const v=document.getElementById('typing').value;send({type:'text',value:v});document.getElementById('typing').value=''};
document.querySelectorAll('[data-key]').forEach(b=>b.onclick=()=>{if(enabled)send({type:'key',key:b.dataset.key,action:'tap'})});
</script></body></html>"""

KEYBOARD_HTML = r"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=3,user-scalable=yes">
<title>Py Remote Desktop Keyboard</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#101318;color:#eee;font-family:system-ui,sans-serif}
header{padding:10px 14px;background:#202733;display:flex;justify-content:space-between;align-items:center}
main{padding:12px;max-width:1100px;margin:auto}.panel{display:grid;gap:12px}
input,button{font:inherit;border:0;border-radius:7px;padding:10px;color:#fff;background:#26313f}
button{font-weight:600;touch-action:manipulation;user-select:none;-webkit-user-select:none}
button:active,.key.active{background:#3979c9}.danger{background:#8b3030}
#login{max-width:420px;margin:40px auto}.panel{display:grid;gap:12px}.panel[hidden]{display:none}
.toolbar{display:flex;gap:8px;align-items:center;justify-content:space-between}
#status{font-size:13px;color:#b9c5d5}.keys{display:grid;gap:5px}
.key-row{display:flex;gap:4px;min-height:44px}
.key{position:relative;flex:1 1 0;min-width:0;padding:5px 2px;background:#252d38;box-shadow:0 2px 0 #090b0f}
.key.wide{flex-grow:1.6}.key.xwide{flex-grow:2.3}.key.space{flex-grow:5}
.key .sub{position:absolute;top:2px;left:4px;font-size:9px;color:#aab7c8}
.key .label{font-size:clamp(9px,2.4vw,14px)}
.board{display:grid;grid-template-columns:minmax(0,1fr) 230px;gap:12px;align-items:start}
.side{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.nav,.numpad{display:grid;gap:5px}
.nav .key,.numpad .key{min-height:44px}.blank{visibility:hidden}
.note{margin:0;color:#aab7c8;font-size:12px}
@media(max-width:680px){main{padding:8px}.board{grid-template-columns:1fr}.side{grid-template-columns:1.2fr 1fr}}
</style></head><body>
<header><b>Py Remote Desktop - Keyboard</b><span id="status">未接続</span></header>
<main>
<section id="login" class="panel"><h3>キーボードに接続</h3><input id="pw" type="password" placeholder="接続パスワード" autocomplete="current-password">
<button id="connect">接続する</button><p class="note">接続先PCで許可されるまでお待ちください。</p></section>
<section id="panel" class="panel" hidden>
<div class="toolbar"><button id="control">キーボード操作 ON</button><button class="danger" id="close">切断</button><span id="status2">操作 OFF</span></div>
<div class="board"><div id="mainKeys" class="keys"></div><div class="side"><div id="navKeys" class="nav"></div><div id="numpadKeys" class="numpad"></div></div></div>
<p class="note">修飾キー（Shift / Ctrl / Alt / Win）はタップしてから次のキーを押します。</p>
</section>
</main>
<script>
let ws=null,enabled=false;
const modifiers={shift:false,ctrl:false,alt:false,win:false};
const rows=[
 [{label:'Esc',key:'esc',size:'wide'}, {label:'F1',key:'f1'}, {label:'F2',key:'f2'}, {label:'F3',key:'f3'}, {label:'F4',key:'f4'},
  {label:'F5',key:'f5'}, {label:'F6',key:'f6'}, {label:'F7',key:'f7'}, {label:'F8',key:'f8'}, {label:'F9',key:'f9'},
  {label:'F10',key:'f10'}, {label:'F11',key:'f11'}, {label:'F12',key:'f12'}, {label:'PrtSc',key:'printscreen'},
  {label:'ScrLk',key:'scrolllock'}, {label:'Pause',key:'pause'}],
 [{label:'半角/全角',key:'kanji',size:'wide'}, {label:'1',sub:'ぬ',key:'1'}, {label:'2',sub:'ふ',key:'2'}, {label:'3',sub:'あ',key:'3'},
  {label:'4',sub:'う',key:'4'}, {label:'5',sub:'え',key:'5'}, {label:'6',sub:'お',key:'6'}, {label:'7',sub:'や',key:'7'},
  {label:'8',sub:'ゆ',key:'8'}, {label:'9',sub:'よ',key:'9'}, {label:'0',sub:'わ',key:'0'}, {label:'-',sub:'ほ',key:'-'},
  {label:'^',sub:'へ',key:'^'}, {label:'¥',sub:'ー',key:'\\'}, {label:'Backspace',key:'backspace',size:'xwide'}],
 [{label:'Tab',key:'tab',size:'wide'}, {label:'Q',sub:'た',key:'q'}, {label:'W',sub:'て',key:'w'}, {label:'E',sub:'い',key:'e'},
  {label:'R',sub:'す',key:'r'}, {label:'T',sub:'か',key:'t'}, {label:'Y',sub:'ん',key:'y'}, {label:'U',sub:'な',key:'u'},
  {label:'I',sub:'に',key:'i'}, {label:'O',sub:'ら',key:'o'}, {label:'P',sub:'せ',key:'p'}, {label:'@',sub:'゛',key:'@'},
  {label:'[',sub:'゜',key:'['}, {label:'Enter',key:'enter',size:'xwide'}],
 [{label:'Caps',key:'capslock',size:'xwide'}, {label:'A',sub:'ち',key:'a'}, {label:'S',sub:'と',key:'s'}, {label:'D',sub:'し',key:'d'},
  {label:'F',sub:'は',key:'f'}, {label:'G',sub:'き',key:'g'}, {label:'H',sub:'く',key:'h'}, {label:'J',sub:'ま',key:'j'},
  {label:'K',sub:'の',key:'k'}, {label:'L',sub:'り',key:'l'}, {label:';',sub:'れ',key:';'}, {label:':',sub:'け',key:':'},
  {label:']',sub:'む',key:']'}],
 [{label:'Shift',key:'shift',modifier:'shift',size:'xwide'}, {label:'Z',sub:'つ',key:'z'}, {label:'X',sub:'さ',key:'x'},
  {label:'C',sub:'そ',key:'c'}, {label:'V',sub:'ひ',key:'v'}, {label:'B',sub:'こ',key:'b'}, {label:'N',sub:'み',key:'n'},
  {label:'M',sub:'も',key:'m'}, {label:',',sub:'ね',key:','}, {label:'.',sub:'る',key:'.'}, {label:'/',sub:'め',key:'/'},
  {label:'\\',sub:'ろ',key:'\\'}, {label:'Shift',key:'shift',modifier:'shift',size:'xwide'}],
 [{label:'Ctrl',key:'ctrl',modifier:'ctrl',size:'wide'}, {label:'Win',key:'win',modifier:'win'}, {label:'Alt',key:'alt',modifier:'alt'},
  {label:'無変換',key:'non_convert',size:'wide'}, {label:'Space',key:'space',size:'space'}, {label:'変換',key:'convert',size:'wide'},
  {label:'かな',key:'kana'}, {label:'Alt',key:'alt',modifier:'alt'}, {label:'Ctrl',key:'ctrl',modifier:'ctrl',size:'wide'}]
];
const navRows=[
 [{label:'Ins',key:'insert'}, {label:'Home',key:'home'}, {label:'PgUp',key:'pageup'}],
 [{label:'Del',key:'delete'}, {label:'End',key:'end'}, {label:'PgDn',key:'pagedown'}],
 [{label:'',key:null}, {label:'↑',key:'up'}, {label:'',key:null}],
 [{label:'←',key:'left'}, {label:'↓',key:'down'}, {label:'→',key:'right'}]
];
const numpadRows=[
 [{label:'Num',key:'numlock'}, {label:'/',key:'/'}, {label:'*',key:'*'}, {label:'-',key:'-'}],
 [{label:'7',key:'7'}, {label:'8',key:'8'}, {label:'9',key:'9'}, {label:'+',key:'+'}],
 [{label:'4',key:'4'}, {label:'5',key:'5'}, {label:'6',key:'6'}, {label:'+',key:'+'}],
 [{label:'1',key:'1'}, {label:'2',key:'2'}, {label:'3',key:'3'}, {label:'Enter',key:'enter'}],
 [{label:'0',key:'0',size:'wide'}, {label:'.',key:'.'}, {label:'',key:null}]
];
const status=text=>document.getElementById('status').textContent=text;
function send(message){if(ws&&ws.readyState===1)ws.send(JSON.stringify(message))}
function createKey(item){
 const button=document.createElement('button');button.type='button';button.className='key '+(item.size||'');
 if(item.modifier)button.dataset.modifier=item.modifier;
 const label=document.createElement('span');label.className='label';label.textContent=item.label;button.appendChild(label);
 if(item.sub){const sub=document.createElement('small');sub.className='sub';sub.textContent=item.sub;button.appendChild(sub)}
 if(item.key===null){button.classList.add('blank');button.disabled=true;return button}
 button.onclick=()=>{
  if(!enabled)return;
  if(item.modifier){
   modifiers[item.modifier]=!modifiers[item.modifier];button.classList.toggle('active',modifiers[item.modifier]);return;
  }
  send({type:'key',action:'tap',key:item.key,shift:modifiers.shift,ctrl:modifiers.ctrl,alt:modifiers.alt,win:modifiers.win});
  for(const name of Object.keys(modifiers)){
   modifiers[name]=false;
   document.querySelectorAll(`[data-modifier="${name}"]`).forEach(key=>key.classList.remove('active'));
  }
 };
 return button;
}
function renderRows(container,definitions){
 for(const row of definitions){
  const element=document.createElement('div');element.className='key-row';
  for(const item of row)element.appendChild(createKey(item));
  container.appendChild(element);
 }
}
renderRows(document.getElementById('mainKeys'),rows);
renderRows(document.getElementById('navKeys'),navRows);
renderRows(document.getElementById('numpadKeys'),numpadRows);
document.getElementById('connect').onclick=()=>{
 const password=document.getElementById('pw').value;
 if(!password){status('パスワードを入力してください');return}
 const scheme=location.protocol==='https:'?'wss':'ws';
 ws=new WebSocket(`${scheme}://${location.host}/ws`);
 status('接続中…');
 ws.onopen=()=>send({type:'auth',password});
 ws.onmessage=event=>{
  if(typeof event.data!=='string')return;
  let message;try{message=JSON.parse(event.data)}catch{return}
  if(message.type==='auth_result'){
   if(!message.ok){status(message.message||'認証失敗');ws.close();return}
   document.getElementById('login').hidden=true;document.getElementById('panel').hidden=false;status('接続済み（操作 OFF）');
  }else if(message.type==='status')status(message.message);
  else if(message.type==='input_error')status(message.message||'キー入力に失敗しました');
 };
 ws.onclose=()=>{
  enabled=false;for(const name of Object.keys(modifiers))modifiers[name]=false;
  document.querySelectorAll('[data-modifier]').forEach(key=>key.classList.remove('active'));
  document.getElementById('control').textContent='キーボード操作 ON';
  document.getElementById('status2').textContent='操作 OFF';
  document.getElementById('login').hidden=false;document.getElementById('panel').hidden=true;status('切断');
 };
 ws.onerror=()=>status('通信エラー');
};
document.getElementById('control').onclick=()=>{
 enabled=!enabled;send({type:'control',enabled});
 document.getElementById('control').textContent=enabled?'キーボード操作 OFF':'キーボード操作 ON';
 document.getElementById('status2').textContent=enabled?'操作 ON':'操作 OFF';
 if(!enabled){
  for(const name of Object.keys(modifiers))modifiers[name]=false;
  document.querySelectorAll('[data-modifier]').forEach(key=>key.classList.remove('active'));
 }
};
document.getElementById('close').onclick=()=>{if(ws)ws.close()};
</script></body></html>"""

class MobileWebServer(QThread):
    status = Signal(str)
    approval = Signal(str)
    def __init__(self, password, port, parent=None):
        super().__init__(parent)
        self.password=password; self.port=port; self.running=True
        self.loop=None; self.runner=None; self.approval_event=threading.Event()
        self.approved=False; self.mouse=MouseController(); self.keyboard=KeyboardController()
        self.clients=set(); self.clients_lock=threading.Lock()

    def decide(self, allowed):
        self.approved=bool(allowed); self.approval_event.set()

    def stop(self):
        self.running = False
        # Wake any connection handler waiting for the user's approval.
        self.approval_event.set()

    def broadcast_frame(self, data):
        with self.clients_lock:
            clients=list(self.clients)
        for ws in clients:
            try:
                import asyncio
                asyncio.run_coroutine_threadsafe(ws.send_bytes(data), self.loop)
            except Exception: pass

    def capture_audio(self, ws, loop, stop_event, send_lock):
        import asyncio

        async def send_audio(packet):
            if ws.closed or not ws.get("audio",False): return
            async with send_lock:
                if not ws.closed and ws.get("audio",False): await ws.send_bytes(packet)

        async def send_error(message):
            if ws.closed: return
            async with send_lock:
                if not ws.closed: await ws.send_json({"type":"audio_error","message":message})

        try:
            speaker=sc.default_speaker()
            loopback=sc.get_microphone(id=str(speaker.name),include_loopback=True)
            channel_info=loopback.channels
            available_channels=channel_info if isinstance(channel_info,int) else len(channel_info)
            channels=[0,1] if available_channels>=2 else None
            sample_rate=48000
            with loopback.recorder(samplerate=sample_rate,channels=channels,blocksize=4096) as recorder:
                while self.running and not stop_event.is_set():
                    samples=np.asarray(recorder.record(numframes=960),dtype=np.float32)
                    if samples.size==0: continue
                    if samples.ndim==1: samples=samples[:,None]
                    if samples.shape[1]==1: samples=np.repeat(samples,2,axis=1)
                    elif samples.shape[1]>2: samples=samples[:,:2]
                    pcm=(np.clip(np.nan_to_num(samples),-1,1)*32767).astype("<i2").tobytes()
                    packet=b"AUD0"+struct.pack("<IBB",sample_rate,2,0)+pcm
                    future=asyncio.run_coroutine_threadsafe(send_audio(packet),loop)
                    future.result(timeout=3)
        except Exception as error:
            if stop_event.is_set() or not self.running or ws.closed: return
            message="音声キャプチャエラー: "+str(error)
            self.status.emit(message)
            try:
                future=asyncio.run_coroutine_threadsafe(send_error(message),loop)
                future.result(timeout=2)
            except Exception as notify_error:
                if self.running and not ws.closed:
                    self.status.emit("音声エラー通知に失敗: "+str(notify_error))

    def run(self):
        import asyncio
        from aiohttp import web
        async def index(request):
            return web.Response(text=MOBILE_HTML, content_type="text/html")
        async def websocket_handler(request):
            ws=web.WebSocketResponse(max_msg_size=1024*1024)
            await ws.prepare(request)
            try:
                first=await asyncio.wait_for(ws.receive_json(), timeout=20)
                if first.get("type")!="auth" or not secrets.compare_digest(str(first.get("password","")),self.password):
                    await ws.send_json({"type":"auth_result","ok":False,"message":"パスワードが違います"})
                    await ws.close(); return ws
                self.approval_event.clear(); self.approved=False
                self.approval.emit(f"スマホ {request.remote} から接続要求")
                self.status.emit(f"スマホ {request.remote} の承認待ち")
                approved=await asyncio.to_thread(self.approval_event.wait,60)
                if not approved or not self.approved:
                    await ws.send_json({"type":"auth_result","ok":False,"message":"接続が拒否またはタイムアウトしました"})
                    await ws.close(); return ws
                await ws.send_json({
                    "type":"auth_result","ok":True,
                    "certificate_fingerprint":certificate_fingerprint(),
                    "certificate_pem":CERT_FILE.read_text(encoding="ascii")
                })
                ws["control"]=False; ws["audio"]=False
                send_lock=asyncio.Lock()
                async def send_bytes(data):
                    if not ws.closed:
                        async with send_lock:
                            if not ws.closed: await ws.send_bytes(data)
                async def send_json(data):
                    if not ws.closed:
                        async with send_lock:
                            if not ws.closed: await ws.send_json(data)
                audio_stop_event=None; audio_thread=None
                async def set_audio_enabled(enabled):
                    nonlocal audio_stop_event,audio_thread
                    if enabled:
                        if audio_thread and audio_thread.is_alive():
                            if audio_stop_event and not audio_stop_event.is_set():
                                ws["audio"]=True
                                return
                            await asyncio.to_thread(audio_thread.join,1)
                        if audio_thread and audio_thread.is_alive():
                            await send_json({"type":"audio_error","message":"音声キャプチャの停止中です。少し待ってから再度お試しください。"})
                            return
                        audio_stop_event=threading.Event()
                        ws["audio"]=True
                        audio_thread=threading.Thread(
                            target=self.capture_audio,
                            args=(ws,self.loop,audio_stop_event,send_lock),
                            daemon=True
                        )
                        audio_thread.start()
                    else:
                        ws["audio"]=False
                        if audio_stop_event: audio_stop_event.set()
                        if audio_thread and audio_thread.is_alive():
                            await asyncio.to_thread(audio_thread.join,2)
                        if audio_thread and not audio_thread.is_alive():
                            audio_thread=None; audio_stop_event=None
                with self.clients_lock: self.clients.add(ws)
                self.status.emit(f"スマホ接続中: {request.remote}")
                async def capture():
                    with mss.MSS() as sct:
                        mon=sct.monitors[1]
                        while not ws.closed and self.running:
                            t=time.time()
                            frame=np.array(sct.grab(mon))
                            frame=cv2.cvtColor(frame,cv2.COLOR_BGRA2BGR)
                            h,w=frame.shape[:2]; scale=min(1.0,2560/w,1440/h)
                            if scale<1: frame=cv2.resize(frame,(int(w*scale),int(h*scale)),interpolation=cv2.INTER_AREA)
                            ok,enc=cv2.imencode(".jpg",frame,[cv2.IMWRITE_JPEG_QUALITY,88])
                            if ok: await send_bytes(enc.tobytes())
                            await asyncio.sleep(max(0,1/20-(time.time()-t)))
                cap=asyncio.create_task(capture())
                try:
                    async for msg in ws:
                        if msg.type!=web.WSMsgType.TEXT: continue
                        try: data=json.loads(msg.data)
                        except Exception: continue
                        typ=data.get("type")
                        if typ=="control": ws["control"]=bool(data.get("enabled"))
                        elif typ=="audio": await set_audio_enabled(bool(data.get("enabled")))
                        elif typ=="mouse" and ws.get("control",False):
                            if "x" in data and "y" in data:
                                with mss.MSS() as sct:
                                    mon=sct.monitors[1]
                                    x=max(0,min(mon["width"]-1,int(float(data["x"])*mon["width"])))
                                    y=max(0,min(mon["height"]-1,int(float(data["y"])*mon["height"])))
                                self.mouse.position=(x,y)
                            btn={"left":Button.left,"right":Button.right,"middle":Button.middle}.get(data.get("button"))
                            act=data.get("action")
                            if btn and act=="down": self.mouse.press(btn)
                            elif btn and act=="up": self.mouse.release(btn)
                            elif act=="scroll": self.mouse.scroll(int(data.get("dx",0)),int(data.get("delta",0)))
                        elif typ=="key" and ws.get("control",False):
                            key=resolve_key(str(data.get("key","")))
                            if data.get("action")=="tap":
                                self.keyboard.press(key); self.keyboard.release(key)
                        elif typ=="text" and ws.get("control",False):
                            for ch in str(data.get("value",""))[:500]:
                                try: self.keyboard.type(ch)
                                except Exception: pass
                finally:
                    await set_audio_enabled(False)
                    cap.cancel()
                    try:
                        await cap
                    except asyncio.CancelledError:
                        pass
                    with self.clients_lock:
                        self.clients.discard(ws)
                    self.status.emit("スマホ切断")
            except Exception as e:
                self.status.emit("スマホ接続エラー: "+str(e))
            finally:
                if not ws.closed: await ws.close()
            return ws
        async def main():
            app=web.Application()
            app.router.add_get("/",index); app.router.add_get("/ws",websocket_handler)
            self.runner=web.AppRunner(app); await self.runner.setup()
            site=web.TCPSite(self.runner,"0.0.0.0",self.port,ssl_context=self.ssl_context)
            await site.start()
            self.status.emit(f"スマホ用HTTPS待受中 :{self.port}")
            while self.running: await asyncio.sleep(.5)
            await self.runner.cleanup()
        try:
            create_certificate()
            self.ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ssl_context.minimum_version=ssl.TLSVersion.TLSv1_2
            self.ssl_context.load_cert_chain(str(CERT_FILE),str(KEY_FILE))
            self.loop=asyncio.new_event_loop(); asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(main())
        except Exception as e: self.status.emit("スマホサーバーエラー: "+str(e))
        finally:
            if self.loop:
                try:
                    pending = asyncio.all_tasks(self.loop)
                    for task in pending:
                        task.cancel()
                    if pending:
                        self.loop.run_until_complete(
                            asyncio.gather(*pending, return_exceptions=True)
                        )
                except Exception:
                    pass
                self.loop.close()


class KeyboardWebServer(QThread):
    status = Signal(str)
    approval = Signal(str)

    def __init__(self, password, port, parent=None):
        super().__init__(parent)
        self.password=password; self.port=port; self.running=True
        self.loop=None; self.runner=None; self.approval_event=threading.Event()
        self.approved=False; self.keyboard=KeyboardController()

    def decide(self, allowed):
        self.approved=bool(allowed); self.approval_event.set()

    def stop(self):
        self.running=False
        self.approval_event.set()

    def run(self):
        import asyncio
        from aiohttp import web

        async def index(request):
            return web.Response(text=KEYBOARD_HTML,content_type="text/html")

        async def websocket_handler(request):
            ws=web.WebSocketResponse(max_msg_size=1024*1024)
            await ws.prepare(request)
            pressed_keys=set()
            try:
                first=await asyncio.wait_for(ws.receive_json(),timeout=20)
                if first.get("type")!="auth" or not secrets.compare_digest(str(first.get("password","")),self.password):
                    await ws.send_json({"type":"auth_result","ok":False,"message":"パスワードが違います"})
                    await ws.close(); return ws
                self.approval_event.clear(); self.approved=False
                self.approval.emit(f"キーボード専用 {request.remote} から接続要求")
                self.status.emit(f"キーボード接続承認待ち: {request.remote}")
                approved=await asyncio.to_thread(self.approval_event.wait,60)
                if not approved or not self.approved:
                    await ws.send_json({"type":"auth_result","ok":False,"message":"接続が拒否またはタイムアウトしました"})
                    await ws.close(); return ws
                await ws.send_json({
                    "type":"auth_result","ok":True,
                    "certificate_fingerprint":certificate_fingerprint(),
                    "certificate_pem":CERT_FILE.read_text(encoding="ascii")
                })
                ws["control"]=False
                self.status.emit(f"キーボード接続中: {request.remote}")
                async for msg in ws:
                    if msg.type!=web.WSMsgType.TEXT: continue
                    try: data=json.loads(msg.data)
                    except Exception: continue
                    typ=data.get("type")
                    if typ=="control":
                        ws["control"]=bool(data.get("enabled"))
                        if not ws["control"]:
                            for key in list(pressed_keys):
                                try: self.keyboard.release(key)
                                except Exception as error: self.status.emit("キー解放エラー: "+str(error))
                                pressed_keys.discard(key)
                    elif typ=="key" and ws.get("control",False):
                        key=resolve_key(str(data.get("key","")))
                        action=data.get("action")
                        try:
                            if action=="down":
                                self.keyboard.press(key); pressed_keys.add(key)
                            elif action=="up":
                                if key in pressed_keys:
                                    self.keyboard.release(key); pressed_keys.discard(key)
                            elif action=="tap":
                                modifiers=[resolve_key(name) for name in ("ctrl","alt","shift","win") if data.get(name)]
                                pressed_modifiers=[]
                                key_pressed=False
                                try:
                                    for modifier in modifiers:
                                        self.keyboard.press(modifier); pressed_modifiers.append(modifier)
                                    self.keyboard.press(key)
                                    key_pressed=True
                                finally:
                                    try:
                                        if key_pressed: self.keyboard.release(key)
                                    finally:
                                        for modifier in reversed(pressed_modifiers):
                                            try: self.keyboard.release(modifier)
                                            except Exception as error: self.status.emit("修飾キー解放エラー: "+str(error))
                        except Exception as error:
                            message="キー入力に失敗しました: "+str(error)
                            self.status.emit(message)
                            if not ws.closed: await ws.send_json({"type":"input_error","message":message})
            except Exception as error:
                self.status.emit("キーボード接続エラー: "+str(error))
            finally:
                for key in list(pressed_keys):
                    try: self.keyboard.release(key)
                    except Exception as error: self.status.emit("キー解放エラー: "+str(error))
                if not ws.closed: await ws.close()
                self.status.emit("キーボード切断")
            return ws

        async def main():
            app=web.Application()
            app.router.add_get("/",index); app.router.add_get("/ws",websocket_handler)
            self.runner=web.AppRunner(app); await self.runner.setup()
            site=web.TCPSite(self.runner,"0.0.0.0",self.port,ssl_context=self.ssl_context)
            await site.start()
            self.status.emit(f"キーボード専用HTTPS待受中 :{self.port}")
            while self.running: await asyncio.sleep(.5)
            await self.runner.cleanup()

        try:
            create_certificate()
            self.ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ssl_context.minimum_version=ssl.TLSVersion.TLSv1_2
            self.ssl_context.load_cert_chain(str(CERT_FILE),str(KEY_FILE))
            self.loop=asyncio.new_event_loop(); asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(main())
        except Exception as error:
            if self.running: self.status.emit("キーボードサーバーエラー: "+str(error))
        finally:
            if self.loop:
                try:
                    pending=asyncio.all_tasks(self.loop)
                    for task in pending: task.cancel()
                    if pending: self.loop.run_until_complete(asyncio.gather(*pending,return_exceptions=True))
                except Exception:
                    pass
                self.loop.close()


class MainWindow(QMainWindow):
    approval_request = Signal(str)
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Py Remote Desktop")
        self.resize(1100, 760)
        self.host_server = None
        self.mobile_server = None
        self.keyboard_server = None
        self.client = None
        self.fullscreen_before = None
        self.settings = QSettings("PyRemoteDesktop", "PyRemoteDesktop")
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)
        self.build_host_tab()
        self.build_client_tab()
        self.approval_request.connect(self.ask_approval)
        QTimer.singleShot(0, self.auto_fill_certificate)

    def build_host_tab(self):
        page = QWidget(); layout = QVBoxLayout(page)
        group = QGroupBox("このPCを操作してもらう（ホスト）")
        form = QFormLayout(group)
        self.host_password = QLineEdit(); self.host_password.setEchoMode(QLineEdit.Password)
        self.host_password.setPlaceholderText("8文字以上の強いパスワード")
        self.port = QSpinBox(); self.port.setRange(1024,65533); self.port.setValue(DEFAULT_PORT)
        self.show_pw = QCheckBox("パスワードを表示")
        self.show_pw.toggled.connect(lambda v: self.host_password.setEchoMode(QLineEdit.Normal if v else QLineEdit.Password))
        self.host_start = QPushButton("ホストを開始")
        self.host_stop = QPushButton("停止"); self.host_stop.setEnabled(False)
        self.host_status = QLabel("停止中")
        self.local_address = QLabel(f"LANアドレス: {get_local_ip()}:{DEFAULT_PORT}")
        self.mobile_address = QLabel(f"スマホURL: https://{get_local_ip()}:{DEFAULT_PORT+1}/")
        self.keyboard_address = QLabel(f"キーボードURL: https://{get_local_ip()}:{DEFAULT_PORT+2}/")
        self.fp_label = QLineEdit(); self.fp_label.setReadOnly(True)
        self.fp_label.setPlaceholderText("ホスト開始後に表示")
        self.copy_fp = QPushButton("SHA-256をコピー")
        self.export_cert = QPushButton("証明書を保存")
        self.copy_fp.setEnabled(False)
        self.export_cert.setEnabled(False)
        self.copy_fp.clicked.connect(self.copy_fingerprint)
        self.export_cert.clicked.connect(self.export_certificate)
        form.addRow("接続パスワード", self.host_password)
        form.addRow("", self.show_pw)
        form.addRow("ポート", self.port)
        form.addRow("PC接続情報", self.local_address)
        form.addRow("スマホ接続URL", self.mobile_address)
        form.addRow("キーボード専用URL", self.keyboard_address)
        form.addRow("証明書SHA-256", self.fp_label)
        form.addRow(self.copy_fp, self.export_cert)
        form.addRow(self.host_start, self.host_stop)
        form.addRow("状態", self.host_status)
        layout.addWidget(group)
        note = QLabel("接続先には、LANアドレスまたはグローバルIP、ポート、パスワード、証明書SHA-256を伝えてください。スマホURLはPC接続ポート+1、キーボード専用URLは+2です。インターネット接続には各TCPポートの転送が必要です。")
        note.setWordWrap(True); layout.addWidget(note); layout.addStretch()
        self.host_start.clicked.connect(self.start_host)
        self.host_stop.clicked.connect(self.stop_host)
        self.tabs.addTab(page, "ホスト")

    def build_client_tab(self):
        page = QWidget(); layout = QVBoxLayout(page)
        group = QGroupBox("相手のPCに接続する（クライアント）")
        form = QFormLayout(group)
        self.remote_host = QLineEdit(); self.remote_host.setPlaceholderText("例: 192.168.1.10 または グローバルIP")
        self.remote_port = QSpinBox(); self.remote_port.setRange(1,65535); self.remote_port.setValue(DEFAULT_PORT)
        self.remote_password = QLineEdit(); self.remote_password.setEchoMode(QLineEdit.Password)
        self.remote_fp = QLineEdit(); self.remote_fp.setPlaceholderText("ホストに表示されたSHA-256を貼り付け")
        self.import_cert = QPushButton("証明書ファイルから読み込む")
        self.auto_cert = QPushButton("証明書を自動入力")
        self.import_cert.clicked.connect(self.import_certificate)
        self.auto_cert.clicked.connect(lambda: self.auto_fill_certificate(show_result=True))
        self.connect_btn = QPushButton("接続")
        self.disconnect_btn = QPushButton("切断"); self.disconnect_btn.setEnabled(False)
        self.client_status = QLabel("未接続")
        form.addRow("接続先アドレス", self.remote_host)
        form.addRow("ポート", self.remote_port)
        form.addRow("パスワード", self.remote_password)
        form.addRow("証明書SHA-256", self.remote_fp)
        form.addRow("", self.import_cert)
        form.addRow("", self.auto_cert)
        form.addRow(self.connect_btn, self.disconnect_btn)
        form.addRow("状態", self.client_status)
        layout.addWidget(group)
        self.client_group = group
        toolbar_widget = QWidget()
        toolbar = QHBoxLayout(toolbar_widget)
        toolbar.setContentsMargins(0, 0, 0, 0)
        self.control_check = QCheckBox("遠隔操作を有効にする")
        self.control_check.setEnabled(False)
        self.control_check.toggled.connect(self.toggle_control)
        toolbar.addWidget(self.control_check)
        toolbar.addWidget(QLabel("※無効時は画面を見るだけです"))
        self.maximize_btn = QPushButton("ウィンドウ最大化")
        self.fullscreen_btn = QPushButton("画面を全画面表示")
        self.maximize_btn.clicked.connect(self.toggle_maximized)
        self.fullscreen_btn.clicked.connect(self.toggle_fullscreen)
        toolbar.addWidget(self.maximize_btn)
        toolbar.addWidget(self.fullscreen_btn)
        self.client_toolbar = toolbar_widget
        layout.addWidget(toolbar_widget)
        self.screen = ScreenView()
        self.screen.input_event.connect(self.send_input)
        layout.addWidget(self.screen, 1)
        self.connect_btn.clicked.connect(self.connect_remote)
        self.disconnect_btn.clicked.connect(self.disconnect_remote)
        self.tabs.addTab(page, "接続")

    def start_host(self):
        password = self.host_password.text()
        if len(password) < 8:
            QMessageBox.warning(self, "確認", "パスワードは8文字以上にしてください。")
            return
        self.host_server = HostServer(password, self.port.value())
        self.host_server.status.connect(self.host_status.setText)
        self.host_server.approval.connect(self.approval_request.emit)
        self.host_server.fingerprint.connect(self.fp_label.setText)
        self.host_server.start()
        self.mobile_server = MobileWebServer(password, self.port.value()+1)
        self.mobile_server.status.connect(self.host_status.setText)
        self.mobile_server.approval.connect(self.approval_request.emit)
        self.mobile_server.start()
        self.keyboard_server = KeyboardWebServer(password, self.port.value()+2)
        self.keyboard_server.status.connect(self.host_status.setText)
        self.keyboard_server.approval.connect(self.approval_request.emit)
        self.keyboard_server.start()
        self.host_start.setEnabled(False); self.host_stop.setEnabled(True)
        self.local_address.setText(f"LANアドレス: {get_local_ip()}:{self.port.value()}")
        self.mobile_address.setText(f"スマホURL: https://{get_local_ip()}:{self.port.value()+1}/")
        self.keyboard_address.setText(f"キーボードURL: https://{get_local_ip()}:{self.port.value()+2}/")
        self.copy_fp.setEnabled(True)
        self.export_cert.setEnabled(True)

    def stop_host(self):
        threads = [t for t in (self.host_server, self.mobile_server, self.keyboard_server) if t is not None]
        for thread in threads:
            thread.stop()

        all_stopped = True
        for thread in threads:
            if not thread.wait(7000):
                all_stopped = False

        if not all_stopped:
            self.host_status.setText("停止処理中")
            QMessageBox.warning(
                self, "停止待ち",
                "サーバースレッドがまだ終了していません。"
                "処理が終わるまでアプリを閉じず、もう一度「停止」を押してください。"
            )
            return False

        self.host_server = None
        self.mobile_server = None
        self.keyboard_server = None
        self.host_start.setEnabled(True)
        self.host_stop.setEnabled(False)
        self.copy_fp.setEnabled(False)
        self.export_cert.setEnabled(False)
        self.host_status.setText("停止中")
        return True

    def ask_approval(self, text):
        answer = QMessageBox.question(self, "接続許可", text + "\n接続を許可しますか？",
                                      QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if text.startswith("キーボード専用"):
            if self.keyboard_server: self.keyboard_server.decide(answer == QMessageBox.Yes)
        elif text.startswith("スマホ"):
            if self.mobile_server: self.mobile_server.decide(answer == QMessageBox.Yes)
        else:
            if self.host_server: self.host_server.decide(answer == QMessageBox.Yes)

    def copy_fingerprint(self):
        fingerprint = self.fp_label.text().strip()
        if not fingerprint:
            QMessageBox.warning(self, "証明書", "ホストを開始して証明書のフィンガープリントを生成してください。")
            return
        QApplication.clipboard().setText(fingerprint)
        QMessageBox.information(self, "証明書", "証明書のSHA-256をクリップボードにコピーしました。")

    def export_certificate(self):
        if not CERT_FILE.exists():
            QMessageBox.warning(self, "証明書", "ホスト証明書がまだ作成されていません。")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "ホスト証明書を保存", "PyRemoteDesktop-host-cert.pem",
            "PEM証明書 (*.pem);;すべてのファイル (*.*)"
        )
        if not path:
            return
        try:
            Path(path).write_bytes(CERT_FILE.read_bytes())
            fingerprint = certificate_fingerprint()
            self.settings.setValue("last_certificate_path", str(path))
            self.settings.setValue("last_certificate_fingerprint", fingerprint)
            QMessageBox.information(self, "証明書", f"証明書を保存しました。\n{path}")
        except Exception as error:
            QMessageBox.warning(self, "証明書", f"証明書の保存に失敗しました。\n{error}")

    def connect_remote(self):
        host = self.remote_host.text().strip()
        port = self.remote_port.value()
        if not host or not self.remote_password.text():
            QMessageBox.warning(self, "入力不足", "接続先とパスワードを入力してください。"); return

        fingerprint = normalize_fingerprint(self.remote_fp.text())
        if not fingerprint:
            saved = normalize_fingerprint(
                self.settings.value(f"known_certificate/{host}/{port}", "")
            )
            if saved:
                fingerprint = saved
                self.remote_fp.setText(saved)

        self.client = ClientConnection(host, port,
                                       self.remote_password.text(), fingerprint)
        self.client.status.connect(self.on_client_status)
        self.client.frame.connect(self.screen.set_frame)
        self.client.disconnected.connect(self.on_disconnected)
        self.client.certificate.connect(
            lambda fingerprint, pem: self.receive_host_certificate(host, port, fingerprint, pem)
        )
        self.client.start()
        self.connect_btn.setEnabled(False); self.disconnect_btn.setEnabled(True)

    def import_certificate(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "ホスト証明書を選択", "",
            "PEM証明書 (*.pem *.crt *.cer);;すべてのファイル (*.*)"
        )
        if not path:
            return
        try:
            pem = Path(path).read_bytes()
            fingerprint = fingerprint_from_pem(pem)
            self.remote_fp.setText(fingerprint)
            self.settings.setValue("last_certificate_path", str(path))
            self.settings.setValue("last_certificate_fingerprint", fingerprint)
            QMessageBox.information(self, "証明書", "証明書からフィンガープリントを読み込みました。")
        except Exception as error:
            QMessageBox.warning(self, "証明書", f"有効なPEM証明書を読み込めませんでした。\n{error}")

    def receive_host_certificate(self, host, port, fingerprint, pem):
        fingerprint = normalize_fingerprint(fingerprint)
        if not fingerprint:
            return
        self.remote_fp.setText(fingerprint)
        previous = normalize_fingerprint(
            self.settings.value(f"known_certificate/{host}/{port}", "")
        )
        self.settings.setValue(f"known_certificate/{host}/{port}", fingerprint)
        self.settings.setValue("last_certificate_fingerprint", fingerprint)
        if pem:
            trusted_dir = APP_DIR / "trusted_certificates"
            trusted_dir.mkdir(parents=True, exist_ok=True)
            safe_name = hashlib.sha256(f"{host}:{port}".encode("utf-8")).hexdigest()[:16]
            trusted_file = trusted_dir / f"{safe_name}.pem"
            try:
                trusted_file.write_text(pem, encoding="ascii")
                self.settings.setValue(f"trusted_certificate_path/{host}/{port}", str(trusted_file))
            except Exception:
                pass
        if previous and previous != fingerprint:
            self.client_status.setText("証明書が変更されています")

    def auto_fill_certificate(self, show_result=False):
        candidates = []

        clipboard_fp = normalize_fingerprint(
            QApplication.clipboard().text()
        )
        if clipboard_fp:
            self.remote_fp.setText(clipboard_fp)
            if show_result:
                QMessageBox.information(
                    self, "証明書",
                    "クリップボードのSHA-256を自動入力しました。"
                )
            return

        host = self.remote_host.text().strip()
        port = self.remote_port.value()
        if host:
            trusted_path = str(
                self.settings.value(
                    f"trusted_certificate_path/{host}/{port}", ""
                )
            ).strip()
            if trusted_path:
                candidates.append(Path(trusted_path))

        last_path = str(self.settings.value("last_certificate_path", "")).strip()
        if last_path:
            candidates.append(Path(last_path))

        for folder_name in ("Downloads", "Desktop", "Documents"):
            folder = Path.home() / folder_name
            if not folder.exists():
                continue
            for suffix in ("*.pem", "*.crt", "*.cer"):
                candidates.extend(
                    path for path in folder.glob(suffix)
                    if "pyremotedesktop" in path.name.lower()
                    or "host-cert" in path.name.lower()
                    or "host_cert" in path.name.lower()
                )

        seen = set()
        for candidate in candidates:
            try:
                path = candidate.resolve()
            except OSError:
                continue
            if str(path) in seen or not path.is_file():
                continue
            seen.add(str(path))
            try:
                fingerprint = fingerprint_from_pem(path.read_bytes())
                self.remote_fp.setText(fingerprint)
                self.settings.setValue("last_certificate_path", str(path))
                self.settings.setValue("last_certificate_fingerprint", fingerprint)
                if show_result:
                    QMessageBox.information(
                        self, "証明書",
                        f"証明書を自動入力しました。\n{path}"
                    )
                return
            except Exception:
                continue

        saved_fp = normalize_fingerprint(
            self.settings.value("last_certificate_fingerprint", "")
        )
        if saved_fp:
            self.remote_fp.setText(saved_fp)
            if show_result:
                QMessageBox.information(
                    self, "証明書",
                    "直前に使用した証明書のSHA-256を自動入力しました。"
                )
            return

        if show_result:
            QMessageBox.information(
                self, "証明書",
                "自動入力できる証明書またはSHA-256が見つかりませんでした。\n"
                "「証明書ファイルから読み込む」を使用してください。"
            )

    def on_client_status(self, message):
        self.client_status.setText(message)
        if message == "接続完了":
            self.control_check.setEnabled(True)
            if self.client:
                try: self.client.send({"type":"control", "enabled": self.control_check.isChecked()})
                except Exception: pass

    def disconnect_remote(self):
        if self.client:
            self.client.stop()
            if not self.client.wait(7000):
                self.client_status.setText("切断処理中")
                QMessageBox.warning(
                    self, "切断待ち",
                    "接続スレッドがまだ終了していません。少し待ってから再度切断してください。"
                )
                return False
            self.client = None
        self.on_disconnected()
        return True

    def on_disconnected(self):
        self.connect_btn.setEnabled(True); self.disconnect_btn.setEnabled(False)
        self.control_check.setEnabled(False); self.control_check.setChecked(False)
        self.screen.control_enabled = False
        if self.client_status.text() == "接続完了": self.client_status.setText("切断しました")

    def toggle_control(self, enabled):
        self.screen.control_enabled = enabled
        if self.client:
            try: self.client.send({"type":"control","enabled":enabled})
            except Exception: pass
        if enabled: self.screen.setFocus()

    def send_input(self, event):
        if self.client and self.control_check.isChecked():
            try: self.client.send(event)
            except Exception: pass

    def toggle_maximized(self):
        if self.isMaximized():
            self.showNormal()
            self.maximize_btn.setText("ウィンドウ最大化")
        else:
            self.showMaximized()
            self.maximize_btn.setText("最大化を解除")

    def toggle_fullscreen(self):
        if self.isFullScreen():
            self.showNormal()
            self.tabs.tabBar().show()
            if hasattr(self, "client_group"):
                self.client_group.show()
                self.client_toolbar.show()
            self.fullscreen_btn.setText("画面を全画面表示")
        else:
            self.tabs.setCurrentIndex(1)
            self.tabs.tabBar().hide()
            if hasattr(self, "client_group"):
                self.client_group.hide()
                self.client_toolbar.hide()
            self.showFullScreen()
            self.fullscreen_btn.setText("全画面を解除")

    def keyPressEvent(self, ev):
        if ev.key() == Qt.Key_Escape and self.isFullScreen():
            self.toggle_fullscreen()
            return
        super().keyPressEvent(ev)

    def closeEvent(self, event):
        if not self.disconnect_remote():
            event.ignore()
            return
        if not self.stop_host():
            event.ignore()
            return
        event.accept()

def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
