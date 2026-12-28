import os
import sys
import re
import hashlib
import subprocess
import shutil
import ctypes
import threading
import traceback
from pathlib import Path

def show_fatal_popup(title, text):
    ctypes.windll.user32.MessageBoxW(0, str(text), str(title), 0x10)

def get_app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))

# ==============================================================================
# 1. VERIFICAÇÃO DE PRIVILÉGIOS DE ADMINISTRADOR
# ==============================================================================
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

if not is_admin():
    if getattr(sys, "frozen", False):
        exe_path = os.path.abspath(sys.executable)
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe_path, params, os.path.dirname(exe_path), 1
        )
    else:
        script_path = os.path.abspath(__file__)
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, f'"{script_path}"', os.path.dirname(script_path), 1
        )
    if ret <= 32:
        show_fatal_popup("Erro de Permissão", f"Falha ao solicitar Administrador (Código {ret}).")
    sys.exit(0)

# ==============================================================================
# 2. IMPORTS NATIVOS (ZERO DEPENDÊNCIAS EXTERNAS)
# ==============================================================================
try:
    import urllib.request
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except Exception:
    show_fatal_popup("Erro ao Carregar Dependências", f"Detalhes:\n{traceback.format_exc()}")
    sys.exit(1)

# ==============================================================================
# 3. CONSTANTES E BLINDAGEM POR BUILD DO WINDOWS 11 (22H2/23H2 vs 24H2/25H2+)
# ==============================================================================
# Lista blindada contra os erros mais comuns da internet:
# - Tela azul "Por que meu computador foi reiniciado?" (OOBEREGION / OOBELOCAL / WWAHost crash)
# - Menu Iniciar / Barra de Tarefas / Configuracoes que nao abrem (CBS / StartMenu / ShellExperience)
# - Microsoft Store / Winget / Instalador de App quebrados (VCLibs, UI.Xaml, WindowsAppRuntime)
KEEP_APPX_COMMON = [
    "WindowsStore",
    "StorePurchaseApp",
    "DesktopAppInstaller",
    "VCLibs",
    "NET.Native",
    "UI.Xaml",
    "WindowsAppRuntime",
    "HEIFImageExtension",
    "VP9VideoExtensions",
    "WebpImageExtension",
    "WindowsCalculator",
    "ScreenSketch",
    "WindowsNotepad",
    # Componentes essenciais de Shell, Login e OOBE (nunca remover em nenhuma build):
    "StartExperiencesApp",
    "ShellExperienceHost",
    "Windows.PrintDialog",
    "Client.WebExperience",
    "Client.CBS",
    "CloudExperienceHost",
    "OOBENetworkCaptivePortal",
    "OOBENetworkConnectionFlow",
    "AccountsControl",
    "CredDialogHost",
    "LockApp",
    "AsyncTextService",
    "UndockedDevKit",
    "PinningConfirmationDialog",
]

KEEP_APPX_24H2_EXTRA = [
    "CrossDevice",
    "PeopleExperienceHost",
    "NarratorQuickStart",
]

REMOVE_CAPABILITIES_BASE = [
    "App.StepsRecorder",
    "App.Support.QuickAssist",
    "Browser.InternetExplorer",
    "Hello.Face",
    "MathRecognizer",
    "Media.WindowsMediaPlayer",
    "Microsoft.Windows.WordPad",
    "Microsoft.Windows.PowerShell.ISE",
    "OneCoreUAP.OneSync",
    "OpenSSH.Client",
    "Print.Fax.Scan"
]

# Lista de serviços PROIBIDOS de desativar offline (causam loop de OOBE, BSOD ou falha de boot):
CRITICAL_PROTECTED_SERVICES = {
    "appreadiness", "fontcache", "profsvc", "usermanager", "staterepository",
    "clipsvc", "licensemanager", "appxsvc", "tokenbroker", "nlasvc",
    "netprofm", "dhcp", "dnscache", "wlansvc", "cryptsvc", "trustedinstaller",
    "wuauserv", "dcomlaunch", "rpcss", "lsm", "gpsvc", "schedule",
    "eventlog", "themes", "audiosrv", "mpssvc", "bfe", "plugplay", "power",
    "wpnservice", "wpnuserservice", "cdpusersvc", "userdatasvc",
    "unistoresvc", "pimindexmaintenancesvc", "onesyncsvc"
}

def build_autounattend_xml(auto_local_user=""):
    """
    Gera autounattend.xml blindado contra o erro 'Por que meu computador foi reiniciado?':
    - NÃO usa SkipMachineOOBE / SkipUserOOBE (depreciados no Win11 e causadores de loop no OOBE).
    - Injeta BypassNRO=1 no specialize.
    - Se auto_local_user for informado, cria conta local Administrador automaticamente no oobeSystem,
      eliminando 100% qualquer risco de travamento nas telas de conta Microsoft ou teclado/região!
    """
    user_accounts_xml = ""
    if auto_local_user:
        safe_u = re.sub(r"[^A-Za-z0-9_-]", "", auto_local_user)[:20] or "Admin"
        user_accounts_xml = f"""
            <UserAccounts>
                <LocalAccounts>
                    <LocalAccount wcm:action="add">
                        <Password>
                            <Value></Value>
                            <PlainText>true</PlainText>
                        </Password>
                        <Description>Administrador Local</Description>
                        <DisplayName>{safe_u}</DisplayName>
                        <Group>Administrators;Administradores</Group>
                        <Name>{safe_u}</Name>
                    </LocalAccount>
                </LocalAccounts>
            </UserAccounts>
            <AutoLogon>
                <Password>
                    <Value></Value>
                    <PlainText>true</PlainText>
                </Password>
                <Enabled>true</Enabled>
                <LogonCount>1</LogonCount>
                <Username>{safe_u}</Username>
            </AutoLogon>"""

    return rf"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
    <settings pass="windowsPE">
        <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
            <RunSynchronous>
                <RunSynchronousCommand wcm:action="add">
                    <Order>1</Order>
                    <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
                <RunSynchronousCommand wcm:action="add">
                    <Order>2</Order>
                    <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
                <RunSynchronousCommand wcm:action="add">
                    <Order>3</Order>
                    <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
                <RunSynchronousCommand wcm:action="add">
                    <Order>4</Order>
                    <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
                <RunSynchronousCommand wcm:action="add">
                    <Order>5</Order>
                    <Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassStorageCheck /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
            </RunSynchronous>
        </component>
    </settings>
    <settings pass="specialize">
        <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
            <RunSynchronous>
                <RunSynchronousCommand wcm:action="add">
                    <Order>1</Order>
                    <Path>cmd /c reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
                <RunSynchronousCommand wcm:action="add">
                    <Order>2</Order>
                    <Path>cmd /c reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent /v DisableWindowsConsumerFeatures /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
                <RunSynchronousCommand wcm:action="add">
                    <Order>3</Order>
                    <Path>cmd /c reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent /v DisableCloudOptimizedContent /t REG_DWORD /d 1 /f</Path>
                </RunSynchronousCommand>
            </RunSynchronous>
        </component>
    </settings>
    <settings pass="oobeSystem">
        <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
            <OOBE>
                <HideEULAPage>true</HideEULAPage>
                <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
                <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
                <HideWirelessSetupInOOBE>false</HideWirelessSetupInOOBE>
                <ProtectYourPC>3</ProtectYourPC>
            </OOBE>{user_accounts_xml}
        </component>
    </settings>
</unattend>
"""

def classify_build(build_num):
    """Retorna (version_tag, is_classic_22_23, description)"""
    if build_num <= 0:
        return ("", False, "Build desconhecida (aguardando leitura da ISO)")
    if build_num < 26000:
        ver = "23H2" if build_num >= 22631 else "22H2"
        return (ver, True, f"Windows 11 {ver} (Build {build_num}) — Arquitetura Nickel: Modo Ultra-Nano OOBE-Safe LIBERADO!")
    ver = "26H2" if build_num >= 28000 else ("25H2" if build_num >= 26200 else "24H2")
    return (ver, False, f"Windows 11 {ver} (Build {build_num}) — Arquitetura Germanium: Modo Ultra-Nano BLOQUEADO (Perfil Germanium-Safe).")

# ==============================================================================
# 4. VALIDAÇÃO CRIPTOGRÁFICA E DE INTEGRIDADE DA ISO DE ENTRADA
# ==============================================================================
def compute_sha256(file_path, progress_cb=None):
    sha = hashlib.sha256()
    total = os.path.getsize(file_path)
    read_bytes = 0
    chunk_size = 8 * 1024 * 1024
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            sha.update(chunk)
            read_bytes += len(chunk)
            if progress_cb and total > 0:
                progress_cb(int((read_bytes / total) * 100))
    return sha.hexdigest().upper()

def lookup_sha256_in_sidecar(iso_file, computed_sha256):
    iso_dir = os.path.dirname(os.path.abspath(iso_file))
    iso_name = os.path.basename(iso_file).lower()
    candidates = [
        iso_file + ".sha256",
        iso_file + ".sha256sum",
        os.path.splitext(iso_file)[0] + ".sha256",
    ]
    try:
        for fn in os.listdir(iso_dir):
            low = fn.lower()
            if any(k in low for k in ("sha256", "checksum", "hash")) and low.endswith((".txt", ".sha256", ".sha256sum", ".md5", ".asc")):
                full_p = os.path.join(iso_dir, fn)
                if full_p not in candidates:
                    candidates.append(full_p)
    except Exception:
        pass

    for cand in candidates:
        if os.path.isfile(cand) and os.path.getsize(cand) < 2 * 1024 * 1024:
            try:
                with open(cand, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                hashes = re.findall(r"\b[A-Fa-f0-9]{64}\b", content)
                if not hashes:
                    continue
                for line in content.splitlines():
                    if computed_sha256.lower() in line.lower():
                        return ("MATCH", os.path.basename(cand))
                for line in content.splitlines():
                    if iso_name in line.lower():
                        m = re.search(r"\b([A-Fa-f0-9]{64})\b", line)
                        if m and m.group(1).upper() != computed_sha256:
                            return ("MISMATCH", f"{os.path.basename(cand)} (esperado: {m.group(1).upper()[:16]}...)")
                if len(hashes) == 1 and cand.lower().startswith(iso_file.lower()):
                    if hashes[0].upper() != computed_sha256:
                        return ("MISMATCH", f"{os.path.basename(cand)} (esperado: {hashes[0].upper()[:16]}...)")
            except Exception:
                pass
    return ("NOT_FOUND", "")

def verify_iso_authenticity_ps(iso_file):
    ps_code = r"""
$ErrorActionPreference = 'Stop'
$isoPath = $env:TARGET_ISO_PATH
$iso = $null
try {
    $iso = Mount-DiskImage -ImagePath $isoPath -Access ReadOnly -PassThru
    Start-Sleep -Milliseconds 600
    $vol = $iso | Get-Volume
    $drv = $vol.DriveLetter
    $root = "${drv}:\"

    $issues = New-Object System.Collections.Generic.List[string]
    $warnings = New-Object System.Collections.Generic.List[string]

    $criticalBins = @(
        "${root}setup.exe",
        "${root}sources\setup.exe",
        "${root}sources\autorun.dll",
        "${root}sources\spwizeng.dll",
        "${root}efi\boot\bootx64.efi",
        "${root}bootmgr.efi"
    )
    $signedCount = 0
    foreach ($bin in $criticalBins) {
        if (Test-Path $bin) {
            $sig = Get-AuthenticodeSignature -FilePath $bin
            $subj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "Sem Certificado" }
            if ($sig.Status -ne 'Valid') {
                $issues.Add("Assinatura digital INVALIDA ou ausente em $(Split-Path $bin -Leaf) (Status: $($sig.Status))")
            } elseif ($subj -notmatch 'O=Microsoft Corporation') {
                $issues.Add("Certificado NAO pertence a Microsoft em $(Split-Path $bin -Leaf): $subj")
            } else {
                $signedCount++
            }
        }
    }
    if ($signedCount -lt 3) {
        $issues.Add("Estrutura de instalacao incompleta: menos de 3 binarios oficiais Microsoft encontrados.")
    }

    $suspiciousPaths = @(
        "${root}sources\`$OEM`$",
        "${root}autounattend.xml",
        "${root}unattend.xml",
        "${root}sources\SetupComplete.cmd",
        "${root}sources\ei.cfg"
    )
    foreach ($sp in $suspiciousPaths) {
        if (Test-Path $sp) {
            $issues.Add("Arquivo/pasta de modificacao externa detectado na ISO: $(Split-Path $sp -Leaf)")
        }
    }

    $allowedRootFiles = @('autorun.inf','bootmgr','bootmgr.efi','setup.exe')
    $rootFiles = Get-ChildItem -Path $root -File -ErrorAction SilentlyContinue
    foreach ($rf in $rootFiles) {
        if ($allowedRootFiles -notcontains $rf.Name.ToLower()) {
            $issues.Add("Arquivo nao-padrao encontrado na raiz da ISO: $($rf.Name)")
        }
    }

    $wim = if (Test-Path "${root}sources\install.wim") { "${root}sources\install.wim" } elseif (Test-Path "${root}sources\install.esd") { "${root}sources\install.esd" } else { "" }
    if ($wim -eq "") {
        $issues.Add("Imagem install.wim / install.esd ausente em \sources.")
    } else {
        $imgs = Get-WindowsImage -ImagePath $wim
        $first = Get-WindowsImage -ImagePath $wim -Index $imgs[0].ImageIndex
        if ($first.ProductName -notmatch 'Windows') {
            $issues.Add("Produto inesperado na imagem: $($first.ProductName)")
        }
        if ($first.InstallationType -ne 'Client') {
            $warnings.Add("Tipo de instalacao nao-Client: $($first.InstallationType)")
        }
    }

    if ($issues.Count -gt 0) {
        Write-Output ("STATUS|FAIL|" + ($issues -join " ; "))
    } elseif ($warnings.Count -gt 0) {
        Write-Output ("STATUS|WARN|" + ($warnings -join " ; "))
    } else {
        Write-Output ("STATUS|OK|$signedCount binarios criticos assinados validamente pela Microsoft Corporation; zero injecoes externas.")
    }
} finally {
    if ($iso) {
        Dismount-DiskImage -ImagePath $isoPath -ErrorAction SilentlyContinue | Out-Null
    }
}
"""
    env = os.environ.copy()
    env["TARGET_ISO_PATH"] = iso_file
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    proc = subprocess.Popen(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
         "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + ps_code],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace", startupinfo=startupinfo, env=env
    )
    out, _ = proc.communicate()
    for line in out.splitlines():
        if line.startswith("STATUS|"):
            parts = line.split("|", 2)
            return parts[1], parts[2]
    return "FAIL", f"Falha ao inspecionar assinatura da ISO: {out.strip()[-300:]}"

# ==============================================================================
# 5. CONSTRUTOR OFICIAL DE ISO BOOTÁVEL MICROSOFT (OSCDIMG.EXE - UDF 1.02 + DUAL BOOT)
# ==============================================================================
def ensure_oscdimg(app_dir, log_callback=None):
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled_exe = os.path.join(meipass, "oscdimg.exe")
        if os.path.exists(bundled_exe) and os.path.getsize(bundled_exe) > 50000:
            return bundled_exe

    local_exe = os.path.join(app_dir, "oscdimg.exe")
    if os.path.exists(local_exe) and os.path.getsize(local_exe) > 50000:
        return local_exe

    in_path = shutil.which("oscdimg.exe")
    if in_path:
        return in_path

    adk_candidates = [
        r"C:\Program Files (x86)\Windows Kits\Assessment and Deployment Kit\Deployment Toolsmd64\Oscdimg\oscdimg.exe",
        r"C:\Program Files\Windows Kits\Assessment and Deployment Kit\Deployment Toolsmd64\Oscdimg\oscdimg.exe",
    ]
    for cand in adk_candidates:
        if os.path.exists(cand):
            return cand

    if log_callback:
        log_callback("   -> Baixando oscdimg.exe oficial da Microsoft (apenas na 1ª vez)...")
    ms_url = "https://msdl.microsoft.com/download/symbols/oscdimg.exe/3D44737265000/oscdimg.exe"
    try:
        req = urllib.request.Request(ms_url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"})
        with urllib.request.urlopen(req, timeout=30) as resp, open(local_exe, "wb") as out_f:
            shutil.copyfileobj(resp, out_f)
        if os.path.exists(local_exe) and os.path.getsize(local_exe) > 50000:
            return local_exe
    except Exception as e:
        if os.path.exists(local_exe):
            os.remove(local_exe)
        raise RuntimeError(
            f"Não foi possível baixar o oscdimg.exe automaticamente ({e}).\n"
            f"Coloque o arquivo 'oscdimg.exe' na mesma pasta do programa ({app_dir}) ou instale o Windows ADK."
        )
    raise RuntimeError("Falha ao validar oscdimg.exe baixado.")

def create_bootable_iso(source_dir, output_iso, app_dir, log_callback=None):
    oscdimg_exe = ensure_oscdimg(app_dir, log_callback=log_callback)
    if os.path.exists(output_iso):
        os.remove(output_iso)

    etfsboot = os.path.join(source_dir, "boot", "etfsboot.com")
    efisys = os.path.join(source_dir, "efi", "microsoft", "boot", "efisys.bin")

    if os.path.exists(etfsboot) and os.path.exists(efisys):
        bootdata = f"2#p0,e,b{etfsboot}#pEF,e,b{efisys}"
    elif os.path.exists(efisys):
        bootdata = f"1#pEF,e,b{efisys}"
    else:
        raise RuntimeError("Arquivos de boot (etfsboot.com / efisys.bin) não encontrados na pasta ISO_Files.")

    cmd = [
        oscdimg_exe,
        "-m",
        "-o",
        "-u2",
        "-udfver102",
        "-lWIN11_CUSTOM",
        f"-bootdata:{bootdata}",
        source_dir,
        output_iso
    ]

    if log_callback:
        log_callback("   -> Executando oscdimg.exe (padrão oficial Microsoft UDF 1.02 + UEFI/BIOS)...")

    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace", startupinfo=startupinfo
    )
    out_lines = []
    for line in proc.stdout:
        s = line.strip()
        if s:
            out_lines.append(s)
    proc.wait()
    if proc.returncode != 0 or not os.path.exists(output_iso):
        raise RuntimeError(f"oscdimg.exe falhou (código {proc.returncode}): {' | '.join(out_lines[-6:])}")

    # Auditoria pós-build da ISO gerada (previne ISO vazia ou corrompida)
    iso_size_mb = os.path.getsize(output_iso) / (1024 * 1024)
    if iso_size_mb < 1200:
        raise RuntimeError(f"A ISO gerada ficou suspeitamente pequena ({iso_size_mb:.1f} MB). Verifique se houve falta de espaço em disco.")
    if log_callback:
        log_callback(f"   -> ISO final verificada com sucesso: {iso_size_mb:.2f} MB ({iso_size_mb/1024:.2f} GB).")

# ==============================================================================
# 6. INTERFACE GRÁFICA COM PAINEL DE LOG AMPLO + TOOLTIPS INTERATIVOS
# ==============================================================================
class ToolTip:
    """Balão de ajuda estilizado que abre ao passar o mouse sobre o ícone '?'."""
    def __init__(self, widget, text, wraplength=340):
        self.widget = widget
        self.text = text
        self.wraplength = wraplength
        self.tip_window = None
        self.widget.bind("<Enter>", self.show_tip)
        self.widget.bind("<Leave>", self.hide_tip)
        self.widget.bind("<ButtonPress>", self.hide_tip)

    def show_tip(self, event=None):
        if self.tip_window or not self.text:
            return
        x = self.widget.winfo_rootx() + 18
        y = self.widget.winfo_rooty() + 18

        self.tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.attributes("-topmost", True)

        frame = tk.Frame(tw, bg="#89b4fa", padx=1, pady=1)
        frame.pack()
        label = tk.Label(
            frame,
            text=self.text,
            justify="left",
            background="#181825",
            foreground="#cdd6f4",
            font=("Segoe UI", 8),
            wraplength=self.wraplength,
            padx=10,
            pady=7,
        )
        label.pack()

        tw.update_idletasks()
        sw = tw.winfo_screenwidth()
        sh = tw.winfo_screenheight()
        ww = tw.winfo_reqwidth()
        wh = tw.winfo_reqheight()
        if x + ww > sw - 10:
            x = self.widget.winfo_rootx() - ww - 6
        if y + wh > sh - 10:
            y = self.widget.winfo_rooty() - wh - 6
        tw.wm_geometry(f"+{x}+{y}")

    def hide_tip(self, event=None):
        if self.tip_window:
            self.tip_window.destroy()
            self.tip_window = None


def make_help_icon(parent, tooltip_text):
    """Cria um pequeno ícone '?' interativo com tooltip detalhado."""
    badge = tk.Label(
        parent,
        text="?",
        bg="#313244",
        fg="#89b4fa",
        font=("Segoe UI", 7, "bold"),
        width=2,
        cursor="question_arrow",
    )
    badge.bind("<Enter>", lambda e: badge.configure(bg="#45475a", fg="#ffffff"), add="+")
    badge.bind("<Leave>", lambda e: badge.configure(bg="#313244", fg="#89b4fa"), add="+")
    ToolTip(badge, tooltip_text)
    return badge


class ModeSelectorDialog:
    """Menu inicial de escolha entre Modo Simples (Seguro) e Modo Avançado (Completo)."""
    def __init__(self, parent):
        self.result = None
        self.win = tk.Toplevel(parent)
        self.win.title("Win11 Extreme ISO Debloater v28 — Escolha o Modo")
        self.win.geometry("560x320")
        self.win.resizable(False, False)
        self.win.configure(bg="#1e1e2e")
        self.win.protocol("WM_DELETE_WINDOW", self._on_close)

        self.win.update_idletasks()
        x = (self.win.winfo_screenwidth() - 560) // 2
        y = (self.win.winfo_screenheight() - 320) // 2
        self.win.geometry(f"560x320+{x}+{y}")

        tk.Label(
            self.win,
            text="Windows 11 Extreme ISO Builder v28",
            bg="#1e1e2e", fg="#89b4fa",
            font=("Segoe UI", 14, "bold")
        ).pack(pady=(22, 4))

        tk.Label(
            self.win,
            text="Selecione o modo de operação antes de iniciar:",
            bg="#1e1e2e", fg="#cdd6f4",
            font=("Segoe UI", 10)
        ).pack(pady=(0, 18))

        cards_frame = tk.Frame(self.win, bg="#1e1e2e")
        cards_frame.pack(fill="x", padx=28)

        # Card Modo Simples
        simple_card = tk.Frame(cards_frame, bg="#313244", bd=1, relief="solid", padx=12, pady=12)
        simple_card.pack(side="left", fill="both", expand=True, padx=(0, 8))

        tk.Label(
            simple_card, text="Modo Simples (Seguro)",
            bg="#313244", fg="#a6e3a1", font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")
        tk.Label(
            simple_card,
            text="• Apenas opções leves e seguras\n• Menor chance de quebra ou BSOD\n• Oculta ajustes agressivos",
            bg="#313244", fg="#cdd6f4", font=("Segoe UI", 9),
            justify="left"
        ).pack(anchor="w", pady=(8, 12))
        tk.Button(
            simple_card, text="Usar Modo Simples",
            bg="#a6e3a1", fg="#11111b", font=("Segoe UI", 9, "bold"),
            relief="flat", padx=10, pady=6, cursor="hand2",
            command=lambda: self._choose("simple")
        ).pack(fill="x")

        # Card Modo Avançado
        adv_card = tk.Frame(cards_frame, bg="#313244", bd=1, relief="solid", padx=12, pady=12)
        adv_card.pack(side="left", fill="both", expand=True, padx=(8, 0))

        tk.Label(
            adv_card, text="Modo Avançado (Completo)",
            bg="#313244", fg="#89b4fa", font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")
        tk.Label(
            adv_card,
            text="• Exibe todos os menus e travas\n• Ultra-Nano, Defender, WinRE, ESD\n• Instaladores offline e StartAllBack",
            bg="#313244", fg="#cdd6f4", font=("Segoe UI", 9),
            justify="left"
        ).pack(anchor="w", pady=(8, 12))
        tk.Button(
            adv_card, text="Usar Modo Avançado",
            bg="#89b4fa", fg="#11111b", font=("Segoe UI", 9, "bold"),
            relief="flat", padx=10, pady=6, cursor="hand2",
            command=lambda: self._choose("advanced")
        ).pack(fill="x")

        footer_dlg = tk.Frame(self.win, bg="#1e1e2e")
        footer_dlg.pack(side="bottom", fill="x", padx=28, pady=10)
        tk.Label(
            footer_dlg,
            text="Você pode alternar entre os modos pelo botão 'Trocar Modo'.",
            bg="#1e1e2e", fg="#a6adc8", font=("Segoe UI", 8)
        ).pack(side="left")
        tk.Label(
            footer_dlg,
            text="by Havword",
            bg="#1e1e2e", fg="#89b4fa", font=("Segoe UI", 8, "italic", "bold")
        ).pack(side="right")

        self.win.grab_set()
        parent.wait_window(self.win)

    def _choose(self, mode):
        self.result = mode
        self.win.destroy()

    def _on_close(self):
        self.result = None
        self.win.destroy()


class Win11DebloaterApp:
    def __init__(self, root, ui_mode="simple"):
        self.root = root
        self.ui_mode = ui_mode
        mode_label = "Modo Simples (Seguro)" if ui_mode == "simple" else "Modo Avançado (Completo)"
        self.root.title(f"Win11 Extreme ISO Debloater v28 — {mode_label}")

        # Ajustar altura da janela dinamicamente à resolução do monitor para o Log nunca ficar espremido
        screen_h = self.root.winfo_screenheight()
        win_h = min(max(screen_h - 60, 860), 1120)
        self.root.geometry(f"940x{win_h}")
        self.root.minsize(900, 820)
        self.root.resizable(True, True)
        self.root.configure(bg="#1e1e2e")

        self.app_dir = get_app_dir()
        self.iso_path = tk.StringVar()
        self.expected_sha256 = tk.StringVar()
        self.computed_sha256 = ""
        self.iso_verified_ok = False
        self.output_path = tk.StringVar()
        self.work_dir = tk.StringVar(value=os.path.join(self.app_dir, "Temp"))
        self.manual_indices = tk.StringVar(value="6")
        self.panda_installer_path = tk.StringVar()
        self.startallback_path = tk.StringVar()
        self.auto_user_name = tk.StringVar(value="Admin")
        self.detected_win_version = ""
        self.detected_build_num = 0
        self.edition_vars = []
        self.silent_apps = []
        self.is_running = False

        self.simple_edition_var = tk.StringVar(value="Índice 6 — Windows 11 Pro")
        self.simple_bloat_var = tk.BooleanVar(value=True)
        self.simple_opt_var = tk.BooleanVar(value=True)
        self.simple_log_visible = False

        self.setup_ui()
        self.apply_build_compatibility_locks(0)
        self.apply_ui_mode()

    def _chk_with_help(self, parent, text, variable, help_text, command=None, return_widget=False):
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=1)
        chk = ttk.Checkbutton(row, text=text, variable=variable, command=command)
        chk.pack(side="left")
        make_help_icon(row, help_text).pack(side="left", padx=(6, 0))
        return (row, chk) if return_widget else row

    def setup_ui(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#1e1e2e")
        style.configure("TLabelframe", background="#1e1e2e", foreground="#89b4fa")
        style.configure("TLabelframe.Label", background="#1e1e2e", foreground="#89b4fa", font=("Segoe UI", 9, "bold"))
        style.configure("TLabel", background="#1e1e2e", foreground="#cdd6f4", font=("Segoe UI", 9))
        style.configure("TCheckbutton", background="#1e1e2e", foreground="#cdd6f4", font=("Segoe UI", 9))
        style.map("TCheckbutton", foreground=[("disabled", "#6c7086")])
        style.configure("Header.TLabel", font=("Segoe UI", 12, "bold"), foreground="#89b4fa")
        style.configure("TButton", font=("Segoe UI", 9, "bold"), padding=4)
        style.configure("Accent.TButton", background="#89b4fa", foreground="#11111b")

        # Variáveis compartilhadas entre Modo Simples e Avançado
        self.var_strict_ms_guard = tk.BooleanVar(value=True)
        self.var_auto_local_account = tk.BooleanVar(value=True)
        self.var_remove_edge = tk.BooleanVar(value=True)
        self.var_extreme_ram = tk.BooleanVar(value=True)
        self.var_winui_lite = tk.BooleanVar(value=True)
        self.var_disable_vbs = tk.BooleanVar(value=True)
        self.var_compact_os = tk.BooleanVar(value=True)
        self.var_winsxs_reset = tk.BooleanVar(value=True)
        self.var_ultra_nano = tk.BooleanVar(value=False)
        self.var_remove_winre = tk.BooleanVar(value=False)
        self.var_convert_esd = tk.BooleanVar(value=False)
        self.var_remove_defender = tk.BooleanVar(value=False)
        self.var_install_panda = tk.BooleanVar(value=False)
        self.var_super_context_menu = tk.BooleanVar(value=True)
        self.var_install_startallback = tk.BooleanVar(value=False)
        self.var_webview2_ondemand = tk.BooleanVar(value=True)
        self.var_old_pc_mode = tk.BooleanVar(value=False)

        # ================= MODO SIMPLES (3 PASSOS, LIMPO E DIRETO) =================
        self.simple_frame = ttk.Frame(self.root, padding=18)

        s_header = ttk.Frame(self.simple_frame)
        s_header.pack(fill="x", pady=(0, 10))
        ttk.Label(s_header, text="Windows 11 Extreme ISO Builder v28", style="Header.TLabel").pack(side="left")
        ttk.Button(s_header, text="Trocar para Modo Avançado", command=self.switch_mode).pack(side="right")
        ttk.Label(s_header, text="by Havword  ", foreground="#89b4fa", font=("Segoe UI", 8, "italic", "bold")).pack(side="right", padx=(0, 8))

        ttk.Label(
            self.simple_frame,
            text="Modo Simples (Seguro) — Siga os 3 passos abaixo para gerar sua ISO otimizada.",
            foreground="#a6e3a1",
            font=("Segoe UI", 9, "bold")
        ).pack(anchor="w", pady=(0, 14))

        # Passo 1: ISO
        s_step1 = ttk.LabelFrame(self.simple_frame, text=" Passo 1: Selecione a ISO oficial do Windows 11 ", padding=12)
        s_step1.pack(fill="x", pady=(0, 10))
        s1_row = ttk.Frame(s_step1)
        s1_row.pack(fill="x")
        ttk.Entry(s1_row, textvariable=self.iso_path, font=("Segoe UI", 9)).pack(side="left", fill="x", expand=True, padx=(0, 8))
        ttk.Button(s1_row, text="Procurar ISO...", command=self.select_iso).pack(side="left")
        self.lbl_simple_iso_status = ttk.Label(
            s_step1,
            text="Aguardando seleção da ISO (a autenticidade e a versão serão verificadas automaticamente).",
            foreground="#a6adc8",
            font=("Segoe UI", 8)
        )
        self.lbl_simple_iso_status.pack(anchor="w", pady=(6, 0))

        # Passo 2: Edição
        s_step2 = ttk.LabelFrame(self.simple_frame, text=" Passo 2: Escolha qual edição manter na nova ISO ", padding=12)
        s_step2.pack(fill="x", pady=(0, 10))
        self.simple_edition_combo = ttk.Combobox(
            s_step2,
            textvariable=self.simple_edition_var,
            state="readonly",
            font=("Segoe UI", 10)
        )
        self.simple_edition_combo.pack(fill="x")
        self.simple_edition_combo.bind("<<ComboboxSelected>>", self.on_simple_edition_selected)
        self.simple_edition_combo["values"] = [
            "Índice 1 — Windows 11 Home",
            "Índice 3 — Windows 11 Home Single Language",
            "Índice 6 — Windows 11 Pro",
        ]

        # Passo 3: 3 opções diretas com tooltips
        s_step3 = ttk.LabelFrame(self.simple_frame, text=" Passo 3: Opções rápidas e seguras ", padding=12)
        s_step3.pack(fill="x", pady=(0, 14))

        u_row = ttk.Frame(s_step3)
        u_row.pack(fill="x", pady=3)
        ttk.Checkbutton(
            u_row,
            text="Criar conta local automática:",
            variable=self.var_auto_local_account,
            command=self.toggle_auto_user_entry
        ).pack(side="left")
        self.entry_simple_user = ttk.Entry(u_row, textvariable=self.auto_user_name, width=18)
        self.entry_simple_user.pack(side="left", padx=8)
        make_help_icon(
            u_row,
            "Cria automaticamente uma conta local de Administrador no autounattend.xml "
            "para pular telas de conta Microsoft e evitar loop no OOBE."
        ).pack(side="left")

        self._chk_with_help(
            s_step3,
            "Otimização leve e segura",
            self.simple_opt_var,
            "Ativa CompactOS (LZX pós-login), reduz animações/transparência do WinUI/DWM, "
            "aplica limpeza segura do WinSxS e adiciona o menu de contexto de manutenção (Shift + Botão Direito).",
            command=self.sync_simple_options
        )

        self._chk_with_help(
            s_step3,
            "Remover bloatware, Edge e OneDrive",
            self.simple_bloat_var,
            "Remove pacotes Appx não essenciais, Microsoft Edge e instalador do OneDrive, "
            "além de bloquear apps patrocinados (WhatsApp, Spotify, Adobe, etc.), preservando EdgeWebView e Microsoft Store.",
            command=self.sync_simple_options
        )

        # Botão grande + progresso + status curto
        self.btn_simple_start = tk.Button(
            self.simple_frame,
            text="CONSTRUIR ISO OTIMIZADA",
            bg="#a6e3a1", fg="#11111b",
            font=("Segoe UI", 12, "bold"),
            relief="flat", pady=12, cursor="hand2",
            command=self.start_process
        )
        self.btn_simple_start.pack(fill="x", pady=(2, 10))

        self.simple_progress = ttk.Progressbar(self.simple_frame, mode="indeterminate")
        self.simple_progress.pack(fill="x", pady=(0, 4))

        s_status_row = ttk.Frame(self.simple_frame)
        s_status_row.pack(fill="x")
        self.lbl_simple_step = ttk.Label(
            s_status_row,
            text="Status: Pronto para iniciar.",
            foreground="#89dceb",
            font=("Segoe UI", 9, "bold")
        )
        self.lbl_simple_step.pack(side="left")
        self.btn_toggle_simple_log = ttk.Button(
            s_status_row,
            text="Mostrar log técnico",
            command=self.toggle_simple_log
        )
        self.btn_toggle_simple_log.pack(side="right")

        self.simple_log_frame = ttk.Frame(self.simple_frame)
        self.simple_log_box = tk.Text(
            self.simple_log_frame,
            height=10,
            bg="#11111b",
            fg="#a6e3a1",
            font=("Consolas", 8),
            wrap="word",
            state="disabled"
        )
        s_log_scroll = ttk.Scrollbar(self.simple_log_frame, orient="vertical", command=self.simple_log_box.yview)
        self.simple_log_box.configure(yscrollcommand=s_log_scroll.set)
        self.simple_log_box.pack(side="left", fill="both", expand=True)
        s_log_scroll.pack(side="right", fill="y")

        # ================= MODO AVANÇADO (INTERFACE COMPLETA) =================
        self.adv_paned = tk.PanedWindow(self.root, orient="vertical", bg="#313244", sashwidth=6, sashrelief="flat")
        paned = self.adv_paned

        top_container = ttk.Frame(paned)
        bottom_container = ttk.Frame(paned)
        paned.add(top_container, stretch="never")
        paned.add(bottom_container, stretch="always", minsize=230)

        # ================= PAINEL SUPERIOR: CONFIGURAÇÕES =================
        header_row = ttk.Frame(top_container)
        header_row.pack(fill="x", pady=(0, 1))
        mode_badge = "Modo Simples (Seguro)" if self.ui_mode == "simple" else "Modo Avançado (Completo)"
        ttk.Label(header_row, text=f"Windows 11 Extreme ISO Builder v28 — {mode_badge}", style="Header.TLabel").pack(side="left")
        ttk.Button(header_row, text="Trocar Modo", command=self.switch_mode).pack(side="right")
        ttk.Label(header_row, text="  |  Assinatura: Havword  ", foreground="#a6adc8", font=("Segoe UI", 8, "italic")).pack(side="right", padx=(0, 6))
        self.lbl_build_banner = ttk.Label(
            top_container,
            text="Selecione uma ISO: assinatura Microsoft, SHA-256, espaço em disco e compatibilidade da Build serão auditados.",
            foreground="#f9e2af",
            font=("Segoe UI", 8, "bold")
        )
        self.lbl_build_banner.pack(anchor="w", pady=(0, 4))

        # Caminhos
        row1 = ttk.Frame(top_container)
        row1.pack(fill="x", pady=1)
        ttk.Label(row1, text="ISO Original (Microsoft):", width=23).pack(side="left")
        ttk.Entry(row1, textvariable=self.iso_path, width=74).pack(side="left", padx=4, fill="x", expand=True)
        ttk.Button(row1, text="Procurar...", command=self.select_iso).pack(side="left")

        self.row_sha = ttk.Frame(top_container)
        row_sha = self.row_sha
        row_sha.pack(fill="x", pady=1)
        ttk.Label(row_sha, text="SHA-256 Oficial (opcional):", width=23).pack(side="left")
        ttk.Entry(row_sha, textvariable=self.expected_sha256, width=56, font=("Consolas", 8)).pack(side="left", padx=4, fill="x", expand=True)
        ttk.Button(row_sha, text="Validar Integridade & Assinatura", command=self.trigger_full_iso_validation).pack(side="left")

        self.lbl_security_status = ttk.Label(
            top_container,
            text="   [Segurança] Aguardando seleção da ISO para verificar certificados Microsoft Corporation e SHA-256.",
            foreground="#a6adc8",
            font=("Segoe UI", 8, "bold")
        )
        self.lbl_security_status.pack(anchor="w", pady=(1, 2))

        row2 = ttk.Frame(top_container)
        row2.pack(fill="x", pady=1)
        ttk.Label(row2, text="Salvar Nova ISO (vazio=auto):", width=23).pack(side="left")
        ttk.Entry(row2, textvariable=self.output_path, width=74).pack(side="left", padx=4, fill="x", expand=True)
        ttk.Button(row2, text="Salvar como...", command=self.select_output).pack(side="left")

        self.row_workdir = ttk.Frame(top_container)
        row3 = self.row_workdir
        row3.pack(fill="x", pady=1)
        ttk.Label(row3, text="Diretório Temporário:", width=23).pack(side="left")
        ttk.Entry(row3, textvariable=self.work_dir, width=74).pack(side="left", padx=4, fill="x", expand=True)
        ttk.Button(row3, text="Alterar...", command=self.select_workdir).pack(side="left")

        # Edições
        ed_frame = ttk.LabelFrame(top_container, text=" Edições da ISO a Manter e Otimizar ", padding=4)
        ed_frame.pack(fill="x", pady=3)

        ed_top_bar = ttk.Frame(ed_frame)
        ed_top_bar.pack(fill="x", pady=(0, 2))
        ttk.Button(ed_top_bar, text="Auditar e Ler Edições", command=self.reload_iso_editions).pack(side="left", padx=(0, 4))
        ttk.Button(ed_top_bar, text="Marcar Todas", command=lambda: self.set_editions_preset("all")).pack(side="left", padx=3)
        ttk.Button(ed_top_bar, text="Apenas Home + Pro", command=lambda: self.set_editions_preset("home_pro")).pack(side="left", padx=3)
        ttk.Button(ed_top_bar, text="Apenas Pro", command=lambda: self.set_editions_preset("pro")).pack(side="left", padx=3)

        ttk.Label(ed_top_bar, text="Índices (ex: 1,6):").pack(side="left", padx=(12, 4))
        self.entry_manual_idx = ttk.Entry(ed_top_bar, textvariable=self.manual_indices, width=12, justify="center")
        self.entry_manual_idx.pack(side="left")

        ed_list_container = ttk.Frame(ed_frame)
        ed_list_container.pack(fill="x")
        self.ed_canvas = tk.Canvas(ed_list_container, height=56, bg="#11111b", highlightthickness=0)
        ed_scrollbar = ttk.Scrollbar(ed_list_container, orient="vertical", command=self.ed_canvas.yview)
        self.ed_inner_frame = tk.Frame(self.ed_canvas, bg="#11111b")

        self.ed_inner_frame.bind(
            "<Configure>",
            lambda e: self.ed_canvas.configure(scrollregion=self.ed_canvas.bbox("all"))
        )
        self.ed_canvas.create_window((0, 0), window=self.ed_inner_frame, anchor="nw")
        self.ed_canvas.configure(yscrollcommand=ed_scrollbar.set)
        self.ed_canvas.pack(side="left", fill="x", expand=True)
        ed_scrollbar.pack(side="right", fill="y")

        default_editions = [
            ("1", "Windows 11 Home", False),
            ("2", "Windows 11 Home N", False),
            ("3", "Windows 11 Home Single Language", False),
            ("4", "Windows 11 Education", False),
            ("5", "Windows 11 Education N", False),
            ("6", "Windows 11 Pro", True),
            ("7", "Windows 11 Pro N", False),
        ]
        self.populate_edition_checkboxes(default_editions)

        # Otimizações Blindadas com ícones '?' e Tooltips
        self.opts_frame = ttk.LabelFrame(top_container, text=" Otimizações Blindadas (passe o mouse sobre '?' para detalhes) ", padding=5)
        opts_frame = self.opts_frame
        opts_frame.pack(fill="x", pady=3)

        self._chk_with_help(
            opts_frame,
            "[Segurança] Exigir assinatura Microsoft",
            self.var_strict_ms_guard,
            "Bloqueia a construção caso a ISO não possua certificados Authenticode válidos da "
            "'Microsoft Corporation' ou contenha injeções externas ($OEM$, autounattend.xml, ei.cfg, SetupComplete.cmd)."
        )

        oobe_row = ttk.Frame(opts_frame)
        oobe_row.pack(fill="x", pady=1)
        ttk.Checkbutton(
            oobe_row,
            text="[OOBE] Conta local Admin automática:",
            variable=self.var_auto_local_account,
            command=self.toggle_auto_user_entry
        ).pack(side="left")
        self.entry_auto_user = ttk.Entry(oobe_row, textvariable=self.auto_user_name, width=16)
        self.entry_auto_user.pack(side="left", padx=5)
        make_help_icon(
            oobe_row,
            "Injeta uma conta local no estágio oobeSystem do autounattend.xml com AutoLogon=1 "
            "e BypassNRO=1, evitando a tela 'Por que meu computador foi reiniciado?' e exigência de conta Microsoft."
        ).pack(side="left")

        _, self.chk_edge = self._chk_with_help(
            opts_frame,
            "[Universal] Remover Edge e OneDrive",
            self.var_remove_edge,
            "Remove pastas do Microsoft Edge, EdgeUpdate, EdgeCore e OneDriveSetup.exe, "
            "além de bloquear apps patrocinados (WhatsApp, Adobe, Spotify). Preserva EdgeWebView para não quebrar o OOBE.",
            return_widget=True
        )

        _, self.chk_ram = self._chk_with_help(
            opts_frame,
            "[Universal] Modo Ultra-Light RAM IoT",
            self.var_extreme_ram,
            "Configura o Spooler de impressão sob demanda, desativa SearchHost (WSearch), DiagTrack, "
            "SysMain, Biometria e outros serviços secundários, além de otimizar SvcHostSplitThresholdInKB.",
            return_widget=True
        )

        _, self.chk_winui = self._chk_with_help(
            opts_frame,
            "[Universal] Enxugar WinUI / DWM / Explorer",
            self.var_winui_lite,
            "Desativa transparência, animações de janelas, Aero Peek, widgets (TaskbarDa), Chat, "
            "CrossDeviceResume, miniaturas e Feed de Atividades para liberar RAM e acelerar a interface.",
            return_widget=True
        )

        _, self.chk_vbs = self._chk_with_help(
            opts_frame,
            "[Universal] Desativar VBS / Isolamento de Núcleo",
            self.var_disable_vbs,
            "Desliga Virtualization-Based Security (DeviceGuard / HVCI). Libera cerca de 200 MB de RAM "
            "e melhora o desempenho em CPUs mais simples (como Atom/Celeron).",
            return_widget=True
        )

        _, self.chk_compact = self._chk_with_help(
            opts_frame,
            "[Universal] Ativar CompactOS + MemoryCompression",
            self.var_compact_os,
            "Aplica compressão LZX via /CompactOS:always no pós-login (excluindo drivers .sys automaticamente), "
            "ativa MemoryCompression e bloqueia instalação automática de drivers pelo Windows Update.",
            return_widget=True
        )

        _, self.chk_winsxs = self._chk_with_help(
            opts_frame,
            "[Universal] Limpeza Profunda WinSxS",
            self.var_winsxs_reset,
            "Executa /StartComponentCleanup /ResetBase na imagem montada. Se houver pacotes pendentes "
            "(erro 0x800f081f), faz fallback automático para /StartComponentCleanup seguro.",
            return_widget=True
        )

        _, self.chk_wv2 = self._chk_with_help(
            opts_frame,
            "[Universal] WebView2 e Web Feed Sob Demanda",
            self.var_webview2_ondemand,
            "Ativado para todas as versões do Windows 11. Mantém o WebView2 Runtime intacto (100% compatível), "
            "mas impede pré-carregamento no boot, execução em segundo plano e feeds/widgets web à toa (AllowNewsAndInterests=0, "
            "StartupBoostEnabled=0, BackgroundModeEnabled=0, StandaloneHubsSidebarEnabled=0).",
            return_widget=True
        )

        _, self.chk_old_pc = self._chk_with_help(
            opts_frame,
            "[PC Fraco/Antigo] Perfil 4-8 GB RAM / HD ou SSD lento",
            self.var_old_pc_mode,
            "Prioriza o aplicativo em primeiro plano (Win32PrioritySeparation=0x26), coloca SysMain (Superfetch) "
            "e WSearch (indexação) em modo Manual para evitar 100% de disco em HDs/SSDs básicos e mantém ClearType e pagefile automáticos.",
            return_widget=True
        )

        self.sep1 = ttk.Separator(opts_frame, orient="horizontal")
        self.sep1.pack(fill="x", pady=2)

        _, self.chk_ultra_nano = self._chk_with_help(
            opts_frame,
            "[22H2/23H2] Modo Ultra-Nano OOBE-Safe",
            self.var_ultra_nano,
            "Reduz ainda mais o uso de disco e RAM (~650 MB RAM / < 4.2 GB disco), removendo fontes "
            "asiáticas/extras e serviços não essenciais no pós-login, mantendo OOBE e Shell intactos.\n"
            "Bloqueado automaticamente em builds 24H2/25H2+ (Germanium).",
            return_widget=True
        )
        self.lbl_ultra_nano_hint = ttk.Label(
            opts_frame,
            text="      ↳ Aguardando ISO...",
            foreground="#a6adc8",
            font=("Segoe UI", 8)
        )
        self.lbl_ultra_nano_hint.pack(anchor="w")

        self.row_opt_extra = ttk.Frame(opts_frame)
        self.row_opt_extra.pack(fill="x", pady=1)
        self.chk_winre = ttk.Checkbutton(self.row_opt_extra, text="[Opcional] Remover WinRE", variable=self.var_remove_winre)
        self.chk_winre.pack(side="left")
        make_help_icon(
            self.row_opt_extra,
            "Remove o arquivo winre.wim (Ambiente de Recuperação do Windows), economizando cerca de 550 MB no disco."
        ).pack(side="left", padx=(6, 16))

        self.chk_esd = ttk.Checkbutton(self.row_opt_extra, text="[Opcional] Converter WIM → ESD", variable=self.var_convert_esd)
        self.chk_esd.pack(side="left")
        make_help_icon(
            self.row_opt_extra,
            "Converte install.wim para install.esd com compressão sólida LZMS (Recovery). "
            "A ISO fica ~32% menor, mas o processo de exportação leva mais tempo."
        ).pack(side="left", padx=(6, 0))

        self.sep2 = ttk.Separator(opts_frame, orient="horizontal")
        self.sep2.pack(fill="x", pady=2)

        _, self.chk_defender = self._chk_with_help(
            opts_frame,
            "Desativar Windows Defender",
            self.var_remove_defender,
            "Desativa os serviços e políticas do Windows Defender offline (WinDefend, WdFilter, etc.), "
            "liberando cerca de 200 MB de RAM sem quebrar o Windows Update.",
            return_widget=True
        )

        self.panda_row = ttk.Frame(opts_frame)
        self.panda_row.pack(fill="x", pady=(1, 0))
        ttk.Checkbutton(
            self.panda_row,
            text="Instalar Panda Free (.exe):",
            variable=self.var_install_panda,
            command=self.toggle_panda_controls
        ).pack(side="left")
        make_help_icon(
            self.panda_row,
            "Embute o instalador offline completo do Panda Free Antivirus para instalação silenciosa pós-login "
            "(/quiet /norestart /silent). Marca automaticamente a desativação do Defender."
        ).pack(side="left", padx=(4, 6))
        self.entry_panda = ttk.Entry(self.panda_row, textvariable=self.panda_installer_path, width=44, state="disabled")
        self.entry_panda.pack(side="left", padx=4, fill="x", expand=True)
        self.btn_panda = ttk.Button(self.panda_row, text="Selecionar .exe...", command=self.select_panda_exe, state="disabled")
        self.btn_panda.pack(side="left")

        self.sep3 = ttk.Separator(opts_frame, orient="horizontal")
        self.sep3.pack(fill="x", pady=2)

        _, self.chk_ctx_menu = self._chk_with_help(
            opts_frame,
            "[0,9 GB] Menu de Contexto Super",
            self.var_super_context_menu,
            "Adiciona o menu 'Ferramentas Super (0,9 GB)' ao segurar Shift + Botão Direito na área de trabalho, "
            "com atalhos para Limpar RAM, Ativar/Desativar Spooler (Impressora), Limpeza de Disco, Serviços e Desinstalar Programas.",
            return_widget=True
        )

        self.sab_row = ttk.Frame(opts_frame)
        self.sab_row.pack(fill="x", pady=(1, 0))
        ttk.Checkbutton(
            self.sab_row,
            text="[0,9 GB] Embutir StartAllBack (.exe):",
            variable=self.var_install_startallback,
            command=self.toggle_sab_controls
        ).pack(side="left")
        make_help_icon(
            self.sab_row,
            "Embute o instalador offline do StartAllBack (/install /silent /elevated). "
            "Substitui partes pesadas do shell WinUI e reduz ~250 a 350 MB no consumo de RAM."
        ).pack(side="left", padx=(4, 6))
        self.entry_sab = ttk.Entry(self.sab_row, textvariable=self.startallback_path, width=32, state="disabled")
        self.entry_sab.pack(side="left", padx=4, fill="x", expand=True)
        self.btn_sab = ttk.Button(self.sab_row, text="Selecionar .exe...", command=self.select_sab_exe, state="disabled")
        self.btn_sab.pack(side="left")

        # Instaladores Silenciosos
        self.apps_frame = ttk.LabelFrame(top_container, text=" Programas para Instalação Silenciosa Pós-Login (Instaladores OFFLINE .exe / .msi) ", padding=4)
        apps_frame = self.apps_frame
        apps_frame.pack(fill="x", pady=3)

        apps_ctrl_row = ttk.Frame(apps_frame)
        apps_ctrl_row.pack(fill="x", pady=(0, 2))
        ttk.Button(apps_ctrl_row, text="+ Adicionar Instaladores", command=self.add_silent_installers).pack(side="left", padx=(0, 4))
        ttk.Button(apps_ctrl_row, text="Editar Parâmetro", command=self.edit_silent_param).pack(side="left", padx=4)
        ttk.Button(apps_ctrl_row, text="Remover", command=self.remove_selected_app).pack(side="left", padx=4)
        ttk.Label(apps_ctrl_row, text="(Timeout 180s/app)", foreground="#a6adc8").pack(side="right")

        self.apps_listbox = tk.Listbox(apps_frame, height=2, bg="#11111b", fg="#cdd6f4", selectbackground="#45475a", font=("Consolas", 8))
        self.apps_listbox.pack(fill="x")

        # ================= PAINEL INFERIOR: BOTÕES + BARRA DE ETAPA + LOG AMPLO =================
        btn_row = ttk.Frame(bottom_container)
        btn_row.pack(fill="x", pady=(2, 4))
        self.btn_start = ttk.Button(btn_row, text="CONSTRUIR ISO OTIMIZADA (COMPLETO)", style="Accent.TButton", command=self.start_process)
        self.btn_start.pack(side="left", fill="x", expand=True, padx=(0, 4))

        self.btn_pack_only = ttk.Button(btn_row, text="Apenas Empacotar ISO Existente", command=self.start_pack_only)
        self.btn_pack_only.pack(side="left", padx=4)

        self.btn_clear_log = ttk.Button(btn_row, text="Limpar Log", command=self.clear_log)
        self.btn_clear_log.pack(side="left", padx=(4, 0))

        # Indicador visual destacado da etapa atual
        self.lbl_current_step = ttk.Label(
            bottom_container,
            text="Status: Pronto para iniciar.",
            foreground="#89dceb",
            font=("Segoe UI", 9, "bold")
        )
        self.lbl_current_step.pack(anchor="w", pady=(0, 2))

        self.progress = ttk.Progressbar(bottom_container, mode="indeterminate")
        self.progress.pack(fill="x", pady=(0, 4))

        log_header = ttk.Frame(bottom_container)
        log_header.pack(fill="x")
        ttk.Label(log_header, text="Log de Auditoria e Etapas do Processo (Arraste a divisória acima para aumentar/diminuir):", font=("Segoe UI", 9, "bold")).pack(side="left")
        ttk.Label(log_header, text="Havword Edition", foreground="#89b4fa", font=("Segoe UI", 8, "italic", "bold")).pack(side="right")

        log_box_frame = ttk.Frame(bottom_container)
        log_box_frame.pack(fill="both", expand=True, pady=(2, 0))

        self.log_box = tk.Text(
            log_box_frame,
            height=14,
            bg="#11111b",
            fg="#a6e3a1",
            font=("Consolas", 9),
            wrap="word",
            state="disabled"
        )
        log_scroll = ttk.Scrollbar(log_box_frame, orient="vertical", command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=log_scroll.set)
        self.log_box.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

    def switch_mode(self):
        if self.is_running:
            messagebox.showwarning("Aguarde", "Não é possível trocar de modo durante a construção da ISO.")
            return
        dlg = ModeSelectorDialog(self.root)
        if dlg.result in ("simple", "advanced"):
            self.ui_mode = dlg.result
            self.apply_ui_mode()
            mode_label = "Modo Simples (Seguro)" if self.ui_mode == "simple" else "Modo Avançado (Completo)"
            self.root.title(f"Win11 Extreme ISO Debloater v28 — {mode_label}")
            self.log(f"[Interface] Modo alterado para: {mode_label}.")

    def on_simple_edition_selected(self, event=None):
        val = self.simple_edition_var.get()
        m = re.search(r"Índice\s+(\d+)", val)
        if m:
            target_idx = m.group(1)
            for idx_s, _, var in self.edition_vars:
                var.set(idx_s == target_idx)
            self.manual_indices.set(target_idx)
            cur_out = self.output_path.get().strip()
            default_dir = os.path.join(self.app_dir, "Nova ISO")
            if cur_out and os.path.dirname(os.path.abspath(cur_out)) == os.path.abspath(default_dir):
                self.output_path.set(self.build_auto_output_path(selected_indices=[target_idx]))

    def sync_simple_options(self):
        opt = self.simple_opt_var.get()
        bloat = self.simple_bloat_var.get()
        self.var_winui_lite.set(opt)
        self.var_compact_os.set(opt)
        self.var_winsxs_reset.set(opt)
        self.var_super_context_menu.set(opt)
        self.var_webview2_ondemand.set(True)
        self.var_remove_edge.set(bloat)

    def toggle_simple_log(self):
        self.simple_log_visible = not self.simple_log_visible
        if self.simple_log_visible:
            self.simple_log_frame.pack(fill="both", expand=True, pady=(8, 0))
            self.btn_toggle_simple_log.configure(text="Ocultar log técnico")
            self.root.geometry("760x720")
        else:
            self.simple_log_frame.pack_forget()
            self.btn_toggle_simple_log.configure(text="Mostrar log técnico")
            self.root.geometry("760x520")

    def apply_ui_mode(self):
        is_simple = (self.ui_mode == "simple")
        if is_simple:
            self.adv_paned.pack_forget()
            self.simple_frame.pack(fill="both", expand=True)
            self.root.minsize(700, 480)
            self.root.geometry("760x720" if self.simple_log_visible else "760x520")

            # Desativar opções agressivas no Modo Simples
            self.var_extreme_ram.set(False)
            self.var_disable_vbs.set(False)
            self.var_ultra_nano.set(False)
            self.var_remove_winre.set(False)
            self.var_convert_esd.set(False)
            self.var_remove_defender.set(False)
            self.var_install_panda.set(False)
            self.var_install_startallback.set(False)
            self.var_strict_ms_guard.set(True)
            self.sync_simple_options()
            self.toggle_auto_user_entry()
        else:
            self.simple_frame.pack_forget()
            self.adv_paned.pack(fill="both", expand=True, padx=10, pady=8)
            screen_h = self.root.winfo_screenheight()
            win_h = min(max(screen_h - 60, 860), 1120)
            self.root.minsize(900, 820)
            self.root.geometry(f"940x{win_h}")
            self.toggle_auto_user_entry()

    def toggle_auto_user_entry(self):
        st = "normal" if self.var_auto_local_account.get() else "disabled"
        self.entry_auto_user.configure(state=st)
        if hasattr(self, "entry_simple_user"):
            self.entry_simple_user.configure(state=st)

    def clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def set_step_status(self, text):
        self.root.after(0, lambda: self.lbl_current_step.configure(text=f"Status: {text}"))
        if hasattr(self, "lbl_simple_step"):
            self.root.after(0, lambda: self.lbl_simple_step.configure(text=f"Status: {text}"))

    def apply_build_compatibility_locks(self, build_num):
        self.detected_build_num = build_num
        ver_tag, is_classic_22_23, desc = classify_build(build_num)
        if ver_tag:
            self.detected_win_version = ver_tag

        self.lbl_build_banner.configure(
            text=desc,
            foreground="#a6e3a1" if is_classic_22_23 else ("#89b4fa" if build_num >= 26000 else "#f9e2af")
        )

        if build_num == 0:
            self.var_ultra_nano.set(False)
            self.chk_ultra_nano.configure(state="disabled")
            self.lbl_ultra_nano_hint.configure(
                text="      ↳ Aguardando ISO: será liberado automaticamente se a ISO for Windows 11 22H2 ou 23H2 (Build < 26000).",
                foreground="#a6adc8"
            )
        elif is_classic_22_23:
            self.chk_ultra_nano.configure(state="normal")
            if self.ui_mode == "advanced":
                self.var_ultra_nano.set(True)
            self.lbl_ultra_nano_hint.configure(
                text=f"      ↳ COMPATÍVEL ({ver_tag} Build {build_num}): Ativado! ~650 MB RAM e < 4.2 GB disco com OOBE/Shell blindados.",
                foreground="#a6e3a1"
            )
        else:
            self.var_ultra_nano.set(False)
            self.chk_ultra_nano.configure(state="disabled")
            self.lbl_ultra_nano_hint.configure(
                text=f"      ↳ BLOQUEADO POR SEGURANÇA ({ver_tag} Build {build_num}): Incompatível com Germanium; usando perfil Germanium-Safe.",
                foreground="#f38ba8"
            )

    def populate_edition_checkboxes(self, items):
        for widget in self.ed_inner_frame.winfo_children():
            widget.destroy()
        self.edition_vars.clear()

        for idx_str, name_str, checked in items:
            var = tk.BooleanVar(value=checked)
            self.edition_vars.append((idx_str, name_str, var))
            cb = tk.Checkbutton(
                self.ed_inner_frame,
                text=f"Índice {idx_str}  —  {name_str}",
                variable=var,
                command=self.sync_indices_from_checkboxes,
                bg="#11111b",
                fg="#cdd6f4",
                selectcolor="#313244",
                activebackground="#11111b",
                activeforeground="#89b4fa",
                font=("Consolas", 8),
                anchor="w"
            )
            cb.pack(fill="x", padx=6, pady=0)

        self.sync_indices_from_checkboxes()
        if hasattr(self, "simple_edition_combo") and items:
            combo_vals = [f"Índice {idx_s} — {name_s}" for idx_s, name_s, _ in items]
            self.simple_edition_combo["values"] = combo_vals
            default_sel = next((f"Índice {idx_s} — {name_s}" for idx_s, name_s, chk in items if chk), combo_vals[0])
            self.simple_edition_var.set(default_sel)

    def sync_indices_from_checkboxes(self):
        selected = [idx for idx, _, var in self.edition_vars if var.get()]
        self.manual_indices.set(",".join(selected))
        cur_out = self.output_path.get().strip()
        default_dir = os.path.join(self.app_dir, "Nova ISO")
        if cur_out and os.path.dirname(os.path.abspath(cur_out)) == os.path.abspath(default_dir):
            self.output_path.set(self.build_auto_output_path(selected_indices=selected))

    def set_editions_preset(self, mode):
        for idx, name, var in self.edition_vars:
            low = name.lower()
            if mode == "all":
                var.set(True)
            elif mode == "pro":
                var.set("pro" in low and " n" not in low and "workstation" not in low and "education" not in low)
            elif mode == "home_pro":
                is_home = ("home" in low and " n" not in low)
                is_pro = ("pro" in low and " n" not in low and "workstation" not in low and "education" not in low)
                var.set(is_home or is_pro)
        self.sync_indices_from_checkboxes()

    def reload_iso_editions(self):
        path = self.iso_path.get().strip()
        if not path or not os.path.exists(path):
            messagebox.showwarning("Aviso", "Selecione primeiro um arquivo ISO válido.")
            return
        self.inspect_and_audit_iso(path)

    def trigger_full_iso_validation(self):
        path = self.iso_path.get().strip()
        if not path or not os.path.exists(path):
            messagebox.showwarning("Aviso", "Selecione primeiro um arquivo ISO válido.")
            return
        self.inspect_and_audit_iso(path, force_hash=True)

    def toggle_panda_controls(self):
        state = "normal" if self.var_install_panda.get() else "disabled"
        self.entry_panda.configure(state=state)
        self.btn_panda.configure(state=state)
        if self.var_install_panda.get() and not self.panda_installer_path.get():
            self.select_panda_exe()

    def toggle_sab_controls(self):
        state = "normal" if self.var_install_startallback.get() else "disabled"
        self.entry_sab.configure(state=state)
        self.btn_sab.configure(state=state)
        if self.var_install_startallback.get() and not self.startallback_path.get():
            self.select_sab_exe()

    def select_sab_exe(self):
        path = filedialog.askopenfilename(
            title="Selecione o instalador OFFLINE do StartAllBack (.exe)",
            filetypes=[("Executáveis", "*.exe")]
        )
        if path:
            self.startallback_path.set(path)

    def select_panda_exe(self):
        path = filedialog.askopenfilename(
            title="Selecione o instalador OFFLINE completo do Panda Free Antivirus (.exe)",
            filetypes=[("Executáveis", "*.exe")]
        )
        if path:
            self.panda_installer_path.set(path)
            self.var_remove_defender.set(True)

    def guess_silent_flags(self, filepath):
        name = os.path.basename(filepath).lower()
        if name.endswith(".msi"):
            return "/qn /norestart"
        if "chrome" in name:
            return "/silent /install"
        if "firefox" in name or "librewolf" in name or "waterfox" in name:
            return "-ms"
        if "brave" in name or "opera" in name:
            return "--silent --system-level"
        if "vlc" in name or "7z" in name or "notepad" in name or "winrar" in name or "sumatra" in name:
            return "/S"
        if "anydesk" in name:
            return r'--install "C:\Program Files (x86)\AnyDesk" --start-with-win --silent'
        if "rustdesk" in name:
            return "--silent-install"
        if "libreoffice" in name:
            return "/qn /norestart"
        if "foxit" in name or "adobe" in name:
            return "/sAll /rs /rps /msi /norestart /quiet"
        if "panda" in name:
            return "/quiet /norestart /silent"
        return "/S /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /quiet"

    def add_silent_installers(self):
        paths = filedialog.askopenfilenames(
            title="Selecione os instaladores OFFLINE (.exe ou .msi)",
            filetypes=[("Instaladores", "*.exe *.msi"), ("Todos os arquivos", "*.*")]
        )
        for p in paths:
            fname = os.path.basename(p)
            flags = self.guess_silent_flags(p)
            self.silent_apps.append((p, fname, flags))
            self.apps_listbox.insert("end", f"{fname}  -->  [Parâmetros: {flags}]")

    def edit_silent_param(self):
        sel = self.apps_listbox.curselection()
        if not sel:
            messagebox.showinfo("Aviso", "Selecione um programa na lista para editar os parâmetros silenciosos.")
            return
        idx = sel[0]
        full_path, fname, current_flags = self.silent_apps[idx]

        top = tk.Toplevel(self.root)
        top.title(f"Parâmetros Silenciosos - {fname}")
        top.geometry("500x150")
        top.configure(bg="#1e1e2e")
        top.transient(self.root)
        top.grab_set()

        ttk.Label(top, text=f"Argumentos de linha de comando para {fname}:").pack(anchor="w", padx=15, pady=(15, 5))
        var_flag = tk.StringVar(value=current_flags)
        ent = ttk.Entry(top, textvariable=var_flag, width=65)
        ent.pack(padx=15, pady=5)
        ent.focus_set()

        def save_flag():
            new_flag = var_flag.get().strip()
            self.silent_apps[idx] = (full_path, fname, new_flag)
            self.apps_listbox.delete(idx)
            self.apps_listbox.insert(idx, f"{fname}  -->  [Parâmetros: {new_flag}]")
            top.destroy()

        ttk.Button(top, text="Salvar Parâmetro", command=save_flag).pack(pady=10)

    def remove_selected_app(self):
        sel = self.apps_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        self.silent_apps.pop(idx)
        self.apps_listbox.delete(idx)

    def log(self, msg):
        self.root.after(0, self._append_log, msg)

    def _append_log(self, msg):
        for box in (self.log_box, getattr(self, "simple_log_box", None)):
            if box is not None:
                box.configure(state="normal")
                box.insert("end", f"{msg}\n")
                box.see("end")
                box.configure(state="disabled")

    def run_cmd(self, cmd, ignore_error=False):
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            encoding="utf-8", errors="replace", startupinfo=startupinfo, shell=isinstance(cmd, str)
        )
        output_lines = []
        for line in process.stdout:
            clean = line.strip()
            if clean:
                output_lines.append(clean)
        process.wait()
        if process.returncode != 0 and not ignore_error:
            raise RuntimeError(f"Erro ao executar: {cmd}\nSaída: {' | '.join(output_lines[-5:])}")
        return "\n".join(output_lines)

    def build_auto_output_path(self, selected_indices=None, version_override=None):
        nova_iso_dir = os.path.join(self.app_dir, "Nova ISO")
        os.makedirs(nova_iso_dir, exist_ok=True)

        ver = (version_override or self.detected_win_version or "").strip()
        if not ver and self.iso_path.get():
            m = re.search(r"(2[1-9]H[12])", os.path.basename(self.iso_path.get()), re.IGNORECASE)
            if m:
                ver = m.group(1).upper()

        if selected_indices is None:
            selected_indices = [x.strip() for x in self.manual_indices.get().split(",") if x.strip()]

        edition_tag = "AIO"
        if len(selected_indices) == 1:
            target_idx = selected_indices[0]
            matched_name = ""
            for idx_s, name_s, _ in self.edition_vars:
                if idx_s == target_idx:
                    matched_name = name_s
                    break
            if matched_name:
                clean_ed = re.sub(r"(?i)^windows\s*11\s*", "", matched_name).strip()
                clean_ed = re.sub(r"[^A-Za-z0-9]+", "_", clean_ed).strip("_")
                if clean_ed:
                    edition_tag = clean_ed

        parts = ["Win11"]
        if ver:
            parts.append(ver)
        parts.append(edition_tag)
        parts.append("UltraNano" if self.var_ultra_nano.get() else "Debloat")
        filename = "_".join(parts) + ".iso"
        return os.path.join(nova_iso_dir, filename)

    def resolve_paths_before_run(self, selected_indices=None):
        if not self.work_dir.get().strip():
            self.work_dir.set(os.path.join(self.app_dir, "Temp"))
        os.makedirs(self.work_dir.get().strip(), exist_ok=True)

        out = self.output_path.get().strip()
        if not out:
            auto_out = self.build_auto_output_path(selected_indices=selected_indices)
            self.output_path.set(auto_out)
            return auto_out
        parent = os.path.dirname(os.path.abspath(out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        return out

    def check_disk_space_and_paths(self, work_path, out_iso_path):
        """Previne falhas silenciosas do DISM/oscdimg por falta de espaço livre (erro 0x80070070 / 112)."""
        work_drive = os.path.splitdrive(os.path.abspath(work_path))[0] + "\\"
        out_drive = os.path.splitdrive(os.path.abspath(out_iso_path))[0] + "\\"

        free_work_gb = shutil.disk_usage(work_drive).free / (1024 ** 3)
        free_out_gb = shutil.disk_usage(out_drive).free / (1024 ** 3)

        if free_work_gb < 16.0:
            raise RuntimeError(
                f"Espaço livre insuficiente na unidade temporária ({work_drive}): apenas {free_work_gb:.1f} GB livres.\n"
                f"São necessários pelo menos 16 GB livres para extrair e montar o Windows 11 com segurança."
            )
        if free_out_gb < 6.0:
            raise RuntimeError(
                f"Espaço livre insuficiente na unidade de saída ({out_drive}): apenas {free_out_gb:.1f} GB livres.\n"
                f"São necessários pelo menos 6 GB livres para salvar a ISO final."
            )
        self.log(f"[Pre-Check] Espaço em disco OK ({work_drive}: {free_work_gb:.1f} GB livres | {out_drive}: {free_out_gb:.1f} GB livres).")

    def select_iso(self):
        path = filedialog.askopenfilename(filetypes=[("Arquivos ISO", "*.iso")])
        if path:
            self.iso_path.set(path)
            self.detected_win_version = ""
            self.detected_build_num = 0
            self.computed_sha256 = ""
            self.iso_verified_ok = False
            self.inspect_and_audit_iso(path, force_hash=True)

    def select_output(self):
        path = filedialog.asksaveasfilename(defaultextension=".iso", filetypes=[("Arquivos ISO", "*.iso")])
        if path:
            self.output_path.set(path)

    def select_workdir(self):
        path = filedialog.askdirectory()
        if path:
            self.work_dir.set(path)

    def perform_sync_security_audit(self, iso_file, log_to_ui=True):
        if log_to_ui:
            self.log("[Auditoria de Segurança] Verificando certificados Authenticode Microsoft na ISO...")
        sig_status, sig_msg = verify_iso_authenticity_ps(iso_file)

        if log_to_ui:
            self.log("[Auditoria de Segurança] Calculando hash SHA-256 da imagem ISO (aguarde)...")
        sha256_val = compute_sha256(iso_file)
        self.computed_sha256 = sha256_val

        user_expected = re.sub(r"[^A-Fa-f0-9]", "", self.expected_sha256.get()).upper()
        hash_detail = f"SHA-256: {sha256_val}"

        if user_expected:
            if len(user_expected) != 64:
                return False, f"O SHA-256 informado manualmente tem {len(user_expected)} caracteres (precisa ter 64 caracteres hexadecimais)."
            if user_expected != sha256_val:
                return False, f"HASH SHA-256 DIVERGENTE! A ISO foi corrompida ou adulterada.\nEsperado: {user_expected}\nCalculado: {sha256_val}"
            hash_detail = f"SHA-256 OFICIAL CONFIRMADO: {sha256_val}"
        else:
            sidecar_res, sidecar_info = lookup_sha256_in_sidecar(iso_file, sha256_val)
            if sidecar_res == "MISMATCH":
                return False, f"HASH SHA-256 DIVERGENTE com arquivo {sidecar_info}! ISO adulterada ou corrompida."
            elif sidecar_res == "MATCH":
                hash_detail = f"SHA-256 confirmado via {sidecar_info}: {sha256_val}"

        if sig_status == "FAIL":
            return False, f"FALHA NA AUTENTICIDADE MICROSOFT: {sig_msg}\n{hash_detail}"

        if sig_status == "WARN":
            return True, f"AVISO: {sig_msg} | {hash_detail}"

        return True, f"AUTÊNTICA MICROSOFT ({sig_msg}) | {hash_detail}"

    def inspect_and_audit_iso(self, iso_file, force_hash=True):
        self.lbl_security_status.configure(
            text="   [Segurança] Auditando certificados digitais Microsoft Corporation e SHA-256 da ISO...",
            foreground="#f9e2af"
        )
        self.set_step_status("Auditando ISO selecionada...")
        self.log("Iniciando auditoria de autenticidade Microsoft + leitura de Build/Edições...")

        def _worker():
            try:
                is_ok, report = self.perform_sync_security_audit(iso_file, log_to_ui=True)
                self.iso_verified_ok = is_ok

                def _update_sec_banner():
                    if is_ok:
                        self.lbl_security_status.configure(
                            text=f"   [APROVADA] {report[:138]}...",
                            foreground="#a6e3a1"
                        )
                        if hasattr(self, "lbl_simple_iso_status"):
                            self.lbl_simple_iso_status.configure(text="ISO oficial verificada e aprovada.", foreground="#a6e3a1")
                    else:
                        self.lbl_security_status.configure(
                            text=f"   [BLOQUEADA / SUSPEITA] {report[:135]}...",
                            foreground="#f38ba8"
                        )
                        if hasattr(self, "lbl_simple_iso_status"):
                            self.lbl_simple_iso_status.configure(text="Atenção: ISO falhou na verificação de segurança.", foreground="#f38ba8")
                self.root.after(0, _update_sec_banner)
                self.log(f"[Resultado Auditoria] {report}")

                if not is_ok and self.var_strict_ms_guard.get():
                    self.root.after(0, lambda: messagebox.showerror(
                        "Alerta de Segurança — ISO Rejeitada",
                        f"A ISO selecionada NÃO passou na auditoria de autenticidade Microsoft!\n\nDetalhes:\n{report}"
                    ))

                ps_script = (
                    f"$ErrorActionPreference='Stop'; "
                    f"$iso = Mount-DiskImage -ImagePath '{iso_file}' -Access ReadOnly -PassThru; "
                    f"Start-Sleep -Milliseconds 600; "
                    f"$vol = $iso | Get-Volume; "
                    f"$drv = $vol.DriveLetter; "
                    f"$wim = if (Test-Path \"${{drv}}:\\sources\\install.wim\") {{ \"${{drv}}:\\sources\\install.wim\" }} else {{ \"${{drv}}:\\sources\\install.esd\" }}; "
                    f"$imgs = Get-WindowsImage -ImagePath $wim; "
                    f"$first = Get-WindowsImage -ImagePath $wim -Index $imgs[0].ImageIndex; "
                    f"$b = [int]$first.Build; "
                    f"Write-Output \"BUILD|$b\"; "
                    f"foreach ($i in $imgs) {{ Write-Output \"$($i.ImageIndex)|$($i.ImageName)\" }}; "
                    f"Dismount-DiskImage -ImagePath '{iso_file}' | Out-Null"
                )
                raw = self.run_cmd([
                    "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-Command", f"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {ps_script}"
                ])

                found = []
                detected_build = 0
                for line in raw.splitlines():
                    if "|" in line:
                        left_part, right_part = line.split("|", 1)
                        left_part = left_part.strip()
                        right_part = right_part.strip()
                        if left_part == "BUILD" and right_part.isdigit():
                            detected_build = int(right_part)
                        elif left_part.isdigit() and right_part:
                            is_pro = ("pro" in right_part.lower() and " n" not in right_part.lower() and "workstation" not in right_part.lower() and "education" not in right_part.lower())
                            found.append((left_part, right_part, is_pro))

                def _apply_found():
                    if detected_build > 0:
                        self.apply_build_compatibility_locks(detected_build)
                    if found:
                        self.populate_edition_checkboxes(found)
                    cur_out = self.output_path.get().strip()
                    default_dir = os.path.join(self.app_dir, "Nova ISO")
                    if not cur_out or os.path.dirname(os.path.abspath(cur_out)) == os.path.abspath(default_dir):
                        self.output_path.set(self.build_auto_output_path())

                self.root.after(0, _apply_found)

                if found:
                    ver_tag, is_classic, _ = classify_build(detected_build)
                    summary = ", ".join([f"{i}={n}" for i, n, _ in found])
                    mode_txt = "Ultra-Nano OOBE-Safe LIBERADO" if is_classic else "Perfil Germanium-Safe (Ultra-Nano bloqueado)"
                    self.log(f"Build {detected_build} ({ver_tag}) -> {mode_txt} | Edições: {summary}")
                self.set_step_status("ISO auditada. Pronto para construir.")
            except Exception as e:
                self.run_cmd(["powershell", "-NoProfile", "-Command", f"Dismount-DiskImage -ImagePath '{iso_file}'"], ignore_error=True)
                self.log(f"Erro na auditoria/leitura da ISO: {e}")
                self.set_step_status("Erro ao auditar ISO.")

        threading.Thread(target=_worker, daemon=True).start()

    def get_keep_appx_for_build(self, build_num):
        _, is_classic_22_23, _ = classify_build(build_num)
        keep_list = list(KEEP_APPX_COMMON)
        if not self.var_remove_defender.get():
            keep_list.append("SecHealthUI")
        if not is_classic_22_23:
            keep_list.extend(KEEP_APPX_24H2_EXTRA)
        return list(dict.fromkeys(keep_list))

    def build_setup_scripts(self, apps_staged, build_num):
        _, is_classic_22_23, _ = classify_build(build_num)
        use_ultra_nano = self.var_ultra_nano.get() and is_classic_22_23
        keep_regex = "|".join(self.get_keep_appx_for_build(build_num))

        setup_lines = [
            "@echo off",
            r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent" /v "DisableWindowsConsumerFeatures" /t REG_DWORD /d 1 /f >nul 2>&1',
            r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent" /v "DisableSoftLanding" /t REG_DWORD /d 1 /f >nul 2>&1',
            r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent" /v "DisableCloudOptimizedContent" /t REG_DWORD /d 1 /f >nul 2>&1',
            r'reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v "SilentInstalledAppsEnabled" /t REG_DWORD /d 0 /f >nul 2>&1',
            r'reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v "PreInstalledAppsEnabled" /t REG_DWORD /d 0 /f >nul 2>&1',
            r'reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" /v "OemPreInstalledAppsEnabled" /t REG_DWORD /d 0 /f >nul 2>&1',
            'powershell -NoProfile -Command "Enable-MMAgent -MemoryCompression" >nul 2>&1',
            r'schtasks /Change /TN "\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser" /Disable >nul 2>&1',
            r'schtasks /Change /TN "\Microsoft\Windows\Application Experience\ProgramDataUpdater" /Disable >nul 2>&1',
            r'schtasks /Change /TN "\Microsoft\Windows\Customer Experience Improvement Program\Consolidator" /Disable >nul 2>&1',
            r'schtasks /Change /TN "\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip" /Disable >nul 2>&1',
            r'schtasks /Change /TN "\Microsoft\Windows\Printing\EduPrintProv" /Disable >nul 2>&1',
            r'schtasks /Change /TN "\Microsoft\Windows\Printing\PrinterCleanupTask" /Disable >nul 2>&1',
        ]

        if self.var_webview2_ondemand.get():
            setup_lines.extend([
                r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v "StartupBoostEnabled" /t REG_DWORD /d 0 /f >nul 2>&1',
                r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v "BackgroundModeEnabled" /t REG_DWORD /d 0 /f >nul 2>&1',
                r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v "StandaloneHubsSidebarEnabled" /t REG_DWORD /d 0 /f >nul 2>&1',
                r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\EdgeUI" /v "AllowEdgeSwipe" /t REG_DWORD /d 0 /f >nul 2>&1',
                r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Dsh" /v "AllowNewsAndInterests" /t REG_DWORD /d 0 /f >nul 2>&1',
                r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds" /v "EnableFeeds" /t REG_DWORD /d 0 /f >nul 2>&1',
                r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot" /v "TurnOffWindowsCopilot" /t REG_DWORD /d 1 /f >nul 2>&1',
            ])

        if not self.var_remove_defender.get():
            setup_lines.append(r'reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan" /v "AvgCPULoadFactor" /t REG_DWORD /d 15 /f >nul 2>&1')

        setup_lines.append(
            r'reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v "Win11CustomPostSetup" /t REG_SZ /d "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Windows\Setup\Scripts\InstallApps_PostLogin.ps1" /f >nul 2>&1'
        )
        setup_lines.append('del /f /q "%~f0" >nul 2>&1')
        setup_cmd = "\n".join(setup_lines) + "\n"

        ps_lines = [
            '$ErrorActionPreference = "SilentlyContinue"',
            '$AppDir = "C:\\Windows\\Setup\\Scripts\\Apps"',
            'Start-Sleep -Seconds 25',
            f'$KeepPattern = "{keep_regex}"',
            'Get-AppxPackage | Where-Object { $_.NonRemovable -eq $false -and $_.Name -notmatch $KeepPattern } | Remove-AppxPackage -ErrorAction SilentlyContinue',
            'Get-AppxProvisionedPackage -Online | Where-Object { $_.PackageName -notmatch $KeepPattern } | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue',
            'function Run-WithTimeout($FilePath, $Arguments, $TimeoutSec = 180) {',
            '    if ($Arguments -and $Arguments.Trim() -ne "") {',
            '        $p = Start-Process -FilePath $FilePath -ArgumentList $Arguments -PassThru -WindowStyle Hidden',
            '    } else {',
            '        $p = Start-Process -FilePath $FilePath -PassThru -WindowStyle Hidden',
            '    }',
            '    if ($p -and -not $p.WaitForExit($TimeoutSec * 1000)) {',
            '        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue',
            '    }',
            '}',
        ]

        if apps_staged:
            for fname, flags in apps_staged:
                safe_flags = flags.replace('"', '`"')
                if fname.lower().endswith(".msi"):
                    ps_lines.append(f'Run-WithTimeout -FilePath "msiexec.exe" -Arguments "/i `"$AppDir\\{fname}`" {safe_flags}" -TimeoutSec 180')
                else:
                    ps_lines.append(f'Run-WithTimeout -FilePath "$AppDir\\{fname}" -Arguments "{safe_flags}" -TimeoutSec 180')
            ps_lines.append('Remove-Item -Path $AppDir -Recurse -Force -ErrorAction SilentlyContinue')

        # Desativar AppReadiness e FontCache SOMENTE após o primeiro login completo
        if self.var_extreme_ram.get():
            ps_lines.append('Stop-Service -Name "AppReadiness" -Force -ErrorAction SilentlyContinue')
            ps_lines.append('Set-Service -Name "AppReadiness" -StartupType Disabled -ErrorAction SilentlyContinue')
            if use_ultra_nano:
                ps_lines.append('Stop-Service -Name "FontCache" -Force -ErrorAction SilentlyContinue')
                ps_lines.append('Set-Service -Name "FontCache" -StartupType Disabled -ErrorAction SilentlyContinue')

        if self.var_compact_os.get():
            # /CompactOS:always já aplica LZX apenas nos binários elegíveis pelo kernel (exclui drivers .sys automaticamente)
            ps_lines.append('Start-Process -FilePath "compact.exe" -ArgumentList "/CompactOS:always" -WindowStyle Hidden')

        ps_lines.append('Remove-Item -Path $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue')
        ps_script = "\n".join(ps_lines) + "\n"

        return setup_cmd, ps_script

    def detect_mounted_build(self, mount_dir):
        try:
            soft_hive = os.path.join(mount_dir, "Windows", "System32", "config", "SOFTWARE")
            self.run_cmd(["reg", "load", r"HKLM\TMP_VER", soft_hive])
            raw = self.run_cmd(["reg", "query", r"HKLM\TMP_VER\Microsoft\Windows NT\CurrentVersion", "/v", "CurrentBuildNumber"], ignore_error=True)
            self.run_cmd(["reg", "unload", r"HKLM\TMP_VER"], ignore_error=True)
            m = re.search(r"CurrentBuildNumber\s+REG_SZ\s+(\d+)", raw)
            if m:
                return int(m.group(1))
        except Exception:
            self.run_cmd(["reg", "unload", r"HKLM\TMP_VER"], ignore_error=True)
        return self.detected_build_num

    def optimize_mounted_image(self, mount_dir, edition_label):
        build_num = self.detect_mounted_build(mount_dir)
        ver_tag, is_classic_22_23, _ = classify_build(build_num)
        use_ultra_nano = self.var_ultra_nano.get() and is_classic_22_23

        profile_name = f"Ultra-Nano OOBE-Safe ({ver_tag} Build {build_num})" if use_ultra_nano else f"Germanium-Safe ({ver_tag} Build {build_num})"
        self.log(f"   [{edition_label}] Perfil ativo: {profile_name}")

        keep_list = self.get_keep_appx_for_build(build_num)
        raw_apps = self.run_cmd(["dism", f"/Image:{mount_dir}", "/Get-ProvisionedAppxPackages"])
        packages_to_remove = []
        for line in raw_apps.splitlines():
            if "PackageName :" in line or "Nome do Pacote :" in line:
                pkg_name = line.split(":")[1].strip()
                if not any(keep.lower() in pkg_name.lower() for keep in keep_list):
                    packages_to_remove.append(pkg_name)

        for pkg in packages_to_remove:
            self.run_cmd(["dism", f"/Image:{mount_dir}", "/Remove-ProvisionedAppxPackage", f"/PackageName:{pkg}"], ignore_error=True)
        self.log(f"   [{edition_label}] {len(packages_to_remove)} pacotes Appx removidos (pacotes OOBE/Shell/Store blindados).")

        for cap in REMOVE_CAPABILITIES_BASE:
            self.run_cmd(["dism", f"/Image:{mount_dir}", "/Remove-Capability", f"/CapabilityName:{cap}~~~~0.0.1.0"], ignore_error=True)

        if self.var_remove_edge.get():
            self.log(f"   [{edition_label}] Removendo Microsoft Edge e OneDrive Setup (preservando EdgeWebView para OOBE)...")
            edge_dirs = [
                os.path.join(mount_dir, "Program Files (x86)", "Microsoft", "Edge"),
                os.path.join(mount_dir, "Program Files (x86)", "Microsoft", "EdgeUpdate"),
                os.path.join(mount_dir, "Program Files (x86)", "Microsoft", "EdgeCore"),
                os.path.join(mount_dir, "Program Files", "Microsoft", "Edge"),
            ]
            for d in edge_dirs:
                if os.path.exists(d):
                    shutil.rmtree(d, ignore_errors=True)

            onedrive_setup = os.path.join(mount_dir, "Windows", "SysWOW64", "OneDriveSetup.exe")
            if os.path.exists(onedrive_setup):
                os.remove(onedrive_setup)

        if use_ultra_nano:
            self.log(f"   [{edition_label}] Aplicando redução de disco Ultra-Nano (fontes asiáticas/extras)...")
            fonts_dir = os.path.join(mount_dir, "Windows", "Fonts")
            if os.path.exists(fonts_dir):
                for fname in os.listdir(fonts_dir):
                    low_f = fname.lower()
                    if low_f.startswith(("mingliu", "msyh", "msjh", "malgun", "yugoth", "meiryo", "simsun", "simhei", "msgothic")):
                        try:
                            os.remove(os.path.join(fonts_dir, fname))
                        except Exception:
                            pass

        if self.var_remove_winre.get():
            winre_file = os.path.join(mount_dir, "Windows", "System32", "Recovery", "winre.wim")
            if os.path.exists(winre_file):
                self.log(f"   [{edition_label}] Removendo winre.wim (~550 MB economizados)...")
                os.remove(winre_file)

        self.log(f"   [{edition_label}] Aplicando políticas de Registro Offline...")
        soft_hive = os.path.join(mount_dir, "Windows", "System32", "config", "SOFTWARE")
        sys_hive = os.path.join(mount_dir, "Windows", "System32", "config", "SYSTEM")
        def_hive = os.path.join(mount_dir, "Users", "Default", "NTUSER.DAT")

        self.run_cmd(["reg", "load", r"HKLM\OFF_SOFT", soft_hive])
        self.run_cmd(["reg", "load", r"HKLM\OFF_SYS", sys_hive])
        self.run_cmd(["reg", "load", r"HKLM\OFF_DEF", def_hive])

        reg_commands = [
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\DataCollection", "/v", "AllowTelemetry", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "/v", "AllowTelemetry", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\CloudContent", "/v", "DisableWindowsConsumerFeatures", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\CloudContent", "/v", "DisableSoftLanding", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\CloudContent", "/v", "DisableCloudOptimizedContent", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\CloudContent", "/v", "DisableConsumerAccountStateContent", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\AppPrivacy", "/v", "LetAppsRunInBackground", "/t", "REG_DWORD", "/d", "2", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "/v", "GlobalUserDisabled", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\WindowsCopilot", "/v", "TurnOffWindowsCopilot", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\WindowsAI", "/v", "DisableAIDataAnalysis", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\Windows Search", "/v", "DisableWebSearch", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\Windows Search", "/v", "ConnectedSearchUseWeb", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\Search", "/v", "SearchboxTaskbarMode", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\Explorer", "/v", "HideRecommendedSection", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "ContentDeliveryAllowed", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "FeatureManagementEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "OemPreInstalledAppsEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "PreInstalledAppsEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "PreInstalledAppsEverEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SilentInstalledAppsEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SoftLandingEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContentEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SystemPaneSuggestionsEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContent-310093Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContent-338387Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContent-338388Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContent-338389Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContent-338393Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContent-353694Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "/v", "SubscribedContent-353696Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Dsh", "/v", "AllowNewsAndInterests", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Microsoft\Windows\CurrentVersion\OOBE", "/v", "BypassNRO", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SYS\Setup\LabConfig", "/v", "BypassTPMCheck", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SYS\Setup\LabConfig", "/v", "BypassSecureBootCheck", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SYS\Setup\LabConfig", "/v", "BypassRAMCheck", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Control\Session Manager\Power", "/v", "HiberbootEnabled", "/t", "REG_DWORD", "/d", "1", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Edge", "/v", "StartupBoostEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Edge", "/v", "BackgroundModeEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
        ]

        if self.var_remove_defender.get():
            defender_services = [
                "WinDefend", "WdNisSvc", "WdNisDrv", "WdFilter", "WdBoot",
                "Sense", "SecurityHealthService", "wscsvc", "SgrmBroker", "SgrmAgent"
            ]
            for dsrv in defender_services:
                if dsrv.lower() not in CRITICAL_PROTECTED_SERVICES:
                    reg_commands.append(["reg", "add", fr"HKLM\OFF_SYS\ControlSet001\Services\{dsrv}", "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f"])

            reg_commands.extend([
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender", "/v", "DisableAntiSpyware", "/t", "REG_DWORD", "/d", "1", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender", "/v", "DisableAntiVirus", "/t", "REG_DWORD", "/d", "1", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender\Real-Time Protection", "/v", "DisableRealtimeMonitoring", "/t", "REG_DWORD", "/d", "1", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender\Real-Time Protection", "/v", "DisableBehaviorMonitoring", "/t", "REG_DWORD", "/d", "1", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender\Spynet", "/v", "SpynetReporting", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender\Spynet", "/v", "SubmitSamplesConsent", "/t", "REG_DWORD", "/d", "2", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Microsoft\Windows Defender\Features", "/v", "TamperProtection", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender Security Center\Notifications", "/v", "DisableNotifications", "/t", "REG_DWORD", "/d", "1", "/f"],
            ])
        else:
            reg_commands.append(["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows Defender\Scan", "/v", "AvgCPULoadFactor", "/t", "REG_DWORD", "/d", "15", "/f"])

        if self.var_winui_lite.get():
            reg_commands.extend([
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "/v", "EnableTransparency", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Microsoft\Windows\CurrentVersion\Themes\Personalize", "/v", "EnableTransparency", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Control Panel\Desktop", "/v", "UserPreferencesMask", "/t", "REG_BINARY", "/d", "9012038010000000", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Control Panel\Desktop\WindowMetrics", "/v", "MinAnimate", "/t", "REG_SZ", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", "/v", "VisualFXSetting", "/t", "REG_DWORD", "/d", "2", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\DWM", "/v", "EnableAeroPeek", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\DWM", "/v", "AlwaysHibernateThumbnails", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\DWM", "/v", "DisallowAnimations", "/t", "REG_DWORD", "/d", "1", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\System", "/v", "EnableActivityFeed", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\System", "/v", "PublishUserActivities", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\System", "/v", "UploadUserActivities", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\CrossDeviceResume\Configuration", "/v", "IsResumeAllowed", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "/v", "IconsOnly", "/t", "REG_DWORD", "/d", "1", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "/v", "ShowSyncProviderNotifications", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "/v", "TaskbarDa", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "/v", "TaskbarMn", "/t", "REG_DWORD", "/d", "0", "/f"],
            ])

        if self.var_disable_vbs.get():
            reg_commands.extend([
                ["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Control\DeviceGuard", "/v", "EnableVirtualizationBasedSecurity", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Control\DeviceGuard", "/v", "RequirePlatformSecurityFeatures", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f"],
            ])

        if self.var_compact_os.get():
            reg_commands.append(["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\WindowsUpdate", "/v", "ExcludeWUDriversInQualityUpdate", "/t", "REG_DWORD", "/d", "1", "/f"])

        if self.var_webview2_ondemand.get():
            self.log(f"   [{edition_label}] Aplicando WebView2 e Web Feed sob demanda (todas as versões)...")
            reg_commands.extend([
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Edge", "/v", "StartupBoostEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Edge", "/v", "BackgroundModeEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Edge", "/v", "StandaloneHubsSidebarEnabled", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\EdgeUI", "/v", "AllowEdgeSwipe", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Dsh", "/v", "AllowNewsAndInterests", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\Windows Feeds", "/v", "EnableFeeds", "/t", "REG_DWORD", "/d", "0", "/f"],
                ["reg", "add", r"HKLM\OFF_SOFT\Policies\Microsoft\Windows\WindowsCopilot", "/v", "TurnOffWindowsCopilot", "/t", "REG_DWORD", "/d", "1", "/f"],
            ])

        if self.var_old_pc_mode.get():
            self.log(f"   [{edition_label}] Aplicando perfil PC Fraco / Antigo (I/O, CPU e RAM)...")
            reg_commands.extend([
                ["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Control\PriorityControl", "/v", "Win32PrioritySeparation", "/t", "REG_DWORD", "/d", "38", "/f"],
                ["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Services\SysMain", "/v", "Start", "/t", "REG_DWORD", "/d", "3", "/f"],
                ["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Services\WSearch", "/v", "Start", "/t", "REG_DWORD", "/d", "3", "/f"],
                ["reg", "add", r"HKLM\OFF_DEF\Control Panel\Desktop", "/v", "FontSmoothing", "/t", "REG_SZ", "/d", "2", "/f"],
            ])

        if self.var_extreme_ram.get():
            services_to_disable = [
                "DiagTrack", "dmwappushservice", "SysMain", "MapsBroker",
                "WSearch", "RetailDemo", "wisvc", "WerSvc",
                "TabletInputService", "RemoteRegistry", "Fax",
                "WbioSrvc", "DusmSvc", "PcaSvc"
            ]

            for srv in services_to_disable:
                if srv.lower() not in CRITICAL_PROTECTED_SERVICES:
                    reg_commands.append(["reg", "add", fr"HKLM\OFF_SYS\ControlSet001\Services\{srv}", "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f"])

            reg_commands.append(["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Services\Spooler", "/v", "Start", "/t", "REG_DWORD", "/d", "3", "/f"])
            reg_commands.append(["reg", "delete", r"HKLM\OFF_SYS\ControlSet001\Services\Spooler", "/v", "DelayedAutoStart", "/f"])
            reg_commands.append(["reg", "add", r"HKLM\OFF_SYS\ControlSet001\Control", "/v", "SvcHostSplitThresholdInKB", "/t", "REG_DWORD", "/d", "38000000", "/f"])

        for cmd in reg_commands:
            self.run_cmd(cmd, ignore_error=True)

        self.run_cmd(["reg", "unload", r"HKLM\OFF_SOFT"])
        self.run_cmd(["reg", "unload", r"HKLM\OFF_SYS"])
        self.run_cmd(["reg", "unload", r"HKLM\OFF_DEF"])

        if self.var_winsxs_reset.get():
            self.log(f"   [{edition_label}] Executando limpeza profunda WinSxS (com fallback automático contra erro 0x800f081f)...")
            res_cleanup = self.run_cmd(["dism", f"/Image:{mount_dir}", "/Cleanup-Image", "/StartComponentCleanup", "/ResetBase"], ignore_error=True)
            if "0x800f" in res_cleanup.lower() or "erro" in res_cleanup.lower() or "error" in res_cleanup.lower():
                self.log(f"   [{edition_label}] /ResetBase recusado por pacotes pendentes; aplicando /StartComponentCleanup padrão seguro...")
                self.run_cmd(["dism", f"/Image:{mount_dir}", "/Cleanup-Image", "/StartComponentCleanup"], ignore_error=True)

        scripts_dir = os.path.join(mount_dir, "Windows", "Setup", "Scripts")
        apps_stage_dir = os.path.join(scripts_dir, "Apps")
        os.makedirs(scripts_dir, exist_ok=True)
        apps_staged = []

        if self.var_install_panda.get() and os.path.exists(self.panda_installer_path.get()):
            os.makedirs(apps_stage_dir, exist_ok=True)
            p_src = self.panda_installer_path.get()
            p_name = "PandaFree_Setup.exe"
            shutil.copy2(p_src, os.path.join(apps_stage_dir, p_name))
            apps_staged.append((p_name, "/quiet /norestart /silent"))

        if self.silent_apps:
            os.makedirs(apps_stage_dir, exist_ok=True)
            for src_path, fname, flags in self.silent_apps:
                if os.path.exists(src_path):
                    shutil.copy2(src_path, os.path.join(apps_stage_dir, fname))
                    apps_staged.append((fname, flags))

        if self.var_install_startallback.get() and os.path.exists(self.startallback_path.get()):
            os.makedirs(apps_stage_dir, exist_ok=True)
            sab_src = self.startallback_path.get()
            sab_name = "StartAllBack_Setup.exe"
            shutil.copy2(sab_src, os.path.join(apps_stage_dir, sab_name))
            apps_staged.append((sab_name, "/install /silent /elevated"))

        if self.var_super_context_menu.get():
            tools_dir = os.path.join(mount_dir, "Windows", "Setup", "Tools")
            os.makedirs(tools_dir, exist_ok=True)
            ram_clean_ps1 = (
                '$code = @"\n'
                'using System;\n'
                'using System.Runtime.InteropServices;\n'
                'public class MemClean {\n'
                '    [DllImport("psapi.dll")]\n'
                '    public static extern bool EmptyWorkingSet(IntPtr hProcess);\n'
                '}\n'
                '"@\n'
                'Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue\n'
                'Get-Process | ForEach-Object { try { [MemClean]::EmptyWorkingSet($_.Handle) | Out-Null } catch {} }\n'
                '[System.GC]::Collect()\n'
            )
            with open(os.path.join(tools_dir, "CleanRAM.ps1"), "w", encoding="utf-8") as f:
                f.write(ram_clean_ps1)

            spooler_toggle_cmd = (
                '@echo off\n'
                'sc query Spooler | find /i "RUNNING" >nul\n'
                'if %errorlevel%==0 (\n'
                '    net stop Spooler\n'
                '    sc config Spooler start= demand\n'
                '    echo Impressora (Spooler) DESATIVADA com sucesso.\n'
                ') else (\n'
                '    sc config Spooler start= auto\n'
                '    net start Spooler\n'
                '    echo Impressora (Spooler) ATIVADA com sucesso.\n'
                ')\n'
                'timeout /t 2 >nul\n'
            )
            with open(os.path.join(tools_dir, "ToggleSpooler.cmd"), "w", encoding="utf-8") as f:
                f.write(spooler_toggle_cmd)

            ctx_reg_file = os.path.join(scripts_dir, "AddContextMenu.reg")
            ctx_reg_content = r"""Windows Registry Editor Version 5.00

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools]
"MUIVerb"="Ferramentas Super (0,9 GB)"
"SubCommands"=""
"Extended"=""
"Position"="Bottom"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\01_CleanRAM]
@="Limpar Memória RAM e Cache"
"Icon"="taskmgr.exe"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\01_CleanRAM\command]
@="powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\\Windows\\Setup\\Tools\\CleanRAM.ps1"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\02_Spooler]
@="Ativar / Desativar Impressora (Spooler)"
"Icon"="control.exe"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\02_Spooler\command]
@="cmd.exe /c C:\\Windows\\Setup\\Tools\\ToggleSpooler.cmd"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\03_DiskClean]
@="Limpeza de Disco"
"Icon"="cleanmgr.exe"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\03_DiskClean\command]
@="cleanmgr.exe"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\04_Services]
@="Gerenciador de Serviços"
"Icon"="mmc.exe"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\04_Services\command]
@="mmc.exe services.msc"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\05_Uninstall]
@="Desinstalar Programas e Apps"
"Icon"="appwiz.cpl"

[HKEY_CLASSES_ROOT\DesktopBackground\Shell\SuperTools\shell\05_Uninstall\command]
@="control.exe appwiz.cpl"
"""
            with open(ctx_reg_file, "w", encoding="utf-8") as f:
                f.write(ctx_reg_content)

        setup_cmd_content, ps_script_content = self.build_setup_scripts(apps_staged, build_num)
        if self.var_super_context_menu.get():
            setup_cmd_content = setup_cmd_content.replace(
                'del /f /q "%~f0" >nul 2>&1',
                'regedit.exe /s "C:\\Windows\\Setup\\Scripts\\AddContextMenu.reg" >nul 2>&1\ndel /f /q "%~f0" >nul 2>&1'
            )

        pub_desktop = os.path.join(mount_dir, "Users", "Public", "Desktop")
        os.makedirs(pub_desktop, exist_ok=True)
        revert_ps1 = (
            '# Execute como Administrador para restaurar servicos e politicas padrao\n'
            'Set-Service -Name "SysMain" -StartupType Automatic -ErrorAction SilentlyContinue\n'
            'Set-Service -Name "WSearch" -StartupType Automatic -ErrorAction SilentlyContinue\n'
            'Set-Service -Name "Spooler" -StartupType Automatic -ErrorAction SilentlyContinue\n'
            'Start-Service -Name "Spooler" -ErrorAction SilentlyContinue\n'
            'Remove-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge" -Name "StartupBoostEnabled","BackgroundModeEnabled","StandaloneHubsSidebarEnabled" -ErrorAction SilentlyContinue\n'
            'Remove-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Feeds" -Name "EnableFeeds" -ErrorAction SilentlyContinue\n'
            'Remove-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Dsh" -Name "AllowNewsAndInterests" -ErrorAction SilentlyContinue\n'
            'Write-Host "Servicos e politicas padrao restaurados. Reinicie o PC para aplicar." -ForegroundColor Green\n'
            'Pause\n'
        )
        with open(os.path.join(pub_desktop, "Reverter_Otimizacoes.ps1"), "w", encoding="utf-8") as f:
            f.write(revert_ps1)

        with open(os.path.join(scripts_dir, "SetupComplete.cmd"), "w", encoding="utf-8") as f:
            f.write(setup_cmd_content)
        with open(os.path.join(scripts_dir, "InstallApps_PostLogin.ps1"), "w", encoding="utf-8") as f:
            f.write(ps_script_content)

    def get_image_index_count(self, image_path):
        raw = self.run_cmd(["dism", "/Get-WimInfo", f"/WimFile:{image_path}"])
        indices = re.findall(r"(?:Index|Índice)\s*:\s*(\d+)", raw, re.IGNORECASE)
        return len(indices) if indices else 1

    def convert_wim_to_esd(self, wim_path, esd_path, total_indices=None):
        if total_indices is None:
            total_indices = self.get_image_index_count(wim_path)
        if os.path.exists(esd_path):
            os.remove(esd_path)
        for idx in range(1, total_indices + 1):
            self.set_step_status(f"Convertendo índice {idx}/{total_indices} para ESD (LZMS)...")
            self.log(f"   -> Convertendo índice {idx}/{total_indices} para ESD (compressão sólida LZMS, aguarde)...")
            self.run_cmd([
                "dism", "/Export-Image",
                f"/SourceImageFile:{wim_path}",
                f"/SourceIndex:{idx}",
                f"/DestinationImageFile:{esd_path}",
                "/Compress:recovery",
                "/CheckIntegrity"
            ])
        os.remove(wim_path)

    def detect_build_from_wim(self, image_file):
        try:
            ps_script = f"$img = Get-WindowsImage -ImagePath '{image_file}' -Index 1; Write-Output $img.Build"
            raw = self.run_cmd(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script], ignore_error=True).strip()
            if raw.isdigit():
                return int(raw)
        except Exception:
            pass
        return 0

    def get_current_unattend_xml(self):
        auto_u = self.auto_user_name.get().strip() if self.var_auto_local_account.get() else ""
        return build_autounattend_xml(auto_local_user=auto_u)

    def start_pack_only(self):
        if self.is_running:
            return
        if not self.work_dir.get().strip():
            self.work_dir.set(os.path.join(self.app_dir, "Temp"))
        iso_extract_dir = os.path.join(self.work_dir.get(), "ISO_Files")
        sources_dir = os.path.join(iso_extract_dir, "sources")
        wim_path = os.path.join(sources_dir, "install.wim")
        esd_path = os.path.join(sources_dir, "install.esd")

        if not os.path.exists(wim_path) and not os.path.exists(esd_path):
            messagebox.showerror("Erro", f"Não foi encontrado install.wim ou install.esd pronto em:\n{sources_dir}")
            return
        if not self.output_path.get().strip():
            target_img = wim_path if os.path.exists(wim_path) else esd_path
            if self.detected_build_num == 0:
                b = self.detect_build_from_wim(target_img)
                if b > 0:
                    self.apply_build_compatibility_locks(b)
            count = self.get_image_index_count(target_img)
            fake_indices = [str(i) for i in range(1, count + 1)]
            self.output_path.set(self.build_auto_output_path(selected_indices=fake_indices))
        self.resolve_paths_before_run()

        self.is_running = True
        self.btn_start.configure(state="disabled")
        self.btn_pack_only.configure(state="disabled")
        if hasattr(self, "btn_simple_start"):
            self.btn_simple_start.configure(state="disabled")
            self.simple_progress.start(10)
        self.progress.start(10)

        def _pack_worker():
            try:
                self.set_step_status("Empacotando ISO existente...")
                if self.var_convert_esd.get() and os.path.exists(wim_path):
                    self.log("Convertendo install.wim existente para install.esd ultra-compacto...")
                    self.convert_wim_to_esd(wim_path, esd_path)

                self.log("Atualizando autounattend.xml blindado, limpando ei.cfg e empacotando ISO...")
                for cfg_name in ("ei.cfg", "EI.CFG", "pid.txt", "PID.TXT"):
                    cfg_p = os.path.join(sources_dir, cfg_name)
                    if os.path.exists(cfg_p):
                        os.remove(cfg_p)
                with open(os.path.join(iso_extract_dir, "autounattend.xml"), "w", encoding="utf-8") as f:
                    f.write(self.get_current_unattend_xml())
                out_iso = self.output_path.get()
                create_bootable_iso(iso_extract_dir, out_iso, self.app_dir, log_callback=self.log)
                self.set_step_status("Concluído com sucesso!")
                self.log("====================================================")
                self.log(f"CONCLUÍDO COM SUCESSO! ISO salva em:\n{out_iso}")
                self.log("====================================================")
                self.root.after(0, lambda: messagebox.showinfo("Sucesso", f"ISO enxuta v28 criada com sucesso!\n\nLocal: {out_iso}"))
            except Exception as e:
                self.set_step_status("Erro ao empacotar ISO.")
                self.log(f"ERRO CRÍTICO: {e}")
                self.root.after(0, lambda: messagebox.showerror("Falha ao Empacotar", str(e)))
            finally:
                self.is_running = False
                self.root.after(0, lambda: self.progress.stop())
                self.root.after(0, lambda: self.btn_start.configure(state="normal"))
                self.root.after(0, lambda: self.btn_pack_only.configure(state="normal"))
                if hasattr(self, "btn_simple_start"):
                    self.root.after(0, lambda: self.simple_progress.stop())
                    self.root.after(0, lambda: self.btn_simple_start.configure(state="normal"))

        threading.Thread(target=_pack_worker, daemon=True).start()

    def start_process(self):
        if self.is_running:
            return
        if not self.iso_path.get() or not os.path.exists(self.iso_path.get()):
            messagebox.showerror("Erro", "Selecione uma imagem ISO válida do Windows 11.")
            return

        raw_indices = [x.strip() for x in self.manual_indices.get().split(",") if x.strip()]
        selected_indices = []
        for idx in raw_indices:
            if not idx.isdigit() or int(idx) < 1:
                messagebox.showerror("Erro", f"Índice inválido informado: '{idx}'. Use números separados por vírgula (ex: 1,6).")
                return
            if idx not in selected_indices:
                selected_indices.append(idx)

        if not selected_indices:
            messagebox.showerror("Erro", "Marque pelo menos uma edição da ISO para manter e otimizar.")
            return

        if self.var_install_panda.get() and (not self.panda_installer_path.get() or not os.path.exists(self.panda_installer_path.get())):
            messagebox.showerror("Erro", "Você marcou a opção de instalar o Panda Free Antivirus, mas não selecionou um arquivo .exe válido.")
            return

        out_iso = self.resolve_paths_before_run(selected_indices=selected_indices)
        try:
            self.check_disk_space_and_paths(self.work_dir.get(), out_iso)
        except Exception as e:
            messagebox.showerror("Espaço em Disco Insuficiente", str(e))
            return

        self.is_running = True
        self.btn_start.configure(state="disabled")
        self.btn_pack_only.configure(state="disabled")
        if hasattr(self, "btn_simple_start"):
            self.btn_simple_start.configure(state="disabled")
            self.simple_progress.start(10)
        self.progress.start(10)
        threading.Thread(target=self.build_iso_pipeline, args=(selected_indices,), daemon=True).start()

    def build_iso_pipeline(self, selected_indices):
        base_work = self.work_dir.get()
        iso_extract_dir = os.path.join(base_work, "ISO_Files")
        mount_dir = os.path.join(base_work, "Mount_Install")
        boot_mount_dir = os.path.join(base_work, "Mount_Boot")

        try:
            iso_file = self.iso_path.get()
            self.set_step_status("[0/7] Auditando autenticidade Microsoft e SHA-256...")
            self.log("[0/7] Executando Gate de Segurança: autenticidade Microsoft e integridade SHA-256...")
            is_ok, report = self.perform_sync_security_audit(iso_file, log_to_ui=True)
            self.iso_verified_ok = is_ok
            if not is_ok:
                if self.var_strict_ms_guard.get():
                    raise RuntimeError(
                        f"CONSTRUÇÃO BLOQUEADA POR SEGURANÇA!\n"
                        f"A ISO de entrada falhou na verificação de origem Microsoft / integridade:\n\n{report}"
                    )
                else:
                    self.log(f"[AVISO DE SEGURANÇA IGNORADO PELO USUÁRIO] {report}")
            else:
                self.log(f"[0/7] ISO APROVADA: {report}")

            self.set_step_status("[1/7] Limpando montagens WIM órfãs e preparando pastas...")
            self.log(f"[1/7] Preparando ambiente (Índices mantidos: {', '.join(selected_indices)})...")
            self.run_cmd(["dism", "/Cleanup-Mountpoints"], ignore_error=True)
            self.run_cmd(["dism", "/Cleanup-Wim"], ignore_error=True)
            if os.path.exists(base_work):
                shutil.rmtree(base_work, ignore_errors=True)
            os.makedirs(iso_extract_dir, exist_ok=True)
            os.makedirs(mount_dir, exist_ok=True)
            os.makedirs(boot_mount_dir, exist_ok=True)

            self.set_step_status("[2/7] Extraindo arquivos da ISO original...")
            self.log("[2/7] Extraindo arquivos da ISO original (isso pode levar alguns minutos)...")
            ps_mount = f'(Mount-DiskImage -ImagePath "{iso_file}" -Access ReadOnly -PassThru | Get-Volume).DriveLetter'
            drive = self.run_cmd(["powershell", "-NoProfile", "-Command", ps_mount]).strip()
            self.run_cmd(["robocopy", f"{drive}:\\", iso_extract_dir, "/E", "/NFL", "/NDL", "/NJH", "/NJS"], ignore_error=True)
            self.run_cmd(["powershell", "-NoProfile", "-Command", f'Dismount-DiskImage -ImagePath "{iso_file}"'], ignore_error=True)
            self.run_cmd(f'attrib -R "{iso_extract_dir}\\*.*" /S /D', ignore_error=True)

            sources_dir = os.path.join(iso_extract_dir, "sources")
            esd_path = os.path.join(sources_dir, "install.esd")
            wim_path = os.path.join(sources_dir, "install.wim")
            temp_wim = os.path.join(base_work, "install_filtered.wim")

            source_image = esd_path if os.path.exists(esd_path) else wim_path
            if self.detected_build_num == 0:
                b = self.detect_build_from_wim(source_image)
                if b > 0:
                    self.root.after(0, lambda: self.apply_build_compatibility_locks(b))

            self.set_step_status("[3/7] Exportando edições selecionadas para WIM enxuto...")
            self.log(f"[3/7] Exportando apenas as {len(selected_indices)} edições selecionadas para WIM enxuto...")
            for src_idx in selected_indices:
                self.log(f"   -> Exportando Índice original {src_idx}...")
                self.run_cmd([
                    "dism", "/Export-Image",
                    f"/SourceImageFile:{source_image}",
                    f"/SourceIndex:{src_idx}",
                    f"/DestinationImageFile:{temp_wim}",
                    "/Compress:max", "/CheckIntegrity"
                ])

            if os.path.exists(esd_path):
                os.remove(esd_path)
            if os.path.exists(wim_path):
                os.remove(wim_path)
            shutil.move(temp_wim, wim_path)

            for cfg_name in ("ei.cfg", "EI.CFG", "pid.txt", "PID.TXT"):
                cfg_p = os.path.join(sources_dir, cfg_name)
                if os.path.exists(cfg_p):
                    os.remove(cfg_p)

            self.set_step_status("[4/7] Aplicando bypass TPM/SecureBoot/RAM no boot.wim...")
            self.log("[4/7] Aplicando bypass de TPM, Secure Boot e RAM mínima no boot.wim...")
            boot_wim = os.path.join(sources_dir, "boot.wim")
            self.run_cmd(["dism", "/Mount-Wim", f"/WimFile:{boot_wim}", "/index:2", f"/MountDir:{boot_mount_dir}"])
            
            boot_sys_hive = os.path.join(boot_mount_dir, "Windows", "System32", "config", "SYSTEM")
            self.run_cmd(["reg", "load", r"HKLM\BOOT_SYS", boot_sys_hive])
            for key in ["BypassTPMCheck", "BypassSecureBootCheck", "BypassRAMCheck", "BypassCPUCheck", "BypassStorageCheck"]:
                self.run_cmd(["reg", "add", r"HKLM\BOOT_SYS\Setup\LabConfig", "/v", key, "/t", "REG_DWORD", "/d", "1", "/f"])
            self.run_cmd(["reg", "unload", r"HKLM\BOOT_SYS"])

            winpeshl_path = os.path.join(boot_mount_dir, "Windows", "System32", "winpeshl.ini")
            with open(winpeshl_path, "w", encoding="utf-8") as f:
                f.write("[LaunchApps]\n%SYSTEMROOT%\\System32\\wpeinit.exe\n%SYSTEMDRIVE%\\sources\\setup.exe\n")
            self.run_cmd(["dism", "/Unmount-Wim", f"/MountDir:{boot_mount_dir}", "/commit"])

            total_editions = len(selected_indices)
            self.log(f"[5/7] Aplicando patches blindados em todas as {total_editions} edições selecionadas...")
            for new_idx in range(1, total_editions + 1):
                orig_idx = selected_indices[new_idx - 1]
                label = f"Edição {new_idx}/{total_editions} (Índice orig. {orig_idx})"
                self.set_step_status(f"[5/7] Otimizando {label}...")
                self.log(f"--- Montando {label} ---")
                self.run_cmd(["dism", "/Mount-Wim", f"/WimFile:{wim_path}", f"/index:{new_idx}", f"/MountDir:{mount_dir}"])
                self.optimize_mounted_image(mount_dir, label)
                self.log(f"   [{label}] Salvando alterações no install.wim...")
                self.run_cmd(["dism", "/Unmount-Wim", f"/MountDir:{mount_dir}", "/commit"])

            if self.var_convert_esd.get():
                self.set_step_status("[6/7] Convertendo install.wim para install.esd (LZMS)...")
                self.log("[6/7] Convertendo install.wim para install.esd (Compactação Máxima LZMS / Recovery)...")
                self.convert_wim_to_esd(wim_path, esd_path, total_indices=total_editions)
            elif self.var_compact_os.get():
                self.set_step_status("[6/7] Re-comprimindo install.wim final...")
                self.log("[6/7] Re-comprimindo install.wim final (deduplicação máxima entre edições)...")
                final_wim = os.path.join(base_work, "install_final.wim")
                for new_idx in range(1, total_editions + 1):
                    self.run_cmd([
                        "dism", "/Export-Image",
                        f"/SourceImageFile:{wim_path}",
                        f"/SourceIndex:{new_idx}",
                        f"/DestinationImageFile:{final_wim}",
                        "/Compress:max"
                    ])
                os.remove(wim_path)
                shutil.move(final_wim, wim_path)
            else:
                self.log("[6/7] Pulando re-compressão extra do WIM...")

            self.set_step_status("[7/7] Gerando ISO bootável final via oscdimg.exe...")
            self.log("[7/7] Gerando arquivo ISO bootável final via oscdimg.exe Oficial Microsoft...")
            with open(os.path.join(iso_extract_dir, "autounattend.xml"), "w", encoding="utf-8") as f:
                f.write(self.get_current_unattend_xml())

            out_iso = self.output_path.get()
            create_bootable_iso(iso_extract_dir, out_iso, self.app_dir, log_callback=self.log)

            fmt_label = "install.esd" if self.var_convert_esd.get() else "install.wim"
            self.set_step_status("CONCLUÍDO COM SUCESSO!")
            self.log("====================================================")
            self.log(f"CONCLUÍDO COM SUCESSO! ({total_editions} edições otimizadas em {fmt_label})\nISO salva em: {out_iso}")
            self.log("====================================================")
            self.root.after(0, lambda: messagebox.showinfo("Sucesso", f"ISO enxuta v28 criada com {total_editions} edição(ões) ({fmt_label})!\n\nLocal: {out_iso}"))

        except Exception as e:
            self.set_step_status("ERRO CRÍTICO — verifique o Log abaixo.")
            self.log(f"ERRO CRÍTICO: {e}")
            self.run_cmd(["reg", "unload", r"HKLM\OFF_SOFT"], ignore_error=True)
            self.run_cmd(["reg", "unload", r"HKLM\OFF_SYS"], ignore_error=True)
            self.run_cmd(["reg", "unload", r"HKLM\OFF_DEF"], ignore_error=True)
            self.run_cmd(["dism", "/Unmount-Wim", f"/MountDir:{mount_dir}", "/discard"], ignore_error=True)
            self.run_cmd(["dism", "/Unmount-Wim", f"/MountDir:{boot_mount_dir}", "/discard"], ignore_error=True)
            self.root.after(0, lambda: messagebox.showerror("Falha no Processo", str(e)))
        finally:
            self.is_running = False
            self.root.after(0, lambda: self.progress.stop())
            self.root.after(0, lambda: self.btn_start.configure(state="normal"))
            self.root.after(0, lambda: self.btn_pack_only.configure(state="normal"))
            if hasattr(self, "btn_simple_start"):
                self.root.after(0, lambda: self.simple_progress.stop())
                self.root.after(0, lambda: self.btn_simple_start.configure(state="normal"))

if __name__ == "__main__":
    try:
        root = tk.Tk()
        root.withdraw()
        selector = ModeSelectorDialog(root)
        if selector.result is None:
            root.destroy()
            sys.exit(0)
        root.deiconify()
        app = Win11DebloaterApp(root, ui_mode=selector.result)
        root.mainloop()
    except Exception:
        show_fatal_popup("Erro Fatal na Interface", traceback.format_exc())
