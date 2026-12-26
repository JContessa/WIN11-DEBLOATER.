# Windows 11 Extreme ISO Debloater v27

![Windows 11](https://img.shields.io/badge/Windows-11%20(22H2--26H2)-0078D6?logo=windows11&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Depend%C3%AAncias-Zero%20Externas-a6e3a1)
![License](https://img.shields.io/badge/Licen%C3%A7a-MIT-blue)

Ferramenta gráfica em Python (**zero dependências externas**) para auditar, enxugar e reconstruir ISOs oficiais do Windows 11 com foco em **baixo consumo de RAM**, **segurança na instalação (OOBE-Safe)** e **autenticidade Microsoft**.

---

## ✨ Principais Recursos

* **Dois Modos de Operação:**
  * **Modo Simples (Seguro):** Interface direta em 3 passos com presets seguros para o dia a dia.
  * **Modo Avançado (Completo):** Controle total sobre serviços, WinRE, conversão WIM → ESD, desativação do Defender e injeção de instaladores offline.
* **Auditoria Criptográfica Pré-Build:** Verifica assinatura digital Authenticode (`Microsoft Corporation`), detecta injeções externas (`$OEM$`, `ei.cfg`, `SetupComplete.cmd`) e valida hash **SHA-256** (manual ou via arquivo `.sha256` local).
* **Blindagem Automática por Build:**
  * **22H2 / 23H2 (Nickel — Build < 26000):** Libera o modo **Ultra-Nano OOBE-Safe** (~650 MB RAM / < 4,2 GB em disco, mantendo Shell/OOBE/Store intactos).
  * **24H2 / 25H2 / 26H2 (Germanium — Build ≥ 26000):** Bloqueia automaticamente opções agressivas incompatíveis e aplica o perfil **Germanium-Safe**.
* **`autounattend.xml` Blindado:** Evita o erro *"Por que meu computador foi reiniciado?"*, aplica bypass de TPM / Secure Boot / RAM / CPU / Storage, injeta `BypassNRO=1` e opcionalmente cria uma conta local de Administrador automaticamente.
* **Zero Dependências Externas:** Usa apenas biblioteca padrão do Python (`tkinter`, `subprocess`, `hashlib`, `urllib`). O `oscdimg.exe` oficial da Microsoft é detectado localmente ou baixado automaticamente na primeira execução.
* **Instaladores Silenciosos Pós-Login:** Suporte a pacotes offline `.exe` / `.msi` (incluindo presets para Panda Free Antivirus e StartAllBack) com timeout de 180s por app.

---

## 📋 Requisitos

* Windows 10 ou Windows 11 (x64)
* **Python 3.10+** (com `tkinter` incluído na instalação padrão)
* Privilégios de **Administrador** (solicitados automaticamente via UAC)
* Espaço livre em disco: mínimo **16 GB** na unidade temporária e **6 GB** na unidade de saída
* ISO **oficial e intacta** do Windows 11 (baixada diretamente da Microsoft)

---

## 🚀 Como Usar

1. Clone ou baixe este repositório:
   ```bash
   git clone https://github.com/SEU_USUARIO/Win11-Extreme-ISO-Debloater-v27.git
   cd Win11-Extreme-ISO-Debloater-v27
   ```
2. Execute o script (como Administrador ou dando duplo clique):
   ```bash
   python Win11_Extreme_Debloater_v27.py
   ```
3. Escolha entre **Modo Simples (Seguro)** ou **Modo Avançado (Completo)**.
4. Selecione a ISO oficial do Windows 11, aguarde a auditoria automática, escolha a(s) edição(ões) e clique em **CONSTRUIR ISO OTIMIZADA**.

---

## 📁 Estrutura do Repositório

```text
Win11-Extreme-ISO-Debloater-v27/
├── Win11_Extreme_Debloater_v27.py   # Aplicação principal (GUI + Pipeline DISM/oscdimg)
├── Executar.bat                     # Atalho para iniciar como Administrador
├── CHANGELOG.md                     # Histórico de alterações da versão v27
├── CONTRIBUTING.md                  # Guia para contribuições e issues
├── LICENSE                          # Licença MIT
├── .gitignore                       # Ignora ISOs, pastas Temp e executáveis
└── README.md                        # Documentação do projeto
```

---

## ⚠️ Aviso Legal

Este projeto **não distribui** arquivos ISO nem chaves de ativação do Windows. Ele apenas automatiza ferramentas oficiais da Microsoft (`DISM`, `reg`, `robocopy`, `oscdimg.exe`) sobre uma imagem fornecida legitimamente pelo usuário. Use por sua conta e risco e sempre teste sua ISO em uma máquina virtual (VirtualBox, VMware ou Hyper-V) antes de formatar um computador de produção.
