# Windows 11 Extreme ISO Debloater v28

![Windows 11](https://img.shields.io/badge/Windows-11%20(22H2--26H2)-0078D6?logo=windows11&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Depend%C3%AAncias-Zero%20Externas-a6e3a1)
![License](https://img.shields.io/badge/Licen%C3%A7a-MIT-blue)

Ferramenta gráfica em Python (**zero dependências externas**) para auditar, enxugar e reconstruir ISOs oficiais do Windows 11 com foco em **baixo consumo de RAM**, **segurança na instalação (OOBE-Safe)**, **otimização para PCs fracos/antigos** e **autenticidade Microsoft**.

---

## ✨ Principais Recursos

- **Dois Modos de Operação:**
  - **Modo Simples (Seguro):** Interface direta em 3 passos com presets seguros para o dia a dia.
  - **Modo Avançado (Completo):** Controle total sobre serviços, WinRE, conversão WIM → ESD, desativação do Defender e injeção de instaladores offline.
- **WebView2 e Web Feed Sob Demanda (Todas as Versões):** Mantém o WebView2 Runtime intacto (100% compatível com apps e OOBE), mas desativa pré-carregamento no boot, execução em segundo plano, feeds/widgets web (`EnableFeeds=0`, `AllowNewsAndInterests=0`) e Copilot tanto no registro offline quanto no `SetupComplete.cmd`.
- **Perfil PC Fraco / Antigo (4–8 GB RAM / HD ou SSD lento):** Prioriza o aplicativo em foco (`Win32PrioritySeparation=0x26`), coloca `SysMain` e `WSearch` em modo **Manual** (reduzindo picos de 100% de uso de disco) e preserva `ClearType` e paginação automática.
- **Script de Reversão Automático:** Gera o arquivo `Reverter_Otimizacoes.ps1` em `C:\Users\Public\Desktop` dentro da ISO para restaurar facilmente serviços (`SysMain`, `WSearch`, `Spooler`) e políticas do Edge/WebView2/Feeds caso necessário.
- **Auditoria Criptográfica Pré-Build:** Verifica assinatura digital Authenticode (`Microsoft Corporation`), detecta injeções externas (`$OEM$`, `ei.cfg`, `SetupComplete.cmd`) e valida hash **SHA-256** (manual ou via arquivo `.sha256` local).
- **Blindagem Automática por Build:**
  - **22H2 / 23H2 (Nickel — Build < 26000):** Libera o modo **Ultra-Nano OOBE-Safe** (~650 MB RAM / < 4,2 GB em disco, mantendo Shell/OOBE/Store intactos).
  - **24H2 / 25H2 / 26H2 (Germanium — Build ≥ 26000):** Bloqueia automaticamente opções agressivas incompatíveis e aplica o perfil **Germanium-Safe**.
- **`autounattend.xml` Blindado:** Evita o erro *"Por que meu computador foi reiniciado?"*, aplica bypass de TPM / Secure Boot / RAM / CPU / Storage, injeta `BypassNRO=1` e opcionalmente cria uma conta local de Administrador automaticamente.
- **Zero Dependências Externas:** Usa apenas biblioteca padrão do Python (`tkinter`, `subprocess`, `hashlib`, `urllib`). O `oscdimg.exe` oficial da Microsoft é detectado localmente ou baixado automaticamente na primeira execução.
- **Instaladores Silenciosos Pós-Login:** Suporte a pacotes offline `.exe` / `.msi` (incluindo presets para Panda Free Antivirus e StartAllBack) com timeout de 180s por app.

---

## 🆕 Novidades da v28

- Adicionado módulo **WebView2 e Web Feed Sob Demanda** ativo por padrão em todas as versões do Windows 11.
- Adicionado checkbox opcional **[PC Fraco/Antigo]** para hardware limitado e discos lentos.
- Geração automática do script `Reverter_Otimizacoes.ps1` na Área de Trabalho Pública da ISO.
- Corrigido bug de sintaxe nos comandos `reg add` do `SetupComplete.cmd` (`r"HKLM\..."`).
- Corrigido reativamento do botão e barra de progresso do **Modo Simples** no bloco `finally` ao concluir ou falhar a construção.

---

## 📋 Requisitos

- Windows 10 ou Windows 11 (x64)
- **Python 3.10+** (com `tkinter` incluído na instalação padrão) — *ou utilize o executável `.exe` portável na aba Releases*
- Privilégios de **Administrador** (solicitados automaticamente via UAC)
- Espaço livre em disco: mínimo **16 GB** na unidade temporária e **6 GB** na unidade de saída
- ISO **oficial e intacta** do Windows 11 (baixada diretamente da Microsoft)

---

## 🚀 Como Usar

### Opção 1: Executável Portável (`.exe`)
1. Baixe `Win11_Extreme_Debloater_v28.exe` na aba **Releases**.
2. Execute como Administrador, escolha entre **Modo Simples (Seguro)** ou **Modo Avançado (Completo)**, selecione a ISO oficial do Windows 11 e clique em **CONSTRUIR ISO OTIMIZADA**.

### Opção 2: A partir do Código-Fonte
1. Clone ou baixe este repositório:
   ```bash
   git clone [https://github.com/SEU_USUARIO/Win11-Extreme-ISO-Debloater-v28.git](https://github.com/SEU_USUARIO/Win11-Extreme-ISO-Debloater-v28.git)
   cd Win11-Extreme-ISO-Debloater-v28
