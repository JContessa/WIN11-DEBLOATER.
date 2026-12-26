# Changelog

## [v27] - 2026-12-26
### Corrigido
- Convertidos todos os caminhos de registro (`HKLM\...`), o template XML do `autounattend.xml` e o bloco `ctx_reg_content` para *raw strings* (`r"..."` / `rf"""..."""`), eliminando avisos de *escape sequence* no Python 3.12+.
- Padronizadas todas as referências de versão internas e títulos de janela para **v27**.

### Mantido / Recursos
- Modo Simples (Seguro) e Modo Avançado (Completo) com alternância em tempo real.
- Auditoria Authenticode Microsoft + verificação SHA-256 (manual ou arquivo `.sha256`).
- Bloqueio automático do modo Ultra-Nano em builds Germanium (24H2/25H2/26H2+).
- Geração oficial de ISO bootável UDF 1.02 (BIOS + UEFI) via `oscdimg.exe`.
