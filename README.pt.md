<div align="center">

<img src="docs/images/banner-3-steps.png" alt="HomeShield Banner" width="100%" />

# 🛡️ HomeShield
### Cyber-Shield de Borda Autônomo e Gateway Anti-Golpe para Redes Domésticas

[![Release](https://img.shields.io/badge/version-v1.6.1-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Threats Blocked](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memory](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Flash Wear](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Rollback](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![License](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Stock Firmware](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Blocklists](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Proteção em toda a rede contra golpistas financeiros, APKs falsos de empréstimo, malvertising, armadilhas de apostas e spyware de Smart TVs — executando diretamente em roteadores de banda larga padrão sem hardware adicional.</b>
</p>

[Por que HomeShield?](#-a-epidemia-moderna-de-cibercrime-por-que-bloqueadores-de-anúncios-no-navegador-falham) • [4 Pilares de Segurança](#-4-pilares-fundamentais-de-segurança) • [Comparação](#-a-comparação-definitiva-homeshield-vs-alternativas) • [Antes e Depois (97%)](#-verificação-no-mundo-real-antes-e-depois) • [Arquitetura](#-arquitetura) • [Início Rápido](#-início-rápido) • [Fontes de Blocklists e Atualizações](#-fontes-de-inteligência-de-ameaças-e-ciclo-de-vida-de-atualizações) • [Playbook e Rollback](docs/PLAYBOOK.md) • [FAQ](docs/FAQ.md) • [Apêndice](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | <a href="README.es.md">Español (Spanish)</a> | Português (Portuguese) | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Destaques — Última Versão `v1.6.1` ([CHANGELOG](CHANGELOG.md))
> * **Caixa-Preta Before+After Resistente a Queda de Energia (`v1.6.0`):** Captura telemetria bruta antes da autocorreção (`/userconfig/hs-blackbox`, 3 registros completos + 5 de histórico `<= 16 KB` Flash) e sela `AFTER` + `DIFF` após reinício manual ou recuperação local, com backup imediato no Axiom Cloud (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` e `homeshield monitor`.
> * **Sem Flash de ROM — Seguro em Firmware Original (Stock):** Executa diretamente no firmware original da operadora em RAM (`/var/tmp`) com arquivos isolados em `/userconfig/` (nunca altera partições do sistema operacional); desinstala voltando ao estado de fábrica em **< 30 segundos** (`PON_6.0` utiliza restauração padrão de `config.bin` pela interface Web — veja o [FAQ](docs/FAQ.md)).
> * **Pacote de Desempenho para Roteador Autônomo (`v1.5.x` — Verificado em Campo no ZTE F6107A):** Dual-Stack Packed Hosts (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, Zero vazamento IPv6 AAAA) + `hosts-balanced.txt` (perfil balanceado de 175k a partir de mais de 552.000 feeds completos) + liberação automática de heap do `dnsmasq` (`48 MB`) + ajuste de VM do Kernel (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) reduziram o RSS do `dnsmasq` de **77,7 -> 22,9 MB (-71%)**, o uso de tmpfs `/var` de **59% -> 13% (-79%)**, a Flash `/userconfig` de **77% -> 33% (-57%)** e aumentaram `MemAvailable` de **24,7 -> 97,1 MB (+3,9×)**.
> * **Cota de Ameaças 60/25/5/5/5 Orientada a Resultados e DNS de Segurança de Camada 2:** Garante proteção priorizada por severidade — P0 Golpes e Apostas na Tailândia/Sudeste Asiático (60%), P1 Malware/Phishing (25%), P2 Telemetria de Smart TV/IoT (5%), P3 Anti-Bypass DoH/VPN (5%), P4 Anúncios de Alto Consenso (5%) + compactação de subdomínios + DNS de Segurança de Camada 2 opcional (`1.1.1.2` + `9.9.9.9` com fallback para o provedor, verificado no AIS Playbox).
> * **Observabilidade 100% Autônoma no Roteador e Recuperação Independente de Encaminhamento LAN:** Envio direto de incidentes Roteador -> Axiom Cloud sem sobrecarga de ROM (daemon Rust com `560 KB` de RSS vs linha de base de `408 kB`, `0 B` de desgaste da Flash, `TLS_VERIFY=auto`, verificado E2E com HTTP 200) + Monitor LAN nativo em Rust 24/7 (`8,6 MB` de RSS) + autorrecuperação `ip_forward=0 -> 1` testada com engenharia do caos em **53,36s** (independente da WAN) e recuperação ao vivo de ZTE Deceive DNAT sem reinicialização.
> * **Releases ARMv7 e Implantações em Roteador Mais Seguras / Segurança e Governança de Releases:** Todo binário de release ARMv7 (`statically linked musl`) é assinado com **assinatura keyless do Cosign** (Sigstore) e **proveniência de build SLSA Level 3**, com remoção do fallback fixo de `admin` do roteador, workflows com privilégio mínimo e portões obrigatórios de aprovação Canary (o auto-deploy desassistido em roteadores via CI não é recomendado).
> * **Compatibilidade com PON 7.0 e Destaques de Release Localizados:** Adicionados Factory Mode Protocol V3 (`re_rand=`), simulador HTTP offline, correspondência de prompt do BusyBox e diagnósticos criptográficos mais claros (**a validação em hardware físico PON 7.0 permanece pendente**). Todos os 16 READMEs estão sincronizados com `CHANGELOG.md`.

| Métrica (ZTE F6107A) | v1.2.0 | v1.5.5 | Melhoria |
| :--- | :---: | :---: | :---: |
| **`dnsmasq` RAM (RSS)** | 77,7 MB | **22,9 MB** | **-71%** |
| **Uso de `/var` tmpfs** | 59% | **13%** | **-79%** |
| **Flash `/userconfig`** | 77% | **33%** | **-57%** |
| **`MemAvailable` (RAM Livre)** | 24,7 MB | **97,1 MB** | **+3,9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Pôster de Atualização de Desempenho HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 A Epidemia Moderna de Cibercrime: Por Que Bloqueadores de Anúncios no Navegador Falham

No passado, bloqueadores de anúncios eram um mero luxo para conveniência visual. Hoje, anúncios maliciosos e domínios comprometidos evoluíram para **armas sofisticadas de cibercrime financeiro**:

> ### ⚠️ A Ameaça Contra Famílias e Idosos
> * **APKs Falsos de Governo e Bancos:** Golpistas compram espaços publicitários baratos em redes de anúncios convencionais e redes sociais, passando-se por órgãos governamentais oficiais, concessionárias de energia elétrica ou empréstimos bancários com juros baixos. Um único clique acidental induz as vítimas a baixar APKs que roubam credenciais ou concedem acesso remoto.
> * **O Ponto Cego das Webviews em Aplicativos:** Milhões de usuários abrem links maliciosos diretamente dentro das **webviews do LINE, Facebook, Messenger e TikTok**. Extensões de navegador como o uBlock Origin **não conseguem rodar** dentro desses aplicativos.
> * **Smart TVs e IoT como Espiões Sem Monitoramento:** Smart TVs, dongles de streaming baratos e câmeras de segurança IoT transmitem continuamente análises comportamentais ou correm o risco de serem sequestrados em botnets. Você não pode instalar um antivírus em uma Smart TV.
> * **Crianças e Armadilhas de Apostas:** Portais de desenhos animados, animes e streaming de jogos estão repletos de pop-ups enganosos que redirecionam crianças para apostas online, caça-níqueis e conteúdo adulto.

### 🛡️ HomeShield: Sua Primeira Linha de Defesa
O **HomeShield** resolve essa epidemia na raiz, transformando gateways domésticos padrão e roteadores de banda larga em um **Cyber-Shield DNS de Camada 7** impossível de contornar. Ele intercepta e descarta tráfego perigoso para cada smartphone, tablet, PC e Smart TV em sua casa antes que pacotes maliciosos cheguem às telas da sua família.

---

## 🏛️ 4 Pilares Fundamentais de Segurança

<p align="center">
  <img src="docs/images/security-pillars.png" alt="4 Pilares Fundamentais de Segurança do HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Defesa Anti-Golpe e Contra Cibercrime Financeiro</h3>
      <ul>
        <li><b>Portais Falsos de Bancos e Governo:</b> Direciona para sinkhole domínios parecidos com os originais (phishing) e URLs de typosquatting que imitam instituições oficiais.</li>
        <li><b>Escudo Contra Malvertising:</b> Neutraliza redes de anúncios enganosas que distribuem APKs Android maliciosos e coletores de credenciais.</li>
        <li><b>Desconexão Zero-Hop:</b> Resolve domínios maliciosos para <code>0.0.0.0</code> e <code>::</code> instantaneamente, encerrando conexões em &lt; 0,1 ms com zero latência de timeout.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Proteção da Família e de Crianças</h3>
      <ul>
        <li><b>Bloqueador de Armadilhas de Apostas e Caça-Níqueis:</b> Descarta anúncios pop-under agressivos, banners de cassino/caça-níqueis e redes predatórias de apostas.</li>
        <li><b>Navegação Segura em Todos os Dispositivos:</b> Opera automaticamente em todos os dispositivos pessoais, Wi-Fi de convidados e consoles de jogos sem configurar clientes individuais.</li>
        <li><b>Garantia de Proteção para Idosos:</b> Avós e pais navegando no LINE ou Facebook ficam protegidos de forma transparente e sem exigir nenhuma configuração.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Escudo Universal de Privacidade para IoT e Dispositivos</h3>
      <ul>
        <li><b>Integração CleanYourTV e Dispositivos Android:</b> Desativa telemetria invasiva de fabricantes (OEM) e anúncios patrocinados em Android/Google TVs, smartphones (Xiaomi, Huawei, OPPO, Samsung) e sticks de streaming via Wi-Fi sem instalar aplicativos no dispositivo.</li>
        <li><b>Bloqueio de Telemetria de Câmeras IP e Caixas de Som Inteligentes:</b> Impede que dispositivos Reolink, Dahua, Hikvision, Amazon Echo, Google Nest e Tuya vazem dados comportamentais para servidores na nuvem.</li>
        <li><b>Escudo de Telemetria para PC Windows/macOS:</b> Bloqueia endpoints de telemetria dos sistemas operacionais Microsoft e Apple na camada DNS, cobrindo todos os PCs e Macs na LAN sem qualquer software cliente.</li>
        <li><b>Interrupção de C2 e Botnets:</b> Impede que dispositivos IoT e câmeras comprometidas enviem sinais (beacons) para servidores de Comando e Controle (C2).</li>
        <li><b>Segurança para Set-Top Boxes de Operadoras:</b> Identifica e preserva automaticamente receptores de IPTV da operadora para garantir zero interrupção em transmissões legítimas.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Vantagem Zero-Hardware e Custo Zero</h3>
      <ul>
        <li><b>Sem Necessidade de Raspberry Pi:</b> Executa diretamente no seu roteador de banda larga existente (economizando US$ 80+ em hardware e energia elétrica contínua).</li>
        <li><b>Rust Ultraleve:</b> Consome apenas <code>408 kB de RAM (VmRSS)</code> em roteadores ARMv7 dual-core — zero picos de CPU ou lentidão na rede.</li>
        <li><b>Zero Desgaste da Flash (NAND):</b> Usa checksums FNV-1a de 64 bits em streaming para evitar gravações redundantes na memória Flash do roteador.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 A Comparação Definitiva: HomeShield vs. Alternativas

| Recurso / Capacidade | HomeShield (Gateway) | Pi-hole / AdGuard Home | Extensões de Navegador (uBlock) | Complemento Pago "Rede Segura" do Provedor |
| :--- | :---: | :---: | :---: | :---: |
| **Custo Adicional de Hardware** | **$0 (Roteador Existente)** | ❌ US$ 60–US$ 100 (Raspberry Pi) | $0 | $0 |
| **Assinatura Mensal Recorrente** | **$0 (Gratuito e Open Source)** | $0 | $0 | ❌ US$ 2–US$ 5 / Mês |
| **Protege Smart TVs e IoT** | **Sim — Todos os Dispositivos Android** | Sim | ❌ Impossível | Limitado |
| **Protege Webviews do LINE/Facebook** | **Sim (Em toda a rede)** | Sim | ❌ Falha dentro de apps | Parcial |
| **Anti-Bypass Imposto por Hardware** | **Sim (iptables/ip6tables)** | ❌ Exige regras no roteador | ❌ Não controla o dispositivo | ❌ Fácil de contornar |
| **Privacidade e Zero Registro de DNS** | **100% Privado na LAN** | 100% Privado | 100% Privado | ❌ Vende metadados DNS |
| **Consumo de Memória** | **408 kB (Daemon Rust)** | 50–150 MB | 100–300 MB / Aba | Gerenciado na nuvem |
| **Ponto Único de Falha** | **Rollback Automático para Shell** | ❌ Corrupção de cartão SD = Offline | Apenas falha do app | Queda do provedor |

---

## ⚡ Como Funciona

O HomeShield opera em três fases autônomas de nível de operadora:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Passo 1: Implantação em Um Comando" width="100%" /><br/>
      <b>1. Implantação em Um Comando</b><br/>
      <sub>Implanta um daemon Rust estático ARMv7 soft-float (<code>445 KB</code>) na RAM do roteador, verifica a integridade da ABI com testes canary e persiste com segurança na Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Passo 2: Sincronização Autônoma de Ameaças" width="100%" /><br/>
      <b>2. Sincronização Autônoma de Ameaças</b><br/>
      <sub>Sincroniza diariamente com a CDN Tier 0 usando verificações delta FNV-1a de 64 bits com desgaste zero. Autorrecupera-se em &lt;5s se o firmware do gateway reescrever <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Passo 3: Alternância Instantânea" width="100%" /><br/>
      <b>3. Chave de Alternância Instantânea</b><br/>
      <sub>Alterne entre <code>ACTIVE</code> e <code>PAUSED</code> com um único comando para testes de diagnóstico ou visualização de streams sustentados por anúncios sem reiniciar.</sub>
    </td>
  </tr>
</table>

---

## 📊 Verificação no Mundo Real: Antes e Depois

Testes ao vivo conduzidos contra a suíte independente [TurtleCute Ad Blocker Test](https://adblock.turtlecute.org/) (130 servidores de anúncios, rastreadores de análise, endpoints de telemetria e pop-ups) utilizando o recurso **Toggle** sob automação do navegador Chrome via Kapture MCP (recapturado em 2026-11-26 em um ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Pontuação de Verificação HomeShield TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ ANTES (PAUSADO / Desprotegido)</th>
    <th align="center" width="50%">✅ DEPOIS (ATIVO / HomeShield Habilitado)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Antes do HomeShield: 8 Bloqueados, Pontuação 6%" width="100%" /><br/>
      <b>Pontuação: 6% (8 / 130 Bloqueados)</b><br/>
      <sub>Mais de 122 rastreadores de anúncios, chamadas de telemetria OEM e beacons de análise vazaram diretamente pela rede.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Depois do HomeShield: 126 Bloqueados, Pontuação 97%" width="100%" /><br/>
      <b>Pontuação: 97% (126 / 130 Bloqueados)</b><br/>
      <sub><b>126 domínios de anúncios e rastreadores neutralizados por sinkhole no roteador (apenas 4 não bloqueados)</b>. Os 4 restantes são testes exclusivos de navegador (2 marcadores cosméticos de anúncios + 2 scripts primários <code>ads.js</code>/<code>pagead.js</code>) que a filtragem DNS não consegue enxergar.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Por que 97% é o máximo alcançável na camada DNS de rede:** Os sinkholes de DNS operam na resolução de domínios da Camada 7. Os elementos que falham na suíte de testes são regras cosméticas de ocultação de elementos CSS e injeção de scripts JavaScript na página, que só podem ser ocultados por extensões de navegador como o uBlock Origin. Todas as solicitações de anúncios em nível de rede foram bloqueadas em `0.0.0.0` com **latência zero**.

> [!TIP]
> **Sincronização Automatizada de Ameaças 24h com TurtleCute:** As [blocklists oficiais do TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` e `d3host.adblock`) são integradas diretamente no ciclo diário de build da CDN Tier 0 do HomeShield (`.github/workflows/compile-blocklist.yml`) e nas configurações de fallback do roteador (`config/adblock.conf`), garantindo sincronização contínua e zero regressão nos endpoints de teste.

---

## 🏛️ Arquitetura

O HomeShield emprega uma **Arquitetura de Borda Desacoplada e Zero-Hop**. O roteador lida com a interceptação DNS em toda a rede sem saltos extras, enquanto a remoção de bloatware em Smart TVs roda como um utilitário complementar independente via ADB na LAN.

```mermaid
graph TD
    subgraph Tier0["☁️ Borda em Nuvem Tier 0 — GitHub Actions Diário"]
        T0A["📥 Coleta 29 Feeds ao Vivo
Anúncios / Golpes / Tailândia-SEA / IoT / PC"]
        T0B["🔄 Deduplica 552.000+ → 175k Balanceado
Cota 60/25/5/5/5 + Pacote de Subdomínios"]
        T0C["🚀 Publica CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Download HTTP Diário (86400s)"| Router
    subgraph Router["🌐 Roteador Stock de Operadora — Sem Flash de ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 Rust 408–560 kB VmRSS
0 B Desgaste Flash (Delta FNV-1a)"]
            D2["🩹 Autorrecuperação: ip_forward=0→1 (53,36s)
& ZTE Deceive DNAT (Sem Reiniciar)"]
            D3["⚡ Liberação Automática de Heap (48 MB)
& Ajuste de VM do Kernel"]
        end
        subgraph IPTables["🔒 Anti-Bypass iptables e ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
porta 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq Dual-Stack Empacotado (9/linha, 22,9 MB RSS)"]
            DS1["🚫 Bloqueado → 0.0.0.0 & ::
Zero Vazamento IPv6 AAAA"]
            DS2["✅ Permitido → DNS Camada 2 Opcional
1.1.1.2 + 9.9.9.9 (Fallback Operadora)"]
        end
    end
    subgraph Obs["📡 Observabilidade Autônoma e DVR"]
        AX["☁️ Envio Direto Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Monitor LAN Rust Nativo 24/7
(8,6 MB RSS, Opcional)"]
    end
    subgraph Clients["📱 Dispositivos Protegidos na LAN"]
        Mobile["💻 Celulares e PCs
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetria Bloqueada · AIS Playbox Seguro"]
    end
    Daemon -->|"🔐 Anti-bypass"| IPTables
    IPTables -->|"↩️ Redirecionamento DNS"| Dnsmasq
    Dnsmasq -->|"Sinkhole / Encaminhar"| Mobile
    Dnsmasq -->|"Sinkhole / Encaminhar"| SmartTV
    Daemon -.->|"📤 Incidentes DVR"| AX
    MON -.->|"🔍 Sondas LAN"| Router
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef router fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef obs fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef client fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    class Tier0 tier0
    class Router,Daemon,IPTables,Dnsmasq router
    class Obs,AX,MON obs
    class Mobile,SmartTV client
```

```mermaid
graph TD
    %% Visão Geral da Hierarquia de Rollback
    subgraph Rollback["🔄 Hierarquia de Rollback em 4 Camadas do HomeShield"]
        L1["🟢 Nível 1: Soft-Rollback (Toggle)\nPausa instantânea — < 100 ms"]
        L2["🟡 Nível 2: Troca de Motor (Rust → Shell)\nFallback sem tempo de inatividade — < 5 s"]
        L3["🔴 Nível 3: Reversão Completa do Gateway\nDesinstalação limpa e estado de fábrica — < 30 s"]
        L4["🔵 Nível 4: Rollback de Smart TV\nRestauração ADB em 1 clique — < 10 s"]
    end

    %% Detalhes do Nível 1
    subgraph L1_Detail["🟢 Nível 1: Soft-Rollback Instantâneo"]
        L1_When["⚡ Quando: Usuário relata problema em site;\ndesbloqueio imediato necessário"]
        L1_Action["💻 Ação: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Tempo: < 1 segundo"]
        L1_Impact["✅ Impacto: Reverte DNS para passagem\nsem bloqueio; daemon ativo"]
    end

    %% Detalhes do Nível 2
    subgraph L2_Detail["🟡 Nível 2: Rollback de Fallback de Motor"]
        L2_When["⚡ Quando: Kernel panic do daemon ou\naviso de arquitetura"]
        L2_Action["💻 Ação: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Tempo: < 5 segundos"]
        L2_Impact["✅ Impacto: Encerra binário Rust, ativa\nloop adblock.sh + watchdog.sh"]
    end

    %% Detalhes do Nível 3
    subgraph L3_Detail["🔴 Nível 3: Rollback Completo do Gateway"]
        L3_When["⚡ Quando: Atualização de firmware do gateway,\nmanutenção da operadora ou remoção permanente"]
        L3_Action["💻 Ação: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Tempo: < 30 segundos"]
        L3_Impact["✅ Impacto: 100% do estado de fábrica restaurado;\nzero arquivos residuais na Flash ROM"]
    end

    %% Emergência Manual do Nível 3
    subgraph L3_Manual["🚨 Nível 3: Emergência Manual (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    limpar todas as regras de redirecionamento DNS"]
        M3["3. Restaurar /var/tmp/hosts.base\n    (fallback: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Detalhes do Nível 4
    subgraph L4_Detail["🔵 Nível 4: Rollback de Dispositivo e Smart TV"]
        L4_When["⚡ Quando: Pacote de TV/dispositivo desativado\ncausa efeito colateral indesejado na interface"]
        L4_Action1["🤖 Auto: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impacto: Reativa todos os pacotes\nAndroid desativados ao estado original"]
    end

    %% Conexões
    L1 --> L1_When
    L1 --> L1_Action
    L1 --> L1_Time
    L1 --> L1_Impact

    L2 --> L2_When
    L2 --> L2_Action
    L2 --> L2_Time
    L2 --> L2_Impact

    L3 --> L3_When
    L3 --> L3_Action
    L3 --> L3_Time
    L3 --> L3_Impact
    L3_Detail --> L3_Manual

    L4 --> L4_When
    L4 --> L4_Action1
    L4 --> L4_Action2
    L4 --> L4_Impact

    %% Estilização
    classDef hierarchy fill:#f3e5f5,stroke:#6a1b9a,stroke-width:2px,color:#4a148c
    classDef level1 fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px,color:#1b5e20
    classDef level2 fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef level3 fill:#ffebee,stroke:#b71c1c,stroke-width:2px,color:#7f0000
    classDef level4 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef manual fill:#fafafa,stroke:#757575,stroke-width:1px,stroke-dasharray: 5 5,color:#424242

    class Rollback hierarchy
    class L1,L1_When,L1_Action,L1_Time,L1_Impact level1
    class L2,L2_When,L2_Action,L2_Time,L2_Impact level2
    class L3,L3_When,L3_Action,L3_Time,L3_Impact,L3_Detail level3
    class L3_Manual,M1,M2,M3,M4 manual
    class L4,L4_When,L4_Action1,L4_Action2,L4_Impact level4
```

---

**Diagrama de arquitetura também disponível como arquivo independente:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Início Rápido

### 1. Pré-requisitos
- **CLI Rust (Recomendada):** Toolchain Rust (`cargo`) em sua estação de gerenciamento (macOS / Linux / Windows)
- **CLI Python (Compatibilidade Legada):** Python 3.9+ (`python3 homeshield.py ...`)
- Roteador de destino acessível na LAN (padrão: `192.168.1.1`) com acesso via Telnet ou Factory Mode

### 2. Implantação em Um Comando
Implante o daemon Rust embarcado no seu roteador:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# Ou via wrapper de compatibilidade Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A protegido (PON_6.0 / PON_7.0+) ou credenciais Telnet personalizadas:
# (unlock-config usa por padrão RemoteAccess=0 apenas para LAN com whitelist RFC1918 e permissões 0600; adicione --allow-remote-admin apenas se o acesso pela WAN for necessário)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Se o Payload Type 5 usar uma chave personalizada da operadora, passe chaves hexadecimais explícitas (ou HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Após restaurar config_unlocked.bin pela Web UI (portas LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# Ou passe credenciais personalizadas do Factory Mode (quando PON_7.0 re_rand= Protocol V3 / webFac protegido estiver ativo):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(O HomeShield executa automaticamente um teste Canary em RAM volátil. Se o binário falhar na verificação, ele reverte perfeitamente para o motor de shell POSIX.)*

### 2a. Status de implantação via CI/CD
O repositório inclui workflows do GitHub Actions para testes, artefatos de build ARMv7, publicação de blocklists e um fluxo proposto de implantação em roteadores. **O workflow de implantação em roteadores ainda não foi validado para uso desassistido em produção.** Atualmente, seu teste QEMU não falha o job de forma confiável, sua entrada `skip_canary` não é utilizada e um disparo manual (dispatch) também entra no job de release.

O job de implantação em roteador requer adicionalmente um runner self-hosted dedicado dentro da LAN (labels `self-hosted`, `linux`, `arm`), ambientes protegidos do GitHub e os secrets `ROUTER_IP`, `ROUTER_FACTORY_USER` e `ROUTER_FACTORY_PASS`. O runner não deve executar código de pull requests não confiáveis. Nenhum provisionamento de runner ou prontidão para produção está implícito apenas pelos arquivos de workflow.

Para comandos exatos de verificação local, limites de workflow e salvaguardas pendentes de CI/CD, consulte [CONTRIBUTING.md](CONTRIBUTING.md) e o [handoff de engenharia](docs/HANDOFF.md). Use [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) apenas para artefatos de build/teste; ele não faz deploy em um roteador.

### 3. Verificar Status ao Vivo
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Exemplo de Saída:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Alternar Proteção (Ativo ⇄ Pausado)
Pause ou retome temporariamente a proteção com zero tempo de inatividade na rede, zero reinicializações do roteador e zero conexões derrubadas:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Recurso Toggle do HomeShield" width="100%" />
</p>

```bash
# Alternar estado com um único comando
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Como Funciona:**
- **Troca Atômica em Memória:** Substitui a tabela de hosts ativa na RAM volátil (`/var/tmp`) e sinaliza o `dnsmasq` via `SIGHUP`. A troca leva `< 100 ms` sem derrubar pacotes em trânsito.
- **Daemon Permanece Ativo:** O supervisor autônomo em segundo plano e o temporizador de atualização de 24h continuam rodando sem interrupções.
- **Verificação Diagnóstica Instantânea:** Quando em `PAUSED`, as consultas bloqueadas resolvem para seu IP real de origem (`142.250.66.110`). Quando em `ACTIVE`, todos os mais de 175k domínios balanceados (de mais de 552k feeds completos) caem imediatamente para `0.0.0.0` e `::`.

### 5. Gerenciamento de Whitelist e Controles de Ciclo de Vida
Domínios personalizados podem ser adicionados à whitelist e a proteção pode ser iniciada, pausada ou verificada a qualquer momento pela CLI Rust ou CLI Python:
```bash
# Visualizar whitelist ativa
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# Ou via Python: python3 homeshield.py whitelist --whitelist-action list

# Adicionar um domínio
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# Ou via Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Remover um domínio
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# Ou via Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Controles explícitos de ciclo de vida (iniciar/retomar, parar/pausar, verificar)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Escudo Universal de Telemetria para Dispositivos e Smart TVs (`device` / `tv`)
Funciona em **Android TVs, Smartphones/Tablets (Xiaomi, Samsung, Huawei, OPPO, Vivo), Câmeras IP e Smart Hubs** — sem exigir instalação de aplicativo:
```bash
# 1. Descobrir TVs, Celulares, Câmeras e dispositivos IoT pelo DHCP/ARP do roteador (sondagem paralela)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# Ou alias legado: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analisar bloatware instalado e pacotes de telemetria OEM no dispositivo alvo
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simular a limpeza sem alterar nada (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Executar limpeza segura (cria snapshot JSON e script independente de rollback)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Restaurar o estado original a qualquer momento
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# Ou via Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Fontes de Inteligência de Ameaças e Ciclo de Vida de Atualizações

O HomeShield seleciona e sincroniza **29 feeds ativos e verificados de inteligência de ameaças**, cobrindo anúncios gerais, golpes na Tailândia/Sudeste Asiático, armadilhas de apostas e telemetria nativa de fabricantes em Smart TVs, smartphones, câmeras IoT, caixas de som inteligentes e PCs Windows/macOS. Todas as listas são compiladas diariamente no GitHub Actions em uma tabela unificada de sinkhole DNS dual-stack (`hosts.txt`) e publicadas na CDN do GitHub Pages.

### 🛡️ Taxonomia dos Feeds Verificados (29 Feeds ao Vivo)

| Categoria / Camada | Fonte Upstream e Provedor | Ameaças Alvo Bloqueadas | Frequência de Atualização Upstream |
| :--- | :--- | :--- | :---: |
| **Anti-Anúncios e Rastreadores Globais** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Redes publicitárias entre sites, pop-unders, beacons de telemetria, rastreadores agressivos | Diária |
| **Golpes Financeiros e Phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Portais bancários de phishing, APKs falsos de empréstimos governamentais, domínios de typosquatting, coleta de credenciais | Diária |
| **Regional Tailândia e Sudeste Asiático** | • [hostsVN (Anúncios e Apostas SEA)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Pop-ups enganosos da Tailândia e Sudeste Asiático, portais ilegais locais de apostas, rastreadores de golpes regionais | Diária |
| **Apostas e Conteúdo Adulto** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Cassinos online ilegais, redirecionamentos de caça-níqueis, anúncios predatórios enganosos de jogos | Diária |
| **IoT Universal, Smart TV e OEM Móvel** | • HaGeZi Native Samsung, LG webOS & Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme & Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) & Apple<br/>• HaGeZi Native TikTok Telemetry | Análises de voz/visualização de Smart TVs, telemetria OEM de smartphones, beacons Alexa/HomePod e IoT | Semanal / Diária |
| **Telemetria Windows e Desktop** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Envios de diagnóstico do Windows 10/11, beacons de telemetria do Microsoft Office e Edge | Semanal / Diária |
| **Paridade com Suíte de Testes Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Sincronização contínua com a suíte independente de benchmark TurtleCute de 130 endpoints | Semanal |
| **Shadowrocket e Streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Servidores de anúncios em streaming, redes publicitárias asiáticas, telemetria intersticial móvel | Semanal |
| **Defesa Anti-Bypass e Vazamento DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• Injeções Canary HomeShield (`use-application-dns.net`, `mask.icloud.com`) | Contornos via DNS criptografado não autorizado, gatilhos DoH do Firefox, vazamentos do Apple Private Relay | Diária |

### 🔄 Como Funcionam as Atualizações e Padrões de Projeto de Desempenho

O HomeShield entrega atualizações diárias com zero tempo de inatividade, RAM mínima (`408 kB`) e zero desgaste desnecessário da Flash por meio de padrões limpos de engenharia de sistemas:

```mermaid
graph TD
    %% Automação em Nuvem Tier 0
    subgraph Tier0["☁️ Automação em Nuvem Tier 0 — Diariamente às 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Baixar 29 Feeds\nJoinSet Concorrente"]
        Dedup["🔄 Deduplicar 552k+\n→ 175k balanceado (60/25/5/5/5)"]
        CDN["🚀 Publicação CDN\nhosts.txt no GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Download HTTP Diário
    CDN -.->|"⬇️ Download HTTP Diário (86400s)"| Supervisor

    %% Supervisor do Gateway Banda Larga
    subgraph Supervisor["⚙️ Supervisor do Gateway Banda Larga — Daemon Rust (Otimizado por Padrões de Projeto)"]
        Step1["🏗️ Passo 1: Builder + Flyweight\nPré-dimensionar HashSet 300k+ e Arc-Whitelist — 0 clones"]
        Step2["🔐 Passo 2: Integridade e FNV-1a\nVerificação delta em buffer streaming de 128 KB → Zero Escrita na Flash"]
        Step3["📊 Passo 3: Cache-Aside e Pool\nSidecar domain_count O(1) + buffers String reutilizados"]
        Step4["⚡ Passo 4: Troca Atômica em Memória\nSIGHUP ao dnsmasq — < 100 ms, zero pacotes descartados"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Estilização
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**Diagrama do ciclo de vida de atualizações também disponível como arquivo independente:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Diagrama de Sequência de Rollback

```mermaid
sequenceDiagram
    participant User as Administrador
    participant CLI as homeshield.py / CLI
    participant Router as Roteador Gateway
    participant TV as Smart TV / Dispositivo

    %% Nível 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Troca atômica /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Nível 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Iniciar loop adblock.sh + watchdog.sh
    Router-->>User: Motor shell ativo (< 5 s)

    %% Nível 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Encerrar processos, limpar iptables, restaurar hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Estado de fábrica (< 30 s)

    %% Nível 3 (Telnet Manual)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + restaurar hosts + rm -rf
    Router-->>User: Estado de fábrica

    %% Nível 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Todos os pacotes restaurados (< 10 s)
```

### Diagrama de Sequência de Atualização

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN Tier 0 (GitHub Pages)
    participant Daemon as Daemon Rust (Roteador)
    participant DNS as dnsmasq

    GH->>GH: Baixar 29 feeds concorrentemente (JoinSet)
    GH->>GH: Deduplicar 552k+ → 175k balanceado (60/25/5/5/5)
    GH->>GH: Aplicar whitelist
    GH->>CDN: Publicar hosts.txt no GitHub Pages

    Daemon->>CDN: HTTP GET diário (intervalo de 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Conteúdo inalterado (correspondência FNV-1a)
        Daemon->>Daemon: Pular gravação na Flash, pular recarga do dnsmasq
    else Conteúdo alterado
        Daemon->>Daemon: Builder + Flyweight (pré-dimensionar HashSet)
        Daemon->>Daemon: Verificação de integridade + delta em streaming FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (sidecar O(1))
        Daemon->>Daemon: Troca atômica em memória para /var/tmp/hosts
        Daemon->>DNS: SIGHUP (recarga < 100 ms, zero pacotes descartados)
    end
```

#### Como Acionar uma Atualização Manualmente:
```bash
# Via CLI Rust:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Via CLI Python:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Seguro por Design

O HomeShield segue princípios rigorosos de segurança embarcada para garantir zero interrupção na sua conexão de internet banda larga:

| Mecanismo de Segurança | Detalhes de Implementação |
| :--- | :--- |
| **Fallback Fail-Closed** | Se a blocklist compilada estiver corrompida, o HomeShield mantém as regras existentes intactas e tenta novamente com segurança no próximo ciclo. |
| **Execução Prioritária em RAM** | Testes de binários, downloads e filtragem acontecem exclusivamente em memória volátil (`/var/tmp`). A Flash ROM (`/userconfig/`) só é tocada após verificação de integridade. |
| **Proteção contra Dessincronização NTP** | Se o roteador reiniciar antes da sincronização de hora via NTP (relógio redefinido para 1970), as atualizações são adiadas até a sincronização do relógio para evitar sobrecarga de timestamps. |
| **Escudo Zero-Touch para TV** | Set-top boxes de operadoras e dispositivos de streaming de mídia são detectados e preservados automaticamente para evitar falhas em transmissões de TV ao vivo ou direitos de OTT. |

### 🔄 Estratégia de Rollback Fail-Safe em Múltiplas Camadas
Toda implantação e alteração de configuração conta com uma hierarquia automatizada de recuperação em 4 níveis:

| Nível de Rollback | Gatilho de Recuperação | Comando / Ação | Tempo de Recuperação |
| :---: | :--- | :--- | :---: |
| **Nível 1** | Bloqueio falso-positivo ou visualização de stream com anúncios | `python3 homeshield.py toggle` | **< 100 ms** |
| **Nível 2** | Pânico de arquitetura / binário | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Nível 3** | Manutenção do gateway / desinstalação completa | `python3 homeshield.py uninstall` | **< 30 s** |
| **Nível 4** | Restauração de limpeza da Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Para manuais completos de resposta a incidentes e procedimentos manuais de emergência, leia o [Playbook de Operações e Plano de Rollback](docs/PLAYBOOK.md) completo.*

---

## 📡 Hardware e Infraestrutura de Rede Suportados

O HomeShield oferece suporte a dispositivos de rede embarcados em quatro grandes categorias de hardware: **Terminais de Rede Óptica (ONT / ONU)**, **Gateways OpenWrt e Comunitários**, **Roteadores Wi-Fi Domésticos e Prosumer** e **Switches Gerenciáveis de Camada 3 / Acesso**.

### 1. Terminais de Rede Óptica e Modems (GPON / EPON / XGS-PON)
| Fabricante e Série | Chipset e Arquitetura | Ambiente de Execução | Compatibilidade | Notas de Implantação |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Nota S (10/10)** | Bancada de referência (`PON_2.0` direto em um clique; `PON_6.0` via `unlock-config`; detecção `PON_7.0+` `re_rand=` Protocol V3 e estrutura Payload Type 4/5 verificados via simulador offline — amostra real de `config.bin` `PON_7.0` pendente, ou use `--factory-user`/`--factory-pass` / Modo Bridge) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Nota S (10/10)** | Handshake Telnet do Factory Mode suportado nativamente |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (modo compatibilidade 32-bit) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Nota A (9/10)** | Gateway de alto desempenho; daemon nativo e fallback em shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Nota B+ (8/10)** | Requer desbloqueio Telnet via utilitário de manutenção ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Nota A- (8.5/10)** | Suportado via motor universal de fallback em shell POSIX |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Nota B (7.5/10)** | Shell ONT Broadcom; suportado via motor POSIX |

### 2. Gateways Embarcados OpenWrt e Comunitários
| Plataforma de Hardware | Chipset e Arquitetura | Firmware / SO | Compatibilidade | Notas de Implantação |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Nota S+ (10/10)** | Binário Rust musl nativo, gerenciador de pacotes opkg, SSH root completo |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Nota S+ (10/10)** | Gateway multi-Gigabit de porta dupla/tripla; sinkhole DNS ultrarrápido |
| **Raspberry Pi 3B / 4B / Placas Roteadoras CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Nota S+ (10/10)** | Suporte nativo completo; lida com milhões de consultas com carga zero |

### 3. Roteadores Wi-Fi Domésticos e Prosumer
| Fabricante e Série de Modelos | Arquitetura | Firmware / SO | Compatibilidade | Notas de Implantação |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Nota S+ (10/10)** | Integração nativa `dnsmasq.postconf`, persistência na partição JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (baseado em Debian) | 🟢 **Nota A (9/10)** | Motor universal em shell POSIX; redirecionamento NAT via iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Nota A- (8.5/10)** | Executa via pacote RouterOS Container ou redirecionamento DNS de Camada 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Nota S (10/10)** | Núcleos Broadcom/Marvell ARMv7; execução nativa |

### 4. Switches Gerenciáveis de Camada 3 e Acesso (Corporativo / Multi-VLAN)
O HomeShield integra-se perfeitamente a ambientes de switches gerenciáveis por meio de três topologias padrão de implantação em rede:

| Série de Switches | Recursos Suportados | Método de Integração | Topologia de Implantação |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Roteamento L3, Port ACLs, PBR | **Roteamento Baseado em Políticas (PBR)** | Redireciona todo o tráfego UDP/TCP `port 53` entre VLANs diretamente para o IP do gateway HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Option 6, ACLs | **DHCP Option 6 e Rota L3** | O switch distribui o IP do HomeShield como servidor DNS primário em todas as VLANs de acesso |
| **MikroTik CRS3xx / Cloud Router Switch** | RouterOS L3 HW Offloading | **Redirecionamento L3 HW / Bridge NAT** | Redirecionamento de DNS acelerado por hardware em velocidade de linha através de portas 10G/1G |
| **Switches Edgecore / Ubiquiti UniFi Pro** | VLANs 802.1Q, DHCP Relay | **DHCP Relay / Option 6** | Isola VLANs de IoT, Convidados e Escritório com bloqueio centralizado de anúncios e telemetria via DNS |

---

## 💻 Desenvolvedores e Contribuições

Recebemos contribuições da comunidade, filtros adicionais de TVs OEM e portabilidade para novos hardwares!

### Desenvolvimento Local e Verificação
```bash
# 1. Executar suítes completas de testes Python e Rust + verificações de sintaxe/lint em shell POSIX
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Formatação rigorosa em Rust e análise estática (0 avisos do clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Compilação cruzada opcional para ARMv7 (requer Docker, ou Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Para os comandos de teste correspondentes ao CI e detalhes do workflow ARMv7, revise nossas [Diretrizes de Contribuição](CONTRIBUTING.md) e [Política de Segurança](SECURITY.md) antes de enviar pull requests.

---

## 📜 Privacidade e Segurança

- **100% Privado:** O HomeShield opera estritamente na sua LAN. Nenhuma consulta DNS, telemetria de dispositivo ou histórico de navegação é registrado ou transmitido para fora do roteador.
- **Zero Backends em Nuvem:** A compilação em nuvem roda pública e transparentemente via GitHub Actions.
- Para detalhes completos, consulte [PRIVACY.md](PRIVACY.md) e [SECURITY.md](SECURITY.md).

---

## ⚖️ Créditos e Licença

- Feeds de ameaças e listas de bloqueio de anúncios fornecidos por [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) e [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Análise de pacotes de Smart TV inspirada no [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) por Udhay Kumar Bala.
- Licenciado sob a [Licença MIT](LICENSE).

## 🧪 Status do Site Adblock TurtleCute

- **Domínio apex** `https://adblock.turtlecute.org/` resolve corretamente (HTTP 200) via GitHub Pages.
- **Subdomínio WWW** `https://www.adblock.turtlecute.org/` não possui registro DNS, resultando em `ERR_NAME_NOT_RESOLVED`.
- As descobertas estão documentadas nas notas de investigação acima.

Esta seção documenta a acessibilidade atual da suíte de testes TurtleCute utilizada nas etapas de verificação.
