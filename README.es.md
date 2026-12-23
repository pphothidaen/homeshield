<div align="center">

<img src="docs/images/banner-3-steps.png" alt="Banner de HomeShield" width="100%" />

# 🛡️ HomeShield
### Ciberescudo perimetral autónomo y puerta de enlace antiestafas para redes domésticas

[![Versión](https://img.shields.io/badge/version-v1.6.0-blue.svg?style=flat-square)](CHANGELOG.md)
[![Rust](https://img.shields.io/badge/rust-embedded_armv7-orange.svg?style=flat-square&logo=rust)](rust/)
[![Amenazas bloqueadas](https://img.shields.io/badge/threats_blocked-552%2C000+-brightgreen.svg?style=flat-square)](https://pphothidaen.github.io/homeshield/hosts.txt)
[![Memoria](https://img.shields.io/badge/RAM_RSS-408_kB-success.svg?style=flat-square)](rust/crates/daemon/)
[![Desgaste de Flash](https://img.shields.io/badge/Flash_Wear-Zero--Wear_Delta-purple.svg?style=flat-square)](rust/crates/daemon/src/engine.rs)
[![Reversión](https://img.shields.io/badge/Rollback-4--Tier_Fail--Safe-red.svg?style=flat-square)](docs/PLAYBOOK.md)
[![Licencia](https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square)](LICENSE)
[![Firmware original](https://img.shields.io/badge/Stock_Firmware-No_Flash_ROM-teal.svg?style=flat-square)](docs/FAQ.md)
[![Listas de bloqueo](https://img.shields.io/badge/blocklists-29_live_feeds-brightgreen.svg?style=flat-square)](config/adblock.conf)

<p align="center">
  <b>Protección en toda la red contra estafadores financieros, APKs de préstamos falsos, publicidad maliciosa (malvertising), trampas de apuestas y software espía de Smart TV, ejecutándose directamente dentro de routers de banda ancha estándar sin hardware adicional.</b>
</p>

[¿Por qué HomeShield?](#-la-epidemia-del-cibercrimen-moderno-por-qué-fallan-los-bloqueadores-de-anuncios-en-el-navegador) • [4 pilares de seguridad](#-4-pilares-fundamentales-de-seguridad) • [Comparación](#-la-comparación-definitiva-homeshield-frente-a-las-alternativas) • [Antes y después (97 %)](#-verificación-en-el-mundo-real-antes-y-después) • [Arquitectura](#-arquitectura) • [Inicio rápido](#-inicio-rápido) • [Fuentes y actualizaciones](#-fuentes-de-inteligencia-de-amenazas-y-ciclo-de-actualización) • [Manual y reversión](docs/PLAYBOOK.md) • [Preguntas frecuentes](docs/FAQ.md) • [Apéndice](docs/APPENDIX.md)

<p align="center">
  🌐 <b>Idiomas / Languages / 语言 / ภาษา:</b> <a href="README.md">English</a> | <a href="README.th.md">ภาษาไทย (Thai)</a> | <a href="README.zh-CN.md">简体中文 (Chinese)</a> | <a href="README.ja.md">日本語 (Japanese)</a> | <a href="README.ko.md">한국어 (Korean)</a> | <a href="README.id.md">Bahasa Indonesia</a> | <a href="README.ms.md">Bahasa Melayu</a> | <a href="README.vi.md">Tiếng Việt (Vietnamese)</a> | <a href="README.hi.md">हिन्दी (Hindi)</a> | <a href="README.ar.md">العربية (Arabic)</a> | <a href="README.ru.md">Русский (Russian)</a> | <a href="README.uk.md">Українська (Ukrainian)</a> | Español (Spanish) | <a href="README.pt.md">Português (Portuguese)</a> | <a href="README.fr.md">Français (French)</a> | <a href="README.de.md">Deutsch (German)</a> | <a href="README.it.md">Italiano (Italian)</a> | <a href="README.nl.md">Nederlands (Dutch)</a> | <a href="README.el.md">Ελληνικά (Greek)</a> | <a href="README.he.md">עברית (Hebrew)</a> | <a href="README.uz.md">Oʻzbekcha (Uzbek)</a>
</p>

</div>

---

> [!TIP]
> ### ✨ Aspectos destacados — Última versión `v1.6.0` ([CHANGELOG](CHANGELOG.md))
> * **Caja Negra Before+After Resistente a Cortes de Energía (`v1.6.0`):** Captura telemetría sin procesar antes de la autorreparación (`/userconfig/hs-blackbox`, 3 registros completos + 5 de historial `<= 16 KB` Flash) y sella `AFTER` + `DIFF` tras reinicio manual o recuperación local, con respaldo inmediato en Axiom Cloud (`OPEN`+`COMPLETE`), `ROUTER_HEARTBEAT`, `homeshield blackbox` y `homeshield monitor`.
> * **Sin flashear ROM — Seguro para el firmware original:** Se ejecuta directamente en el firmware original del proveedor de Internet (ISP) en RAM (`/var/tmp`) con archivos aislados en `/userconfig/` (nunca toca las particiones del sistema operativo); se desinstala restaurando el estado de fábrica en **< 30 segundos** (`PON_6.0` utiliza la restauración estándar `config.bin` de la interfaz web — consulta [FAQ](docs/FAQ.md)).
> * **Paquete de rendimiento para router autónomo (`v1.5.x` — Verificado en campo en ZTE F6107A):** Hosts empaquetados de doble pila (`HOSTS_DUAL_STACK=1`, `HOSTS_PACK_SIZE=9`, cero fugas IPv6 AAAA) + `hosts-balanced.txt` (perfil equilibrado de 175 000 dominios a partir de más de 552 000 fuentes completas) + recuperación automática de memoria dinámica (heap) de `dnsmasq` (`48 MB`) + ajuste de VM del kernel (`min_free_kbytes=4096`, `vfs_cache_pressure=150`) que reducen el RSS de `dnsmasq` de **77,7 -> 22,9 MB (-71 %)**, el uso de `/var` tmpfs de **59 % -> 13 % (-79 %)**, el uso de Flash `/userconfig` de **77 % -> 33 % (-57 %)** y aumentan `MemAvailable` de **24,7 -> 97,1 MB (+3,9×)**.
> * **Cuota de amenazas orientada a resultados 60/25/5/5/5 y DNS de seguridad de Capa 2:** Garantiza protección priorizada por gravedad — P0 estafas y apuestas de Tailandia/Sudeste Asiático (60 %), P1 malware/phishing (25 %), P2 telemetría de Smart TV/IoT (5 %), P3 anti-evasión DoH/VPN (5 %), P4 anuncios de alto consenso (5 %) + compresión de subdominios + DNS de seguridad de Capa 2 opcional (`1.1.1.2` + `9.9.9.9` con respaldo del ISP, verificado en AIS Playbox).
> * **Observabilidad de router 100 % autónoma y recuperación independiente de reenvío LAN:** Envío directo de incidentes Router -> Axiom Cloud sin sobrecarga de ROM (daemon Rust de `560 KB` RSS frente a `408 kB` de referencia base, `0 B` de desgaste de Flash, `TLS_VERIFY=auto`, verificado de extremo a extremo con HTTP 200) + monitor LAN nativo en Rust 24/7 (`8,6 MB` RSS) + autorrecuperación `ip_forward=0 -> 1` probada con pruebas de caos en **53,36 s** (independiente de WAN) y recuperación DNAT en vivo de ZTE Deceive sin reiniciar.
> * **Lanzamientos ARMv7 y despliegues en router más seguros / Seguridad y gobernanza de lanzamientos:** Cada binario de lanzamiento ARMv7 (`statically linked musl`) se firma con **firma sin clave de Cosign** (Sigstore) y **procedencia de compilación SLSA Level 3**, eliminando el respaldo de contraseña `admin` codificada en el router, aplicando flujos de trabajo de privilegio mínimo y puertas de aprobación Canary obligatorias (no se recomienda el autodespliegue desatendido por CI en el router).
> * **Compatibilidad con PON 7.0 y notas de lanzamiento localizadas:** Se añadieron el Protocolo de Modo de Fábrica V3 (`re_rand=`), simulador HTTP sin conexión, coincidencia de prompts de BusyBox y diagnósticos criptográficos más claros (**la validación física en hardware PON 7.0 sigue pendiente**). Los 16 archivos README están sincronizados con `CHANGELOG.md`.

| Métrica (ZTE F6107A) | v1.2.0 | v1.5.5 | Mejora |
| :--- | :---: | :---: | :---: |
| **RAM de `dnsmasq` (RSS)** | 77,7 MB | **22,9 MB** | **-71 %** |
| **Uso de `/var` tmpfs** | 59 % | **13 %** | **-79 %** |
| **Flash `/userconfig`** | 77 % | **33 %** | **-57 %** |
| **`MemAvailable` (RAM libre)** | 24,7 MB | **97,1 MB** | **+3,9×** |

<p align="center">
  <img src="docs/images/poster_en_v155.jpg" alt="Póster de mejora de rendimiento de HomeShield v1.5.5" width="520" />
</p>

---

## 🛑 La epidemia del cibercrimen moderno: por qué fallan los bloqueadores de anuncios en el navegador

En el pasado, los bloqueadores de anuncios eran un mero lujo de comodidad visual. Hoy en día, los anuncios fraudulentos y los dominios maliciosos han evolucionado hasta convertirse en **sofisticadas armas de cibercrimen financiero**:

> ### ⚠️ La amenaza dirigida a familias y personas mayores
> * **APKs falsas de organismos públicos y bancos:** Los estafadores compran espacios publicitarios de bajo costo en redes publicitarias convencionales y redes sociales, suplantando oficinas gubernamentales de registro de tierras, compañías eléctricas o préstamos bancarios a bajo interés. Un solo clic accidental engaña a las víctimas para que descarguen APKs que roban credenciales o permiten el acceso remoto.
> * **El punto ciego del Webview integrado en aplicaciones:** Millones de usuarios abren enlaces maliciosos directamente dentro de los **webviews de LINE, Facebook, Messenger y TikTok**. Las extensiones de navegador como uBlock Origin **no pueden ejecutarse** dentro de estas aplicaciones.
> * **Smart TVs e IoT como espías sin supervisión:** Los televisores inteligentes, dispositivos de streaming económicos y cámaras de seguridad IoT transmiten continuamente análisis de comportamiento o corren el riesgo de ser secuestrados en redes de bots (botnets). No es posible instalar un antivirus en una Smart TV.
> * **Trampas de apuestas para menores:** Los portales de dibujos animados, anime y streaming de videojuegos están plagados de ventanas emergentes engañosas que redirigen a los niños hacia apuestas en línea, tragamonedas y contenido para adultos.

### 🛡️ HomeShield: tu primera línea de defensa
**HomeShield** resuelve esta epidemia de raíz al transformar puertas de enlace domésticas y routers de banda ancha estándar en un **ciberescudo DNS de Capa 7** imposible de eludir. Intercepta y descarta el tráfico peligroso para cada smartphone, tableta, PC y Smart TV de tu hogar antes de que los paquetes maliciosos puedan llegar a las pantallas de tu familia.

---

## 🏛️ 4 pilares fundamentales de seguridad

<p align="center">
  <img src="docs/images/security-pillars.png" alt="Los 4 pilares fundamentales de seguridad de HomeShield" width="100%" />
</p>

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <h3>1. 🛑 Defensa antiestafas y contra el cibercrimen financiero</h3>
      <ul>
        <li><b>Portales falsos de bancos y gobierno:</b> Redirige a sumidero (sinkhole) dominios similares a phishing y URLs de typosquatting que imitan instituciones oficiales.</li>
        <li><b>Escudo contra malvertising:</b> Neutraliza redes publicitarias engañosas que distribuyen APKs de Android maliciosas y recolectores de credenciales.</li>
        <li><b>Desconexión sin saltos (Zero-Hop):</b> Resuelve los dominios maliciosos a <code>0.0.0.0</code> y <code>::</code> al instante, cerrando conexiones en &lt; 0,1 ms sin latencia por tiempo de espera.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>2. 🔞 Protección familiar e infantil</h3>
      <ul>
        <li><b>Bloqueador de trampas de apuestas y tragamonedas:</b> Descarta anuncios pop-under agresivos, banners de casinos tragamonedas y redes de apuestas predatorias.</li>
        <li><b>Navegación segura en todos los dispositivos:</b> Funciona automáticamente en todos los dispositivos personales, Wi-Fi de invitados y consolas de videojuegos sin configurar cada cliente individualmente.</li>
        <li><b>Garantía de protección para mayores:</b> Padres y abuelos que navegan por LINE o Facebook quedan protegidos de forma transparente sin ninguna configuración previa.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>3. 📱 Escudo universal de privacidad para IoT y dispositivos</h3>
      <ul>
        <li><b>Integración con CleanYourTV y dispositivos Android:</b> Desactiva la telemetría invasiva de fabricantes (OEM) y los anuncios patrocinados en televisores Android/Google TV, smartphones (Xiaomi, Huawei, OPPO, Samsung) y sticks de streaming por Wi-Fi sin instalar apps en el dispositivo.</li>
        <li><b>Bloqueo de telemetría de cámaras IP y altavoces inteligentes:</b> Impide que dispositivos Reolink, Dahua, Hikvision, Amazon Echo, Google Nest y Tuya filtren datos de comportamiento a servidores en la nube.</li>
        <li><b>Escudo de telemetría para PC Windows/macOS:</b> Bloquea los endpoints de telemetría de los sistemas operativos de Microsoft y Apple en la capa DNS, cubriendo todos los PC y Mac de la LAN sin software cliente.</li>
        <li><b>Interrupción de C2 y botnets:</b> Impide que dispositivos IoT y cámaras comprometidas envíen balizas a servidores de Comando y Control (C2).</li>
        <li><b>Seguro para decodificadores de operador:</b> Identifica y preserva automáticamente los decodificadores IPTV del operador para garantizar cero interrupciones en las emisiones legítimas.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>4. ⚡ Ventaja de cero hardware y costo cero</h3>
      <ul>
        <li><b>Sin necesidad de Raspberry Pi:</b> Se ejecuta directamente en tu router de banda ancha actual (ahorrando más de 80 USD en hardware y consumo eléctrico continuo).</li>
        <li><b>Rust ultraligero:</b> Consume solo <code>408 kB de RAM (VmRSS)</code> en routers ARMv7 de doble núcleo — cero picos de CPU ni latencia de red.</li>
        <li><b>Cero desgaste de Flash (NAND):</b> Utiliza sumas de verificación en flujo FNV-1a de 64 bits para omitir escrituras redundantes en la memoria Flash del router.</li>
      </ul>
    </td>
  </tr>
</table>

---

## 📊 La comparación definitiva: HomeShield frente a las alternativas

| Característica / Capacidad | HomeShield (Puerta de enlace) | Pi-hole / AdGuard Home | Extensiones de navegador (uBlock) | Servicio pago «Safe Net» del ISP |
| :--- | :---: | :---: | :---: | :---: |
| **Costo adicional de hardware** | **$0 (Router existente)** | ❌ $60–$100 (Raspberry Pi) | $0 | $0 |
| **Suscripción mensual recurrente** | **$0 (Gratis y código abierto)** | $0 | $0 | ❌ $2–$5 / mes |
| **Protege Smart TVs e IoT** | **Sí — Todos los dispositivos Android** | Sí | ❌ Imposible | Limitado |
| **Protege Webviews de LINE/Facebook** | **Sí (Toda la red)** | Sí | ❌ Falla dentro de apps | Parcial |
| **Anti-evasión reforzado por hardware** | **Sí (iptables/ip6tables)** | ❌ Requiere reglas en el router | ❌ No puede controlar el dispositivo | ❌ Fácil de eludir |
| **Privacidad y cero registros DNS** | **100 % privado en LAN** | 100 % privado | 100 % privado | ❌ Vende metadatos DNS |
| **Huella de memoria** | **408 kB (Daemon Rust)** | 50–150 MB | 100–300 MB / pestaña | Gestionado en la nube |
| **Punto único de fallo** | **Reversión automática a Shell** | ❌ Corrupción de tarjeta SD = sin red | Solo fallo de la app | Caída del ISP |

---

## ⚡ Cómo funciona

HomeShield opera en tres fases autónomas de nivel de operador:

<table align="center" width="100%">
  <tr>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-1-deploy.png" alt="Paso 1: Despliegue con un solo comando" width="100%" /><br/>
      <b>1. Despliegue con un solo comando</b><br/>
      <sub>Despliega un daemon Rust estático ARMv7 soft-float (<code>445 KB</code>) en la RAM del router, verifica la salud ABI con comprobaciones Canary y lo persiste de forma segura en Flash.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-2-autonomous.png" alt="Paso 2: Sincronización autónoma de amenazas" width="100%" /><br/>
      <b>2. Sincronización autónoma de amenazas</b><br/>
      <sub>Se sincroniza diariamente con la CDN de Nivel 0 mediante comprobaciones delta FNV-1a de 64 bits sin desgaste. Se autorrepara en &lt;5 s si el firmware del router sobrescribe <code>/var/tmp/hosts</code>.</sub>
    </td>
    <td align="center" width="33%" valign="top">
      <img src="docs/images/step-3-toggle.png" alt="Paso 3: Conmutación instantánea" width="100%" /><br/>
      <b>3. Interruptor de conmutación instantánea</b><br/>
      <sub>Alterna entre <code>ACTIVE</code> y <code>PAUSED</code> con un solo comando para pruebas de diagnóstico o para ver transmisiones financiadas por anuncios sin reiniciar.</sub>
    </td>
  </tr>
</table>

---

## 📊 Verificación en el mundo real: antes y después

Pruebas en vivo realizadas frente a la suite independiente [TurtleCute Ad Blocker Test](https://adblock.turtlecute.org/) (130 servidores de anuncios, rastreadores de análisis, endpoints de telemetría y ventanas emergentes) utilizando la función **Toggle** bajo automatización del navegador Chrome mediante Kapture MCP (recapturado el 2026-11-26 en un ZTE F6107A):

<p align="center">
  <img src="docs/images/verification-score.png" alt="Puntuación de verificación de HomeShield en TurtleCute" width="100%" />
</p>

<table align="center" width="100%">
  <tr>
    <th align="center" width="50%">❌ ANTES (PAUSED / Sin protección)</th>
    <th align="center" width="50%">✅ DESPUÉS (ACTIVE / HomeShield activado)</th>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/before-pause.png" alt="Antes de HomeShield: 8 bloqueados, puntuación 6 %" width="100%" /><br/>
      <b>Puntuación: 6 % (8 / 130 bloqueados)</b><br/>
      <sub>Más de 122 rastreadores publicitarios, llamadas de telemetría OEM y balizas de análisis se filtraron directamente por la red.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <img src="docs/images/after-active.png" alt="Después de HomeShield: 126 bloqueados, puntuación 97 %" width="100%" /><br/>
      <b>Puntuación: 97 % (126 / 130 bloqueados)</b><br/>
      <sub><b>126 dominios de anuncios y rastreadores neutralizados en el router (solo 4 sin bloquear)</b>. Los 4 restantes son pruebas exclusivas del navegador (2 marcadores cosméticos de anuncios + 2 scripts de origen propio <code>ads.js</code>/<code>pagead.js</code>) que el filtrado DNS no puede ver.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> **Por qué el 97 % es el máximo alcanzable en la capa DNS de red:** Los sumideros DNS operan en la resolución de dominios de Capa 7. Los elementos que fallan en la suite de pruebas son reglas cosméticas de ocultación de elementos CSS e inyección de scripts JavaScript dentro de la página, que solo pueden ocultarse mediante extensiones de navegador como uBlock Origin. Todas las solicitudes publicitarias a nivel de red se bloquearon en `0.0.0.0` con **cero latencia**.

> [!TIP]
> **Sincronización automatizada de amenazas cada 24 h con TurtleCute:** Las [listas de bloqueo oficiales de TurtleCute](https://github.com/Turtlecute33/adblocktest) (`d3host.txt` y `d3host.adblock`) están integradas directamente en el ciclo diario de compilación en la CDN de Nivel 0 de HomeShield (`.github/workflows/compile-blocklist.yml`) y en las configuraciones de respaldo del router (`config/adblock.conf`), garantizando sincronización continua y cero regresiones frente a los endpoints de prueba.

---

## 🏛️ Arquitectura

HomeShield emplea una **Arquitectura Perimetral Desacoplada sin Saltos (Decoupled, Zero-Hop Edge Architecture)**. El router gestiona la interceptación DNS en toda la red sin saltos adicionales, mientras que la limpieza de bloatware de Smart TV se ejecuta como una utilidad complementaria independiente mediante ADB en la LAN.

```mermaid
graph TD
    subgraph Tier0["☁️ Borde en la Nube Nivel 0 — Diario en GitHub Actions"]
        T0A["📥 Extraer 29 feeds en vivo
Anuncios / Estafas / Tailandia-SEA / IoT / PC"]
        T0B["🔄 Deduplicar 552 000+ → 175k equilibrado
Cuota 60/25/5/5/5 + Empaquetado de subdominios"]
        T0C["🚀 Publicar CDN (hosts-balanced.txt)
🔐 ARMv7 musl: Cosign + SLSA L3"]
        T0A --> T0B --> T0C
    end
    Tier0 -.->|"⬇️ Descarga HTTP diaria (86400s)"| Router
    subgraph Router["🌐 Router ISP original — Sin flashear ROM (ZTE · Huawei · ASUS · OpenWrt / ARMv7)"]
        subgraph Daemon["⚙️ homeshield-daemon (/var/tmp + /userconfig/)"]
            D1["🦀 Rust 408–560 kB VmRSS
0 B desgaste Flash (Delta FNV-1a)"]
            D2["🩹 Autorreparación: ip_forward=0→1 (53,36s)
y DNAT ZTE Deceive (Sin reiniciar)"]
            D3["⚡ Autorrecuperación Heap (48 MB)
y ajuste VM del kernel"]
        end
        subgraph IPTables["🔒 Anti-evasión iptables e ip6tables"]
            IP4["IPv4: NAT REDIRECT
UDP/TCP 53 → dnsmasq"]
            IP6["IPv6: FORWARD REJECT
puerto 53 / 853 (Anti-DoT)"]
        end
        subgraph Dnsmasq["🛡️ dnsmasq doble pila empaquetado (9/línea, 22,9 MB RSS)"]
            DS1["🚫 Bloqueado → 0.0.0.0 y ::
Cero fugas IPv6 AAAA"]
            DS2["✅ Permitido → DNS Capa 2 opcional
1.1.1.2 + 9.9.9.9 (Respaldo ISP)"]
        end
    end
    subgraph Obs["📡 Observabilidad autónoma y DVR"]
        AX["☁️ Envío directo a Axiom Cloud
(TLS_VERIFY=auto, 0 B Flash)"]
        MON["🖥️ Monitor LAN nativo Rust 24/7
(8,6 MB RSS, Opcional)"]
    end
    subgraph Clients["📱 Dispositivos LAN protegidos"]
        Mobile["💻 Móviles y PC
iOS · Android · Mac · Windows"]
        SmartTV["📺 Smart TV / IoT / IPTV
Telemetría bloqueada · AIS Playbox seguro"]
    end
    Daemon -->|"🔐 Anti-evasión"| IPTables
    IPTables -->|"↩️ Redirección DNS"| Dnsmasq
    Dnsmasq -->|"Sumidero / Reenvío"| Mobile
    Dnsmasq -->|"Sumidero / Reenvío"| SmartTV
    Daemon -.->|"📤 Incidentes DVR"| AX
    MON -.->|"🔍 Sondeos LAN"| Router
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
    %% Resumen de la jerarquía de reversión
    subgraph Rollback["🔄 Jerarquía de reversión en 4 niveles de HomeShield"]
        L1["🟢 Nivel 1: Reversión suave (Toggle)\nPausa instantánea — < 100 ms"]
        L2["🟡 Nivel 2: Cambio de motor (Rust → Shell)\nRespaldo sin tiempo de inactividad — < 5 s"]
        L3["🔴 Nivel 3: Reversión completa del router\nDesinstalación limpia y estado de fábrica — < 30 s"]
        L4["🔵 Nivel 4: Reversión de Smart TV\nRestauración ADB en 1 clic — < 10 s"]
    end

    %% Detalles del Nivel 1
    subgraph L1_Detail["🟢 Nivel 1: Reversión suave instantánea"]
        L1_When["⚡ Cuándo: El usuario reporta fallo en un sitio web;\nse necesita desbloqueo inmediato"]
        L1_Action["💻 Acción: python3 homeshield.py toggle\n--ip 192.168.1.1"]
        L1_Time["⏱️ Tiempo: < 1 segundo"]
        L1_Impact["✅ Impacto: Revierte el DNS a paso directo sin bloqueo;\nel daemon sigue activo"]
    end

    %% Detalles del Nivel 2
    subgraph L2_Detail["🟡 Nivel 2: Reversión al motor de respaldo"]
        L2_When["⚡ Cuándo: Pánico del kernel en el daemon o\nadvertencia de arquitectura"]
        L2_Action["💻 Acción: python3 homeshield.py deploy\n--ip 192.168.1.1 --engine shell"]
        L2_Time["⏱️ Tiempo: < 5 segundos"]
        L2_Impact["✅ Impacto: Detiene el binario Rust y activa\nel bucle adblock.sh + watchdog.sh"]
    end

    %% Detalles del Nivel 3
    subgraph L3_Detail["🔴 Nivel 3: Reversión completa de la puerta de enlace"]
        L3_When["⚡ Cuándo: Actualización de firmware del router,\nmantenimiento del ISP o eliminación permanente"]
        L3_Action["💻 Acción: python3 homeshield.py uninstall\n--ip 192.168.1.1"]
        L3_Time["⏱️ Tiempo: < 30 segundos"]
        L3_Impact["✅ Impacto: Estado de fábrica restaurado al 100 %;\ncero archivos residuales en la memoria Flash"]
    end

    %% Emergencia manual del Nivel 3
    subgraph L3_Manual["🚨 Nivel 3: Emergencia manual (Telnet)"]
        M1["1. killall homeshield-daemon\n    watchdog.sh adblock.sh"]
        M2["2. iptables/ip6tables -D\n    vaciar todas las reglas de redirección DNS"]
        M3["3. Restaurar /var/tmp/hosts.base\n    (respaldo: 127.0.0.1 localhost)\n    killall -HUP dnsmasq"]
        M4["4. rm -rf /userconfig/homeshield-*\n    /userconfig/adblock.*\n    /userconfig/watchdog.sh\n    /userconfig/whitelist.txt"]
    end

    %% Detalles del Nivel 4
    subgraph L4_Detail["🔵 Nivel 4: Reversión de dispositivos y Smart TV"]
        L4_When["⚡ Cuándo: Un paquete de TV/dispositivo deshabilitado\nprovoca un efecto secundario en la interfaz"]
        L4_Action1["🤖 Automático: sh backups/restore_ip_ts.sh"]
        L4_Action2["💻 CLI: cargo run --release --manifest-path rust/Cargo.toml\n-p homeshield-cli -- device restore --target device_ip"]
        L4_Impact["✅ Impacto: Reactiva todos los paquetes Android\ndeshabilitados a su estado original"]
    end

    %% Conexiones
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

    %% Estilos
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

**El diagrama de arquitectura también está disponible como archivo independiente:** [`docs/architecture.mermaid`](docs/architecture.mermaid)

---

## 🛠️ Inicio rápido

### 1. Requisitos previos
- **CLI en Rust (Recomendado):** Cadena de herramientas Rust (`cargo`) en tu estación de trabajo de administración (macOS / Linux / Windows)
- **CLI en Python (Compatibilidad heredada):** Python 3.9+ (`python3 homeshield.py ...`)
- Router de destino accesible en la LAN (por defecto: `192.168.1.1`) con acceso por Telnet o Modo de Fábrica (Factory Mode)

### 2. Despliegue con un solo comando
Despliega el daemon Rust integrado en tu router:
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- deploy --ip 192.168.1.1 --engine auto
# O mediante el envoltorio de compatibilidad en Python:
python3 homeshield.py deploy --ip 192.168.1.1 --engine rust

# ZTE F6107A endurecido (PON_6.0 / PON_7.0+) o credenciales Telnet personalizadas:
# (unlock-config usa por defecto RemoteAccess=0 solo LAN con lista blanca RFC1918 y permisos 0600; añade --allow-remote-admin solo si se requiere acceso WAN)
python3 homeshield.py unlock-config --config config.bin --inspect
python3 homeshield.py unlock-config --config config.bin --serial <GPON_SN> --mac <MAC>
# Si Payload Type 5 usa una clave personalizada del ISP, pasa las claves hexadecimales explícitas (o HOMESHIELD_CONFIG_KEY / HOMESHIELD_CONFIG_IV):
python3 homeshield.py unlock-config --config config.bin --key hex:<64-hex> --iv hex:<32-hex>
# Después de restaurar config_unlocked.bin mediante la interfaz web (puertos LAN 2-4):
python3 homeshield.py deploy --ip 192.168.1.1 --no-factory --telnet-user root --telnet-pass admin
# O pasa credenciales personalizadas de Modo de Fábrica (cuando esté activo PON_7.0 re_rand= Protocol V3 / webFac endurecido):
python3 homeshield.py deploy --ip 192.168.1.1 --factory-user <user> --factory-pass <pass>
```
*(HomeShield ejecuta automáticamente una prueba Canary en RAM volátil. Si el binario falla la verificación, revierte de manera transparente al motor de shell POSIX.)*

### 2a. Estado del despliegue CI/CD
El repositorio incluye flujos de trabajo de GitHub Actions para pruebas, artefactos de compilación ARMv7, publicación de listas de bloqueo y una ruta propuesta de despliegue en router. **El flujo de trabajo de despliegue en router aún no está validado para su uso desatendido en producción.** Su prueba QEMU actualmente no hace fallar el trabajo de forma fiable, su parámetro de entrada `skip_canary` no se utiliza y una ejecución manual también entra en el trabajo de lanzamiento.

El trabajo de despliegue en router requiere además un runner autohospedado dedicado dentro de la LAN (etiquetas `self-hosted`, `linux`, `arm`), entornos protegidos de GitHub y los secretos `ROUTER_IP`, `ROUTER_FACTORY_USER` y `ROUTER_FACTORY_PASS`. El runner no debe ejecutar código de pull requests no confiables. Los archivos de flujo de trabajo por sí solos no implican aprovisionamiento de runners ni preparación para producción.

Para conocer las comprobaciones locales exactas, los límites de los flujos de trabajo y las salvaguardas pendientes de CI/CD, consulta [CONTRIBUTING.md](CONTRIBUTING.md) y el [documento de traspaso de ingeniería](docs/HANDOFF.md). Utiliza [`rust-daemon.yml`](.github/workflows/rust-daemon.yml) únicamente para artefactos de compilación y pruebas; no despliega en un router.

### 3. Comprobar estado en vivo
```bash
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- status --ip 192.168.1.1
```
*Salida de ejemplo:*
```text
Executing 'status' on router 192.168.1.1...
STATUS: ACTIVE
BLOCKED_DOMAINS: 285865
LAST_UPDATE: 2026-11-25 03:06:17
NEXT_UPDATE: IN 0d 23h (autonomous)
ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Rust Daemon PID 10789)
```

### 4. Alternar protección (Active ⇄ Paused)
Pausa o reanuda temporalmente la protección sin tiempo de inactividad de red, sin reiniciar el router y sin cortes de conexión:

<p align="center">
  <img src="docs/images/toggle-feature.png" alt="Función Toggle de HomeShield" width="100%" />
</p>

```bash
# Alternar estado en un solo comando
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- toggle --ip 192.168.1.1
```

**Cómo funciona:**
- **Intercambio atómico en memoria:** Intercambia la tabla de hosts activa en RAM volátil (`/var/tmp`) y envía la señal `SIGHUP` a `dnsmasq`. El cambio tarda `< 100 ms` sin descartar paquetes en curso.
- **El daemon permanece vivo:** El supervisor autónomo en segundo plano y el temporizador de actualización de 24 h continúan ejecutándose sin verse afectados.
- **Verificación diagnóstica instantánea:** En estado `PAUSED`, las consultas bloqueadas se resuelven a su IP original real (`142.250.66.110`). En estado `ACTIVE`, los más de 175 000 dominios equilibrados (de más de 552 000 fuentes completas) caen inmediatamente a `0.0.0.0` y `::`.

### 5. Gestión de lista blanca y controles de ciclo de vida
Se pueden añadir dominios personalizados a la lista blanca e iniciar, pausar o verificar la protección en cualquier momento mediante la CLI en Rust o en Python:
```bash
# Ver lista blanca activa
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist list --ip 192.168.1.1
# O mediante Python: python3 homeshield.py whitelist --whitelist-action list

# Añadir un dominio
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist add custom-domain.com --ip 192.168.1.1
# O mediante Python: python3 homeshield.py whitelist --whitelist-action add --domain custom-domain.com

# Eliminar un dominio
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- whitelist remove custom-domain.com --ip 192.168.1.1
# O mediante Python: python3 homeshield.py whitelist --whitelist-action remove --domain custom-domain.com

# Controles explícitos de ciclo de vida (iniciar/reanudar, detener/pausar, comprobar)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- stop --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- start --ip 192.168.1.1
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- check --ip 192.168.1.1
```

### 6. Escudo universal de telemetría para dispositivos y Smart TV (`device` / `tv`)
Funciona en **Android TV, smartphones/tabletas (Xiaomi, Samsung, Huawei, OPPO, Vivo), cámaras IP y concentradores inteligentes (Smart Hubs)** — sin necesidad de instalar aplicaciones:
```bash
# 1. Descubrir televisores, teléfonos, cámaras y dispositivos IoT desde el DHCP/ARP del router (sondeo en paralelo)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device discover --ip 192.168.1.1
# O alias heredado: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- tv discover --ip 192.168.1.1

# 2. Analizar bloatware instalado y paquetes de telemetría OEM en el dispositivo objetivo
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device analyze --target 192.168.1.50

# 3. Simular la limpieza sin modificar nada (Dry Run)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50 --dry-run

# 4. Realizar limpieza segura (crea instantánea JSON y script de reversión independiente)
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device clean --target 192.168.1.50

# 5. Restaurar el estado original en cualquier momento
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
# O mediante Python: python3 homeshield.py device --tv-action restore --tv-ip 192.168.1.50
```

---

## 🌐 Fuentes de inteligencia de amenazas y ciclo de actualización

HomeShield selecciona y sincroniza **29 fuentes activas y verificadas de inteligencia de amenazas**, cubriendo anuncios generales, estafas en Tailandia/Sudeste Asiático, trampas de apuestas y telemetría OEM nativa en Smart TVs, smartphones, cámaras IoT, altavoces inteligentes y PCs Windows/macOS. Todas las listas se compilan diariamente en GitHub Actions en una tabla unificada de sumidero DNS de doble pila (`hosts.txt`) y se publican en la CDN de GitHub Pages.

### 🛡️ Taxonomía de fuentes verificadas (29 feeds en vivo)

| Categoría / Capa | Fuente original y proveedor | Amenazas bloqueadas objetivo | Frecuencia de actualización |
| :--- | :--- | :--- | :---: |
| **Antianuncios y rastreadores globales** | • [HaGeZi Multi NORMAL](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Ultimate](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Popup Ads](https://github.com/hagezi/dns-blocklists) | Redes publicitarias entre sitios, pop-unders, balizas de telemetría, rastreadores agresivos | Diaria |
| **Estafas financieras y phishing** | • [HaGeZi Fake Domains](https://github.com/hagezi/dns-blocklists)<br/>• [HaGeZi Threat Intelligence Feeds (TIF Mini)](https://github.com/hagezi/dns-blocklists)<br/>• [StevenBlack Fake News & Gambling](https://github.com/StevenBlack/hosts) | Portales bancarios de phishing, APKs de préstamos públicos falsos, dominios de typosquatting, robo de credenciales | Diaria |
| **Regional de Tailandia y Sudeste Asiático** | • [hostsVN (SEA Ads & Gambling)](https://github.com/bigdargon/hostsVN)<br/>• [Thai Adblock List (PhyschicWinter9)](https://github.com/PhyschicWinter9/thai-adblock-list)<br/>• [AdBlock Thai Filters (Ads & NextDNS/ABP)](https://github.com/Faelayis/AdBlock-Thai-Filters) | Ventanas emergentes engañosas de Tailandia y SEA, portales locales de apuestas ilegales, rastreadores de estafas regionales | Diaria |
| **Apuestas y contenido para adultos** | • [HaGeZi Gambling Medium](https://github.com/hagezi/dns-blocklists)<br/>• StevenBlack Gambling Alternates | Casinos ilegales en línea, redirecciones a tragamonedas de apuestas, anuncios de juegos predatorios engañosos | Diaria |
| **IoT universal, Smart TV y OEM móviles** | • HaGeZi Native Samsung, LG webOS y Roku<br/>• HaGeZi Native Xiaomi, Huawei, OPPO/Realme y Vivo<br/>• HaGeZi Native Amazon (Echo/FireTV) y Apple<br/>• HaGeZi Native TikTok Telemetry | Análisis de voz/visualización de Smart TV, telemetría OEM de smartphones, balizas de Alexa/HomePod e IoT | Semanal / Diaria |
| **Telemetría de Windows y escritorio** | • [HaGeZi Native Windows & Office](https://github.com/hagezi/dns-blocklists)<br/>• [WindowsSpyBlocker (crazy-max)](https://github.com/crazy-max/WindowsSpyBlocker) | Cargas de diagnóstico de Windows 10/11, balizas de telemetría de Microsoft Office y Edge | Semanal / Diaria |
| **Paridad con la suite de pruebas Adblock** | • [TurtleCute d3host.txt](https://github.com/Turtlecute33/adblocktest)<br/>• TurtleCute d3host.adblock | Sincronización continua con la suite independiente de 130 endpoints de TurtleCute | Semanal |
| **Shadowrocket y streaming** | • [Johnshall Shadowrocket Ad Rules](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)<br/>• [h2y Shadowrocket Top 500 Banlist](https://github.com/h2y/Shadowrocket-ADBlock-Rules)<br/>• [Froggeric NoYouTubeAdsDNS](https://github.com/froggeric/DNS-blocklists) | Servidores de anuncios en streaming, redes publicitarias asiáticas, telemetría intersticial móvil | Semanal |
| **Defensa anti-evasión y fugas DoH** | • HaGeZi DoH / VPN / Proxy Bypass<br/>• Inyecciones Canary de HomeShield (`use-application-dns.net`, `mask.icloud.com`) | Evasiones de DNS cifrado no autorizadas, activadores DoH de Firefox, fugas de Apple Private Relay | Diaria |

### 🔄 Cómo funcionan las actualizaciones y patrones de diseño de rendimiento

HomeShield ofrece actualizaciones diarias sin tiempo de inactividad, con RAM mínima (`408 kB`) y cero desgaste innecesario de Flash mediante patrones limpios de diseño de sistemas:

```mermaid
graph TD
    %% Automatización en la Nube Nivel 0
    subgraph Tier0["☁️ Automatización en la Nube Nivel 0 — Diario a las 23:00 UTC / 06:00 ICT Bangkok"]
        GH["🤖 GitHub Actions"]
        Pull["📥 Extraer 29 feeds\nJoinSet Concurrent"]
        Dedup["🔄 Deduplicar 552k+\n→ 175k equilibrado (60/25/5/5/5)"]
        CDN["🚀 Publicación CDN\nhosts.txt en GitHub Pages"]
        GH --> Pull --> Dedup --> CDN
    end

    %% Descarga HTTP diaria
    CDN -.->|"⬇️ Descarga HTTP diaria (86400s)"| Supervisor

    %% Supervisor de puerta de enlace de banda ancha
    subgraph Supervisor["⚙️ Supervisor de puerta de enlace — Daemon Rust (Optimizado con patrones de diseño)"]
        Step1["🏗️ Paso 1: Builder + Flyweight\nPreasignar HashSet 300k+ y Arc-Whitelist — 0 clones"]
        Step2["🔐 Paso 2: Integridad y FNV-1a\nComprobación delta en búfer de flujo 128 KB → Cero escritura Flash"]
        Step3["📊 Paso 3: Cache-Aside y Pool\nArchivo lateral domain_count O(1) + búferes String reutilizados"]
        Step4["⚡ Paso 4: Intercambio atómico en memoria\nSIGHUP a dnsmasq — < 100 ms, cero paquetes perdidos"]
        Step1 --> Step2 --> Step3 --> Step4
    end

    %% Estilos
    classDef tier0 fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1
    classDef supervisor fill:#fff8e1,stroke:#f57f17,stroke-width:2px,color:#e65100
    classDef step fill:#f5f5f5,stroke:#616161,stroke-width:1px,stroke-dasharray: 5 5,color:#212121

    class Tier0 tier0
    class Supervisor supervisor
    class Step1,Step2,Step3,Step4 step
```

**El diagrama del ciclo de actualización también está disponible como archivo independiente:** [`docs/update-lifecycle.mermaid`](docs/update-lifecycle.mermaid)

---

### Diagrama de secuencia de reversión

```mermaid
sequenceDiagram
    participant User as Administrador
    participant CLI as homeshield.py / CLI
    participant Router as Router de puerta de enlace
    participant TV as Smart TV / Dispositivo

    %% Nivel 1
    User->>CLI: python3 homeshield.py toggle --ip 192.168.1.1
    CLI->>Router: Intercambio atómico /var/tmp/hosts ← /var/tmp/hosts.base
    CLI->>Router: SIGHUP dnsmasq
    Router-->>User: PAUSED (< 100 ms)

    %% Nivel 2
    User->>CLI: python3 homeshield.py deploy --engine shell
    CLI->>Router: kill homeshield-daemon
    CLI->>Router: Iniciar bucle adblock.sh + watchdog.sh
    Router-->>User: Motor Shell activo (< 5 s)

    %% Nivel 3 (CLI)
    User->>CLI: python3 homeshield.py uninstall
    CLI->>Router: Terminar procesos, vaciar iptables, restaurar hosts
    CLI->>Router: rm -rf /userconfig/homeshield-*
    Router-->>User: Estado de fábrica (< 30 s)

    %% Nivel 3 (Telnet manual)
    User->>Router: telnet 192.168.1.1
    User->>Router: killall + iptables -D + restaurar hosts + rm -rf
    Router-->>User: Estado de fábrica

    %% Nivel 4
    User->>CLI: cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- device restore --target 192.168.1.50
    CLI->>TV: ADB: pm enable packages...
    TV-->>User: Todos los paquetes restaurados (< 10 s)
```

### Diagrama de secuencia de actualización

```mermaid
sequenceDiagram
    participant GH as GitHub Actions
    participant CDN as CDN Nivel 0 (GitHub Pages)
    participant Daemon as Daemon Rust (Router)
    participant DNS as dnsmasq

    GH->>GH: Extraer 29 feeds simultáneamente (JoinSet)
    GH->>GH: Deduplicar 552k+ → 175k equilibrado (60/25/5/5/5)
    GH->>GH: Aplicar lista blanca
    GH->>CDN: Publicar hosts.txt en GitHub Pages

    Daemon->>CDN: HTTP GET diario (intervalo 86400s)
    CDN-->>Daemon: hosts.txt + ETag/Last-Modified

    alt Contenido sin cambios (coincidencia FNV-1a)
        Daemon->>Daemon: Omitir escritura en Flash y recarga de dnsmasq
    else Contenido modificado
        Daemon->>Daemon: Builder + Flyweight (preasignar HashSet)
        Daemon->>Daemon: Comprobación de integridad + delta en flujo FNV-1a
        Daemon->>Daemon: Cache-Aside + Pool (archivo lateral O(1))
        Daemon->>Daemon: Intercambio atómico en memoria hacia /var/tmp/hosts
        Daemon->>DNS: SIGHUP (recarga < 100 ms, cero paquetes perdidos)
    end
```

#### Cómo activar una actualización manualmente:
```bash
# Mediante CLI en Rust:
cargo run --release --manifest-path rust/Cargo.toml -p homeshield-cli -- update --ip 192.168.1.1

# Mediante CLI en Python:
python3 homeshield.py update --ip 192.168.1.1
```

---

## 🔒 Seguro por diseño

HomeShield sigue estrictos principios de seguridad para sistemas embebidos con el fin de garantizar cero interrupciones en tu conexión de banda ancha a Internet:

| Mecanismo de seguridad | Detalles de implementación |
| :--- | :--- |
| **Respaldo Fail-Closed** | Si la lista de bloqueo compilada está dañada, HomeShield mantiene intactas las reglas existentes y vuelve a intentarlo de forma segura en el siguiente ciclo. |
| **Ejecución RAM-First** | Las pruebas binarias, descargas y filtrado se realizan exclusivamente en memoria volátil (`/var/tmp`). La memoria Flash ROM (`/userconfig/`) solo se toca tras verificar la integridad. |
| **Protección contra desincronización NTP** | Si el router se reinicia antes de sincronizar la hora NTP (el reloj vuelve a 1970), las actualizaciones se posponen hasta la sincronización del reloj para evitar oscilaciones de marcas de tiempo. |
| **Escudo de TV sin intervención** | Los decodificadores de operadores y dispositivos de transmisión multimedia se detectan y preservan automáticamente para evitar interrumpir emisiones de TV en vivo o suscripciones OTT. |

### 🔄 Estrategia de reversión a prueba de fallos multinivel
Cada despliegue y cambio de configuración está respaldado por una jerarquía automatizada de recuperación en 4 niveles:

| Nivel de reversión | Desencadenante de recuperación | Comando / Acción | Tiempo de recuperación |
| :---: | :--- | :--- | :---: |
| **Nivel 1** | Bloqueo por falso positivo o visualización de stream con anuncios | `python3 homeshield.py toggle` | **< 100 ms** |
| **Nivel 2** | Pánico de arquitectura o binario | `python3 homeshield.py deploy --engine shell` | **< 5 s** |
| **Nivel 3** | Mantenimiento del router / desinstalación completa | `python3 homeshield.py uninstall` | **< 30 s** |
| **Nivel 4** | Restauración de limpieza de Smart TV | `python3 homeshield.py tv --tv-action restore --tv-ip <tv_ip>` | **< 10 s** |

📖 *Para consultar manuales completos de respuesta a incidentes y procedimientos manuales de emergencia, lee el [Manual de Operaciones y Plan de Reversión](docs/PLAYBOOK.md).*

---

## 📡 Hardware e infraestructura de red compatibles

HomeShield es compatible con dispositivos de red embebidos en cuatro grandes categorías de hardware: **Terminales de Red Óptica (ONT / ONU)**, **Puertas de enlace comunitarias y OpenWrt**, **Routers Wi-Fi de consumo y profesionales** y **Switches gestionados de Capa 3 / Acceso**.

### 1. Terminales de Red Óptica y módems (GPON / EPON / XGS-PON)
| Fabricante y serie | Chipset y arquitectura | Entorno de ejecución | Compatibilidad | Notas de despliegue |
| :--- | :--- | :--- | :---: | :--- |
| **ZTE ZXHN F6107A** | ARMv7 Cortex-A9 Dual-Core (ZXIC) | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grado S (10/10)** | Banco de pruebas de referencia (`PON_2.0` directo en un clic; `PON_6.0` mediante `unlock-config`; detección de `PON_7.0+` `re_rand=` Protocol V3 y andamiaje de Payload Type 4/5 verificados mediante simulador sin conexión — muestra en vivo de `config.bin` `PON_7.0` pendiente, o usar `--factory-user`/`--factory-pass` / Modo Puente) |
| **ZTE ZXHN F680 / F670L** | ARMv7 Cortex-A9 Dual-Core | Embedded Linux / BusyBox / dnsmasq | 🟢 **Grado S (10/10)** | Negociación Telnet de Modo de Fábrica compatible de serie |
| **ZTE ZXHN F6600 / F6600P** | ARMv7 / ARMv8 (modo compat. 32 bits) | Wi-Fi 6 AX3000 Embedded Linux | 🟢 **Grado A (9/10)** | Puerta de enlace de alto rendimiento; daemon nativo y respaldo shell |
| **Huawei EchoLife HG8145V5 / EG8145V5** | HiSilicon SD5115 ARMv7-A | Huawei V5 Embedded Linux | 🟡 **Grado B+ (8/10)** | Requiere desbloqueo de Telnet mediante utilidad de mantenimiento ONT |
| **FiberHome HG6821M / HG6245D** | ARMv7 / MIPS32 | BusyBox / dnsmasq | 🟢 **Grado A- (8,5/10)** | Compatible mediante motor universal de respaldo en shell POSIX |
| **Nokia / Alcatel-Lucent G-240W-C / G-2425G-A** | Broadcom ARMv7-A / MIPS | Broadcom Linux Gateway | 🟡 **Grado B (7,5/10)** | Shell ONT de Broadcom; compatible mediante motor POSIX |

### 2. Puertas de enlace embebidas OpenWrt y comunitarias
| Plataforma de hardware | Chipset y arquitectura | Firmware / SO | Compatibilidad | Notas de despliegue |
| :--- | :--- | :--- | :---: | :--- |
| **GL.iNet GL-MT3000 (Beryl AX) / GL-AXT1800** | MediaTek MT7981 / Qualcomm IPQ6000 | OpenWrt 21.02 / 23.05 | 🟢 **Grado S+ (10/10)** | Binario Rust musl nativo, gestor de paquetes opkg, acceso SSH root completo |
| **FriendlyElec NanoPi R2S / R4S / R5S / R6S** | Rockchip RK3328 / RK3399 / RK3568 | OpenWrt / FriendlyWrt / DietPi | 🟢 **Grado S+ (10/10)** | Puerta de enlace multigigabit de doble/triple puerto; sumidero DNS ultrarrápido |
| **Placas router Raspberry Pi 3B / 4B / CM4** | Broadcom BCM2837 / BCM2711 | OpenWrt / Debian ARM | 🟢 **Grado S+ (10/10)** | Soporte nativo completo; gestiona millones de consultas sin carga |

### 3. Routers Wi-Fi de consumo y prosumidores
| Fabricante y serie de modelos | Arquitectura | Firmware / SO | Compatibilidad | Notas de despliegue |
| :--- | :--- | :--- | :---: | :--- |
| **ASUS RT-AX88U / RT-AX86U / RT-AC86U** | Broadcom BCM4906 / BCM4908 (ARMv8/v7) | Asuswrt-Merlin | 🟢 **Grado S+ (10/10)** | Integración nativa con `dnsmasq.postconf`, persistencia en partición JFFS |
| **Ubiquiti EdgeRouter X (ER-X) / ER-4** | MediaTek MT7621 / Cavium Octeon | EdgeOS (basado en Debian) | 🟢 **Grado A (9/10)** | Motor universal en shell POSIX; redirección NAT con iptables |
| **MikroTik hEX / hAP ac² / hAP ax² / RB5009** | ARM32 / ARM64 / MMIPS | RouterOS v7.x / Container | 🟢 **Grado A- (8,5/10)** | Se ejecuta mediante el paquete Container de RouterOS o redirección DNS de Capa 3 |
| **Linksys WRT3200ACM / Netgear R7000 / R7800** | Marvell Armada 385 / Broadcom / Qualcomm | OpenWrt / DD-WRT | 🟢 **Grado S (10/10)** | Núcleos ARMv7 Broadcom/Marvell; ejecución nativa |

### 4. Switches gestionados de Capa 3 y de acceso (Empresarial / Multi-VLAN)
HomeShield se integra de forma fluida en entornos de switches gestionados mediante tres topologías estándar de despliegue de red:

| Serie de switches | Funciones compatibles | Método de integración | Topología de despliegue |
| :--- | :--- | :--- | :--- |
| **Cisco Catalyst 3560 / 3750 / 3850 / 9200** | Enrutamiento L3, ACL de puerto, PBR | **Policy-Based Routing (PBR)** | Redirige todo el tráfico UDP/TCP `port 53` entre VLAN directamente a la IP de la puerta de enlace HomeShield |
| **Aruba CX 6100 / 6200 / 2930F** | DHCP Snooping, Opción 6, ACLs | **DHCP Opción 6 y ruta L3** | El switch distribuye la IP de HomeShield como servidor DNS primario en todas las VLAN de acceso |
| **MikroTik CRS3xx / Cloud Router Switch** | Descarga por hardware L3 de RouterOS | **Redirección HW L3 / Bridge NAT** | Redirección DNS descargada por hardware a velocidad de línea en puertos de switch de 10G/1G |
| **Switches Edgecore / Ubiquiti UniFi Pro** | VLAN 802.1Q, DHCP Relay | **DHCP Relay / Opción 6** | Aísla VLANs de IoT, invitados y oficina con bloqueo centralizado de anuncios y telemetría por DNS |

---

## 💻 Desarrolladores y contribuciones

¡Agradecemos las contribuciones de la comunidad, filtros adicionales para televisores OEM y adaptaciones a nuevo hardware!

### Desarrollo local y verificación
```bash
# 1. Ejecutar las suites completas de pruebas en Python y Rust + comprobaciones de sintaxis/lint de shell POSIX
python3 -m pytest tests/ -v
cargo test --manifest-path rust/Cargo.toml --workspace
sh -n scripts/adblock.sh && sh -n scripts/watchdog.sh && shellcheck -s sh scripts/adblock.sh scripts/watchdog.sh

# 2. Formateo estricto de Rust y análisis estático (0 advertencias de clippy)
cd rust && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings

# 3. Compilación cruzada opcional para ARMv7 (requiere Docker, o Zig + cargo-zigbuild)
bash rust/build-armv7.sh
```

Para conocer los comandos de prueba equivalentes a CI y los detalles del flujo de trabajo ARMv7, revisa nuestra [Guía de contribución](CONTRIBUTING.md) y nuestra [Política de seguridad](SECURITY.md) antes de enviar pull requests.

---

## 📜 Privacidad y seguridad

- **100 % privado:** HomeShield opera estrictamente en tu red LAN. Nunca se registran ni se transmiten fuera del router consultas DNS, telemetría de dispositivos ni historial de navegación.
- **Cero backends en la nube:** La compilación en la nube se ejecuta de forma pública y transparente mediante GitHub Actions.
- Para obtener todos los detalles, consulta [PRIVACY.md](PRIVACY.md) y [SECURITY.md](SECURITY.md).

---

## ⚖️ Créditos y licencia

- Fuentes de amenazas y listas de bloqueo de anuncios impulsadas por [HaGeZi Multi Blocklists](https://github.com/hagezi/dns-blocklists) y [StevenBlack Hosts](https://github.com/StevenBlack/hosts).
- Análisis de paquetes de Smart TV inspirado en [CleanYourTV](https://github.com/udhaykumarbala/cleanyourtv-app) de Udhay Kumar Bala.
- Licenciado bajo la [Licencia MIT](LICENSE).

## 🧪 Estado del sitio Adblock TurtleCute

- El **dominio raíz (apex)** `https://adblock.turtlecute.org/` resuelve correctamente (HTTP 200) mediante GitHub Pages.
- El **subdominio WWW** `https://www.adblock.turtlecute.org/` no tiene registro DNS, lo que produce `ERR_NAME_NOT_RESOLVED`.
- Los hallazgos están documentados en las notas de investigación anteriores.

Esta sección documenta la accesibilidad actual de la suite de pruebas TurtleCute utilizada en los pasos de verificación.
