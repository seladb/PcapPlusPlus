> ⚠️ **Nota:** Esta traducción se mantiene y sincroniza con la ayuda de AI y puede diferir de la versión más reciente en inglés. Si encuentra algún error, abra un issue en GitHub o envíe un PR.

<div align="center">

[![Logotipo de PcapPlusPlus](https://pcapplusplus.github.io/img/logo/logo_color.png)](https://pcapplusplus.github.io)

[![Estado del flujo de trabajo de GitHub](https://img.shields.io/github/actions/workflow/status/seladb/PcapPlusPlus/build_and_test.yml?branch=master&label=Actions&logo=github&style=flat)](https://github.com/seladb/PcapPlusPlus/actions?query=workflow%3A%22Build+and+test%22)
[![Estado del flujo de trabajo de GitHub](https://img.shields.io/github/actions/workflow/status/seladb/PcapPlusPlus/codeql.yml?branch=master&label=CodeQL&logo=github&style=flat)](https://github.com/seladb/PcapPlusPlus/actions?query=workflow%3A%22CodeQL%22)
[![Codecov](https://img.shields.io/codecov/c/github/seladb/PcapPlusPlus?logo=codecov&logoColor=white)](https://app.codecov.io/github/seladb/PcapPlusPlus)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/seladb/PcapPlusPlus/badge)](https://scorecard.dev/viewer/?uri=github.com/seladb/PcapPlusPlus)
[![Colaboradores de GitHub](https://img.shields.io/github/contributors/seladb/PcapPlusPlus?style=flat&label=Contributors&logo=github)](https://github.com/seladb/PcapPlusPlus/graphs/contributors)

[![Seguir en X](https://img.shields.io/badge/follow-%40seladb-1DA1F2?logo=x&style=social)](https://x.com/intent/follow?screen_name=seladb)
[![Estrellas del repositorio de GitHub](https://img.shields.io/github/stars/seladb/PcapPlusPlus?style=social)]()

</div>

[PcapPlusPlus](https://pcapplusplus.github.io/) es una biblioteca C++ multiplataforma para capturar, analizar y construir paquetes de red. Está diseñada para ser eficiente, potente y fácil de usar.

PcapPlusPlus permite decodificar y crear paquetes para una gran variedad de protocolos de red. También proporciona wrappers de C++ fáciles de usar para los motores de procesamiento de paquetes más populares, como [libpcap](https://www.tcpdump.org/), [WinPcap](https://www.winpcap.org/), [Npcap](https://nmap.org/npcap/), [DPDK](https://www.dpdk.org/), [eBPF AF_XDP](https://www.kernel.org/doc/html/next/networking/af_xdp.html), [WinDivert](https://reqrypt.org/windivert.html) y [PF_RING](https://www.ntop.org/products/packet-capture/pf_ring/).

Traducciones: [English](../README.md) · [正體中文](./README-zh-tw.md) · [한국어](./README-kor.md) · [日本語](./README-ja.md) · [Русский](./README-rus.md) · Español

## Tabla de contenidos

- [Tabla de contenidos](#tabla-de-contenidos)
- [Descarga](#descarga)
  - [Página de versiones de GitHub](#página-de-versiones-de-github)
  - [Homebrew](#homebrew)
  - [Vcpkg](#vcpkg)
  - [Conan](#conan)
  - [Compilar desde el código fuente](#compilar-desde-el-código-fuente)
  - [Verifique sus paquetes](#verifique-sus-paquetes)
- [Descripción general de las funcionalidades](#descripción-general-de-las-funcionalidades)
- [Primeros pasos](#primeros-pasos)
- [Documentación de la API](#documentación-de-la-api)
- [Soporte multiplataforma](#soporte-multiplataforma)
- [Protocolos de red compatibles](#protocolos-de-red-compatibles)
  - [Capa de enlace de datos (L2)](#capa-de-enlace-de-datos-l2)
  - [Capa de red (L3)](#capa-de-red-l3)
  - [Capa de transporte (L4)](#capa-de-transporte-l4)
  - [Capa de sesión (L5)](#capa-de-sesión-l5)
  - [Capa de presentación (L6)](#capa-de-presentación-l6)
  - [Capa de aplicación (L7)](#capa-de-aplicación-l7)
- [Soporte para DPDK y PF_RING](#soporte-para-dpdk-y-pf_ring)
- [Pruebas de rendimiento](#pruebas-de-rendimiento)
- [Proporcionar comentarios](#proporcionar-comentarios)
- [Contribuir](#contribuir)
- [Licencia](#licencia)

## Descarga

Puede elegir entre descargar desde la página de versiones de GitHub, usar un gestor de paquetes o compilar PcapPlusPlus usted mismo. Para más detalles, visite la página de [Descarga](https://pcapplusplus.github.io/docs/install) en el sitio web de PcapPlusPlus.

[![Todas las versiones de GitHub](https://img.shields.io/github/downloads/seladb/PcapPlusPlus/total?style=flat&label=Downloads&logo=github)](https://tooomm.github.io/github-release-stats/?username=seladb&repository=PcapPlusPlus)

### Página de versiones de GitHub

<https://github.com/seladb/PcapPlusPlus/releases/latest>

### Homebrew

```shell
brew install pcapplusplus
```

Fórmula de Homebrew: <https://formulae.brew.sh/formula/pcapplusplus>

### Vcpkg

Windows:

```text
.\vcpkg install pcapplusplus
```

MacOS/Linux:

```text
vcpkg install pcapplusplus
```

Puerto de Vcpkg: <https://github.com/microsoft/vcpkg/tree/master/ports/pcapplusplus>

### Conan

```text
conan install "pcapplusplus/[>0]@" -u
```

El paquete en ConanCenter: <https://conan.io/center/pcapplusplus>

### Compilar desde el código fuente

Clone el repositorio de git:

```shell
git clone https://github.com/seladb/PcapPlusPlus.git
```

Siga las instrucciones de compilación según su plataforma en la página [Compilar desde el código fuente](https://pcapplusplus.github.io/docs/install#build-from-source) en el sitio web de PcapPlusPlus.

### Verifique sus paquetes

Las versiones de PcapPlusPlus posteriores a la v23.09 están firmadas con la atestación de GitHub. Todas las atestaciones se pueden encontrar [aquí](https://github.com/seladb/PcapPlusPlus/attestations). Puede verificar la atestación de estos paquetes con GitHub CLI. Para verificar paquetes, puede seguir las instrucciones más recientes de [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify). Para instrucciones sencillas, puede usar el siguiente comando:

```shell
gh attestation verify <path-to-package-file> --repository seladb/PcapPlusPlus
```

y debería ver la siguiente salida en su terminal:

```shell
✓ Verification succeeded!
```

## Descripción general de las funcionalidades

- __Captura de paquetes__ a través de un wrapper de C++ fácil de usar para motores de captura de paquetes populares como [libpcap](https://www.tcpdump.org/), [WinPcap](https://www.winpcap.org/), [Npcap](https://nmap.org/npcap/), [Intel DPDK](https://www.dpdk.org/), [eBPF AF_XDP](https://www.kernel.org/doc/html/next/networking/af_xdp.html), [WinDivert](https://reqrypt.org/windivert.html), [PF_RING de ntop](https://www.ntop.org/products/packet-capture/pf_ring/) y [sockets raw](https://en.wikipedia.org/wiki/Network_socket#Raw_socket) [[Más información](https://pcapplusplus.github.io/docs/features#packet-capture)]
- __Análisis y construcción de paquetes__ que incluye un análisis detallado de protocolos y capas, generación de paquetes y edición de paquetes para una gran variedad de [protocolos de red](https://pcapplusplus.github.io/docs/features#supported-network-protocols) [[Más información](https://pcapplusplus.github.io/docs/features#packet-parsing-and-crafting)]
- __Lectura y escritura de paquetes desde/hacia archivos__ en formatos __PCAP__ y __PCAPNG__ [[Más información](https://pcapplusplus.github.io/docs/features#read-and-write-packets-fromto-files)]
- __Procesamiento de paquetes a velocidad de línea__ a través de un wrapper de C++ eficiente y fácil de usar para [DPDK](https://www.dpdk.org/), [eBPF AF_XDP](https://www.kernel.org/doc/html/next/networking/af_xdp.html) y [PF_RING](https://www.ntop.org/products/packet-capture/pf_ring/) [[Más información](https://pcapplusplus.github.io/docs/features#dpdk-support)]
- __Soporte multiplataforma__ - PcapPlusPlus es totalmente compatible con Linux, MacOS, Windows, Android y FreeBSD
- __Reensamblado de paquetes__ - implementación única de __reensamblado de TCP__ que incluye retransmisiones TCP, paquetes TCP fuera de orden y datos TCP faltantes, y __fragmentación y desfragmentación de IP__ para crear y reensamblar fragmentos IPv4 e IPv6 [[Más información](https://pcapplusplus.github.io/docs/features#packet-reassembly)]
- __Filtrado de paquetes__ que hace que los filtros BPF de libpcap sean mucho más fáciles de usar [[Más información](https://pcapplusplus.github.io/docs/features#packet-filtering)]
- __Huella digital TLS__ - una implementación en C++ de la huella digital TLS [JA3 y JA3S](https://github.com/salesforce/ja3) [[Más información](https://pcapplusplus.github.io/docs/features#tls-fingerprinting)]

## Primeros pasos

Escribir aplicaciones con PcapPlusPlus es muy fácil e intuitivo. Aquí hay una aplicación simple que muestra cómo leer un paquete de un archivo PCAP y analizarlo:

```cpp
#include <iostream>
#include "IPv4Layer.h"
#include "Packet.h"
#include "PcapFileDevice.h"

int main(int argc, char* argv[])
{
    // abrir un archivo pcap para lectura
    pcpp::PcapFileReaderDevice reader("1_packet.pcap");
    if (!reader.open())
    {
        std::cerr << "Error al abrir el archivo pcap" << std::endl;
        return 1;
    }

    // leer el primer (y único) paquete del archivo
    pcpp::RawPacket rawPacket;
    if (!reader.getNextPacket(rawPacket))
    {
        std::cerr << "No se pudo leer el primer paquete del archivo" << std::endl;
        return 1;
    }

    // analizar el paquete sin procesar en un paquete analizado
    pcpp::Packet parsedPacket(&rawPacket);

    // verificar que el paquete sea IPv4
    if (parsedPacket.isPacketOfType(pcpp::IPv4))
    {
        // extraer las IP de origen y destino
        pcpp::IPv4Address srcIP = parsedPacket.getLayerOfType<pcpp::IPv4Layer>()->getSrcIPv4Address();
        pcpp::IPv4Address destIP = parsedPacket.getLayerOfType<pcpp::IPv4Layer>()->getDstIPv4Address();

        // imprimir las IP de origen y destino
        std::cout << "La IP de origen es '" << srcIP << "'; La IP de destino es '" << destIP << "'" << std::endl;
    }

    // cerrar el archivo
    reader.close();

    return 0;
}
```

Puede encontrar mucha más información en la página de [Primeros pasos](https://pcapplusplus.github.io/docs/quickstart) en el sitio web de PcapPlusPlus. Esta página lo guiará a través de unos sencillos pasos para tener una aplicación en funcionamiento.

## Documentación de la API

PcapPlusPlus consta de 3 bibliotecas:

1. __Packet++__ - una biblioteca para analizar, crear y editar paquetes de red
2. __Pcap++__ - una biblioteca para interceptar y enviar paquetes, proporcionar información de red y de la NIC, estadísticas, etc. En realidad, es un wrapper de C++ para motores de captura de paquetes como libpcap, WinPcap, Npcap, DPDK, AF_XDP, WinDivert y PF_RING
3. __Common++__ - una biblioteca con algunas utilidades de código comunes utilizadas tanto por Packet++ como por Pcap++

Puede encontrar una documentación extensa de la API en la [sección de documentación de la API](https://pcapplusplus.github.io/docs/api) en el sitio web de PcapPlusPlus.
Si ve que falta algún dato, por favor [contáctenos](#proporcionar-comentarios).

## Soporte multiplataforma

PcapPlusPlus es compatible actualmente con
__Windows__
<picture>
  <img src="https://github.com/PcapPlusPlus/pcapplusplus.github.io/raw/master/static/img/os-logos/logo-windows.png" alt="" width="16" height="16"/>
</picture>,
__Linux__
<picture>
  <img src="https://github.com/PcapPlusPlus/pcapplusplus.github.io/raw/master/static/img/os-logos/logo-linux.png" alt="" width="16" height="16"/>
</picture>,
__MacOS__
<picture><source media="(prefers-color-scheme: dark)" srcset="https://github.com/PcapPlusPlus/pcapplusplus.github.io/raw/master/static/img/os-logos/logo-apple-dark.png"/>
  <img src="https://github.com/PcapPlusPlus/pcapplusplus.github.io/raw/master/static/img/os-logos/logo-apple.png" alt="" width="16" height="16"/>
</picture>,
__Android__
<picture>
  <img src="https://github.com/PcapPlusPlus/pcapplusplus.github.io/raw/master/static/img/os-logos/logo-android.png" alt="" width="16" height="16"/>
</picture> y
__FreeBSD__
<picture>
  <img src="https://github.com/PcapPlusPlus/pcapplusplus.github.io/raw/master/static/img/os-logos/logo-freebsd.png" alt="" width="16" height="16"/>
</picture>.
Visite el sitio web de PcapPlusPlus para ver todas las [plataformas compatibles](https://pcapplusplus.github.io/docs/platforms) y consulte la sección de [Descarga](#descarga) para comenzar a usar PcapPlusPlus en su plataforma.

## Protocolos de red compatibles

PcapPlusPlus actualmente admite el análisis, la edición y la creación de paquetes de los siguientes protocolos:

### Capa de enlace de datos (L2)

1. Bluetooth HCI
2. Cisco HDLC
3. Ethernet II
4. GENEVE
5. IEEE 802.3 Ethernet
6. LLC (solo se admite BPDU)
7. Null/Loopback
8. Packet trailer (también conocido como footer o padding)
9. PPPoE
10. SLL (Linux cooked capture)
11. SLL2 (Linux cooked capture v2)
12. STP
13. VLAN
14. VXLAN
15. Wake on LAN (WoL)
16. NFLOG (Linux Netfilter NFLOG) - solo análisis (sin capacidad de edición)


### Capa de red (L3)

17. ARP
18. GRE
19. ICMP
20. ICMPv6
21. IGMP (se admiten IGMPv1, IGMPv2 e IGMPv3)
22. IPv4
23. IPv6
24. MPLS
25. NDP
26. Raw IP (IPv4 & IPv6)
27. VRRP (IPv4 & IPv6)
28. WireGuard

### Capa de transporte (L4)

29. COTP
30. GTP (v1 & v2)
31. IPSec AH & ESP - solo análisis (sin capacidad de edición)
32. QUIC v1 - solo análisis (sin capacidad de edición)
33. TCP
34. TPKT
35. UDP

### Capa de sesión (L5)

36. SDP
37. SIP

### Capa de presentación (L6)

38. SSL/TLS - solo análisis (sin capacidad de edición)

### Capa de aplicación (L7)

39. Decodificador y codificador ASN.1
40. BGP (v4)
41. Decodificadores de claves criptográficas
42. DHCP
43. DHCPv6
44. DNS
45. DoIP
46. FTP
47. GVCP
48. Encabezados HTTP (solicitud y respuesta)
49. LDAP
50. Modbus
51. MySQL - solo análisis (sin capacidad de edición)
52. NTP (v3, v4)
53. Decodificador y codificador PEM
54. PostgreSQL Wire Protocol (PGWire) - solo análisis (sin capacidad de edición)
55. Radius
56. S7 Communication (S7comm)
57. SMTP
58. SOME/IP
59. SSH - solo análisis (sin capacidad de edición)
60. Telnet - solo análisis (sin capacidad de edición)
61. Certificados X509 - solo análisis (sin capacidad de edición)
62. Carga útil genérica

## Soporte para DPDK y PF_RING

[The Data Plane Development Kit (DPDK)](https://www.dpdk.org/) es un conjunto de bibliotecas de plano de datos y controladores (drivers) para tarjetas de interfaz de red (NIC) para el procesamiento rápido de paquetes.

[PF_RING™](https://www.ntop.org/products/packet-capture/pf_ring/) es un nuevo tipo de socket de red que mejora drásticamente la velocidad de captura de paquetes.

Ambos frameworks proporcionan un procesamiento de paquetes muy rápido (hasta la velocidad de línea) y se utilizan en muchas aplicaciones de red, como routers, firewalls, balanceadores de carga, etc.
PcapPlusPlus proporciona una capa de abstracción en C++ sobre DPDK y PF_RING. Esta capa de abstracción ofrece una interfaz fácil de usar que elimina gran parte del código repetitivo que implica el uso de estos frameworks. Puede obtener más información visitando las páginas de soporte de [DPDK](https://pcapplusplus.github.io/docs/dpdk) y [PF_RING](https://pcapplusplus.github.io/docs/features#pf_ring-support) en el sitio web de PcapPlusPlus.

## Pruebas de rendimiento

Usamos el proyecto [packet-capture-benchmarks](https://github.com/mfontanini/packet-capture-benchmarks) de Matias Fontanini para comparar el rendimiento de PcapPlusPlus con otras bibliotecas C++ similares (como `libtins` y `libcrafter`).

Puede ver los resultados en la página de [Benchmarks](https://pcapplusplus.github.io/docs/benchmark) en el sitio web de PcapPlusPlus.

## Proporcionar comentarios

Estaremos más que encantados de recibir comentarios. No dude en contactarnos de cualquiera de las siguientes maneras:

- Abra un ticket en GitHub
- Publique un mensaje en el grupo de Google de PcapPlusPlus: <https://groups.google.com/d/forum/pcapplusplus-support>
- Haga una pregunta en Stack Overflow: <https://stackoverflow.com/questions/tagged/pcapplusplus>
- Envíe un correo electrónico a: <pcapplusplus@gmail.com>
- Síganos en X: <https://x.com/seladb>

Si le gusta este proyecto, por favor __dénos una estrella en GitHub — ¡ayuda mucho!__ :star: :star:

Visite el [sitio web de PcapPlusPlus](https://pcapplusplus.github.io/community) para obtener más información.

## Contribuir

Agradeceríamos mucho cualquier contribución a este proyecto. Si está interesado en contribuir, visite la [página de contribución](https://pcapplusplus.github.io/community#contribute) en el sitio web de PcapPlusPlus.

## Licencia

PcapPlusPlus se publica bajo la [licencia Unlicense](https://choosealicense.com/licenses/unlicense/).

[![GitHub](https://img.shields.io/github/license/seladb/PcapPlusPlus?style=flat&color=blue&logo=unlicense)](https://choosealicense.com/licenses/unlicense/)
