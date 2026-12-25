<div dir="rtl">

> ⚠️ **ملاحظة:** هذه الترجمة تُصان وتُزامَن باستخدام AI، وقد تختلف عن أحدث نسخة إنجليزية. إذا لاحظت أي خطأ فيُرجى فتح issue على GitHub أو إرسال PR.

<div align="center">

[![PcapPlusPlus Logo](https://pcapplusplus.github.io/img/logo/logo_color.png)](https://pcapplusplus.github.io)

[![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/seladb/PcapPlusPlus/build_and_test.yml?branch=master&label=Actions&logo=github&style=flat)](https://github.com/seladb/PcapPlusPlus/actions?query=workflow%3A%22Build+and+test%22)
[![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/seladb/PcapPlusPlus/codeql.yml?branch=master&label=CodeQL&logo=github&style=flat)](https://github.com/seladb/PcapPlusPlus/actions?query=workflow%3A%22CodeQL%22)
[![Codecov](https://img.shields.io/codecov/c/github/seladb/PcapPlusPlus?logo=codecov&logoColor=white)](https://app.codecov.io/github/seladb/PcapPlusPlus)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/seladb/PcapPlusPlus/badge)](https://scorecard.dev/viewer/?uri=github.com/seladb/PcapPlusPlus)
[![GitHub contributors](https://img.shields.io/github/contributors/seladb/PcapPlusPlus?style=flat&label=Contributors&logo=github)](https://github.com/seladb/PcapPlusPlus/graphs/contributors)

[![X Follow](https://img.shields.io/badge/follow-%40seladb-1DA1F2?logo=x&style=social)](https://x.com/intent/follow?screen_name=seladb)
[![GitHub Repo stars](https://img.shields.io/github/stars/seladb/PcapPlusPlus?style=social)]()

</div>

[PcapPlusPlus](https://pcapplusplus.github.io/) هي مكتبة C++‎ متعددة المنصات لالتقاط حزم الشبكة وتحليلها وتكوينها. صُمّمت لتكون فعّالة وقوية وسهلة الاستخدام.

يوفّر PcapPlusPlus إمكانات فك الترميز وتكوين الحزم لمجموعة واسعة من بروتوكولات الشبكة. كما يوفّر أغلفة C++‎ سهلة الاستخدام لأشهر محركات معالجة الحزم، مثل [libpcap](https://www.tcpdump.org/), [WinPcap](https://www.winpcap.org/), [Npcap](https://nmap.org/npcap/), [DPDK](https://www.dpdk.org/), [eBPF AF_XDP](https://www.kernel.org/doc/html/next/networking/af_xdp.html), [WinDivert](https://reqrypt.org/windivert.html) و[PF_RING](https://www.ntop.org/products/packet-capture/pf_ring/).

الترجمات: [English](../README.md) · [正體中文](./README-zh-tw.md) · [한국어](./README-kor.md) · [日本語](./README-ja.md) · [Русский](./README-rus.md) · العربية

## جدول المحتويات

- [جدول المحتويات](#جدول-المحتويات)
- [التحميل](#التحميل)
  - [صفحة إصدارات GitHub](#صفحة-إصدارات-github)
  - [Homebrew](#homebrew)
  - [Vcpkg](#vcpkg)
  - [Conan](#conan)
  - [البناء بنفسك](#البناء-بنفسك)
  - [التحقق من الحزم](#التحقق-من-الحزم)
- [نظرة عامة على الميزات](#نظرة-عامة-على-الميزات)
- [البدء السريع](#البدء-السريع)
- [توثيق API](#توثيق-api)
- [دعم المنصات المتعددة](#دعم-المنصات-المتعددة)
- [بروتوكولات الشبكة المدعومة](#بروتوكولات-الشبكة-المدعومة)
  - [طبقة ربط البيانات (L2)](#طبقة-ربط-البيانات-l2)
  - [طبقة الشبكة (L3)](#طبقة-الشبكة-l3)
  - [طبقة النقل (L4)](#طبقة-النقل-l4)
  - [طبقة الجلسة (L5)](#طبقة-الجلسة-l5)
  - [طبقة العرض (L6)](#طبقة-العرض-l6)
  - [طبقة التطبيقات (L7)](#طبقة-التطبيقات-l7)
- [دعم DPDK وPF_RING](#دعم-dpdk-وpf_ring)
- [اختبارات الأداء](#اختبارات-الأداء)
- [إرسال الملاحظات](#إرسال-الملاحظات)
- [المساهمة](#المساهمة)
- [الترخيص](#الترخيص)

## التحميل

يمكنك الاختيار بين التحميل من صفحة إصدارات GitHub، أو استخدام مدير حزم، أو بناء PcapPlusPlus بنفسك. لمزيد من التفاصيل يُرجى زيارة صفحة [التحميل](https://pcapplusplus.github.io/docs/install) في موقع PcapPlusPlus.

[![GitHub all releases](https://img.shields.io/github/downloads/seladb/PcapPlusPlus/total?style=flat&label=Downloads&logo=github)](https://tooomm.github.io/github-release-stats/?username=seladb&repository=PcapPlusPlus)

### صفحة إصدارات GitHub

<https://github.com/seladb/PcapPlusPlus/releases/latest>

### Homebrew

```shell
brew install pcapplusplus
```

صيغة Homebrew (formulae): <https://formulae.brew.sh/formula/pcapplusplus>

### Vcpkg

Windows:

```text
.\vcpkg install pcapplusplus
```

MacOS/Linux:

```text
vcpkg install pcapplusplus
```

منفذ Vcpkg (port): <https://github.com/microsoft/vcpkg/tree/master/ports/pcapplusplus>

### Conan

```text
conan install "pcapplusplus/[>0]@" -u
```

الحزمة في ConanCenter: <https://conan.io/center/pcapplusplus>

### البناء بنفسك

انسخ مستودع git:

```shell
git clone https://github.com/seladb/PcapPlusPlus.git
```

اتبع تعليمات البناء الخاصة بمنصتك في صفحة [البناء من المصدر](https://pcapplusplus.github.io/docs/install#build-from-source) في موقع PcapPlusPlus.

### التحقق من الحزم

إصدارات PcapPlusPlus الأحدث من v23.09 موقَّعة بشهادة GitHub (attestation). يمكنك العثور على جميع الشهادات [هنا](https://github.com/seladb/PcapPlusPlus/attestations). ويمكنك التحقق من شهادة هذه الحزم باستخدام GitHub CLI. وللتحقق من الحزم يمكنك اتباع أحدث التعليمات من [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify). وللحصول على تعليمات مبسّطة يمكنك استخدام الأمر التالي:

```shell
gh attestation verify <path-to-package-file> --repository seladb/PcapPlusPlus
```

ويجب أن ترى المخرجات التالية في الطرفية:

```shell
✓ Verification succeeded!
```

## نظرة عامة على الميزات

- __التقاط الحزم__ عبر غلاف C++‎ سهل الاستخدام لمحركات التقاط الحزم الشائعة مثل [libpcap](https://www.tcpdump.org/), [WinPcap](https://www.winpcap.org/), [Npcap](https://nmap.org/npcap/), [Intel DPDK](https://www.dpdk.org/), [eBPF AF_XDP](https://www.kernel.org/doc/html/next/networking/af_xdp.html), [WinDivert](https://reqrypt.org/windivert.html), و[PF_RING من ntop](https://www.ntop.org/products/packet-capture/pf_ring/) و[raw sockets](https://en.wikipedia.org/wiki/Network_socket#Raw_socket) [[اعرف المزيد](https://pcapplusplus.github.io/docs/features#packet-capture)]
- __تحليل الحزم وتكوينها__، ويشمل التحليل التفصيلي للبروتوكولات والطبقات، وتوليد الحزم وتحريرها لمجموعة واسعة من [بروتوكولات الشبكة](https://pcapplusplus.github.io/docs/features#supported-network-protocols) [[اعرف المزيد](https://pcapplusplus.github.io/docs/features#packet-parsing-and-crafting)]
- __قراءة الحزم من الملفات وكتابتها فيها__ بصيغتي __PCAP__ و__PCAPNG__ [[اعرف المزيد](https://pcapplusplus.github.io/docs/features#read-and-write-packets-fromto-files)]
- __معالجة الحزم بسرعة الخط (line rate)__ عبر غلاف C++‎ فعّال وسهل الاستخدام لـ [DPDK](https://www.dpdk.org/) و[eBPF AF_XDP](https://www.kernel.org/doc/html/next/networking/af_xdp.html) و[PF_RING](https://www.ntop.org/products/packet-capture/pf_ring/) [[اعرف المزيد](https://pcapplusplus.github.io/docs/features#dpdk-support)]
- __دعم المنصات المتعددة__ - يدعم PcapPlusPlus دعماً كاملاً أنظمة Linux وMacOS وWindows وAndroid وFreeBSD
- __إعادة تجميع الحزم__ - تنفيذ فريد لـ__TCP Reassembly__ يتعامل مع إعادة إرسال TCP والحزم غير المرتّبة والبيانات المفقودة، وكذلك __IP Fragmentation وDefragmentation__ لإنشاء شظايا IPv4 وIPv6 وإعادة تجميعها [[اعرف المزيد](https://pcapplusplus.github.io/docs/features#packet-reassembly)]
- __تصفية الحزم__ بما يجعل مرشّحات BPF في libpcap أسهل استخداماً بكثير [[اعرف المزيد](https://pcapplusplus.github.io/docs/features#packet-filtering)]
- ‏__TLS Fingerprinting__ - تنفيذ بلغة C++‎ لبصمة TLS بخوارزميتي [JA3 وJA3S](https://github.com/salesforce/ja3) [[اعرف المزيد](https://pcapplusplus.github.io/docs/features#tls-fingerprinting)]

## البدء السريع

كتابة التطبيقات باستخدام PcapPlusPlus سهلة وبديهية جداً. وهذا تطبيق بسيط يوضّح كيفية قراءة حزمة من ملف PCAP وتحليلها:

```cpp
#include <iostream>
#include "IPv4Layer.h"
#include "Packet.h"
#include "PcapFileDevice.h"

int main(int argc, char* argv[])
{
    // open a pcap file for reading
    pcpp::PcapFileReaderDevice reader("1_packet.pcap");
    if (!reader.open())
    {
        std::cerr << "Error opening the pcap file" << std::endl;
        return 1;
    }

    // read the first (and only) packet from the file
    pcpp::RawPacket rawPacket;
    if (!reader.getNextPacket(rawPacket))
    {
        std::cerr << "Couldn't read the first packet in the file" << std::endl;
        return 1;
    }

    // parse the raw packet into a parsed packet
    pcpp::Packet parsedPacket(&rawPacket);

    // verify the packet is IPv4
    if (parsedPacket.isPacketOfType(pcpp::IPv4))
    {
        // extract source and dest IPs
        pcpp::IPv4Address srcIP = parsedPacket.getLayerOfType<pcpp::IPv4Layer>()->getSrcIPv4Address();
        pcpp::IPv4Address destIP = parsedPacket.getLayerOfType<pcpp::IPv4Layer>()->getDstIPv4Address();

        // print source and dest IPs
        std::cout << "Source IP is '" << srcIP << "'; Dest IP is '" << destIP << "'" << std::endl;
    }

    // close the file
    reader.close();

    return 0;
}
```

يمكنك العثور على مزيد من المعلومات في صفحة [البدء السريع](https://pcapplusplus.github.io/docs/quickstart) في موقع PcapPlusPlus. ستأخذك هذه الصفحة عبر خطوات سهلة قليلة حتى يعمل تطبيقك.

## توثيق API

يتكوّن PcapPlusPlus من 3 مكتبات:

1. ‏__Packet++__ - مكتبة لتحليل حزم الشبكة وإنشائها وتحريرها
2. ‏__Pcap++__ - مكتبة لاعتراض الحزم وإرسالها، وتوفّر معلومات الشبكة وبطاقة الشبكة (NIC) والإحصاءات وغيرها. وهي في الحقيقة غلاف C++‎ لمحركات التقاط الحزم مثل libpcap وWinPcap وNpcap وDPDK وAF_XDP وWinDivert وPF_RING
3. ‏__Common++__ - مكتبة تضم أدوات برمجية مشتركة تستخدمها Packet++ وPcap++ معاً

يمكنك العثور على توثيق API موسّع في [قسم توثيق API](https://pcapplusplus.github.io/docs/api) في موقع PcapPlusPlus.
إذا لاحظت أي بيانات ناقصة فيُرجى [التواصل معنا](#إرسال-الملاحظات).

## دعم المنصات المتعددة

يُدعم PcapPlusPlus حالياً على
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
</picture> و
__FreeBSD__
<picture>
  <img src="https://github.com/PcapPlusPlus/pcapplusplus.github.io/raw/master/static/img/os-logos/logo-freebsd.png" alt="" width="16" height="16"/>
</picture>.
يُرجى زيارة موقع PcapPlusPlus للاطلاع على جميع [المنصات المدعومة](https://pcapplusplus.github.io/docs/platforms)، والرجوع إلى قسم [التحميل](#التحميل) لبدء استخدام PcapPlusPlus على منصتك.

## بروتوكولات الشبكة المدعومة

يدعم PcapPlusPlus حالياً تحليل الحزم وتحريرها وإنشاءها للبروتوكولات التالية:

### طبقة ربط البيانات (L2)

1. ‏Bluetooth HCI
2. ‏Cisco HDLC
3. ‏Ethernet II
4. ‏GENEVE
5. ‏IEEE 802.3 Ethernet
6. ‏LLC (يُدعم BPDU فقط)
7. ‏Null/Loopback
8. ‏Packet trailer (ويُعرف أيضاً بـ footer أو padding)
9. ‏PPPoE
10. ‏SLL (Linux cooked capture)
11. ‏SLL2 (Linux cooked capture v2)
12. ‏STP
13. ‏VLAN
14. ‏VXLAN
15. ‏Wake on LAN (WoL)
16. ‏NFLOG (Linux Netfilter NFLOG) - تحليل فقط (بدون إمكانية التحرير)


### طبقة الشبكة (L3)

17. ‏ARP
18. ‏GRE
19. ‏ICMP
20. ‏ICMPv6
21. ‏IGMP (يُدعم IGMPv1 وIGMPv2 وIGMPv3)
22. ‏IPv4
23. ‏IPv6
24. ‏MPLS
25. ‏NDP
26. ‏Raw IP (IPv4 وIPv6)
27. ‏VRRP (IPv4 وIPv6)
28. ‏WireGuard

### طبقة النقل (L4)

29. ‏COTP
30. ‏GTP (الإصداران v1 وv2)
31. ‏IPSec AH & ESP - تحليل فقط (بدون إمكانية التحرير)
32. ‏QUIC v1 - تحليل فقط (بدون إمكانية التحرير)
33. ‏TCP
34. ‏TPKT
35. ‏UDP

### طبقة الجلسة (L5)

36. ‏SDP
37. ‏SIP

### طبقة العرض (L6)

38. ‏SSL/TLS - تحليل فقط (بدون إمكانية التحرير)

### طبقة التطبيقات (L7)

39. فك وترميز ASN.1
40. ‏BGP (الإصدار v4)
41. مفكّكات المفاتيح التشفيرية
42. ‏DHCP
43. ‏DHCPv6
44. ‏DNS
45. ‏DoIP
46. ‏FTP
47. ‏GVCP
48. ترويسات HTTP (الطلب والاستجابة)
49. ‏LDAP
50. ‏Modbus
51. ‏MySQL - تحليل فقط (بدون إمكانية التحرير)
52. ‏NTP (v3, v4)
53. فك وترميز PEM
54. ‏PostgreSQL Wire Protocol (PGWire) - تحليل فقط (بدون إمكانية التحرير)
55. ‏Radius
56. ‏S7 Communication (S7comm)
57. ‏SMTP
58. ‏SOME/IP
59. ‏SSH - تحليل فقط (بدون إمكانية التحرير)
60. ‏Telnet - تحليل فقط (بدون إمكانية التحرير)
61. شهادات X509 - تحليل فقط (بدون إمكانية التحرير)
62. الحمولة العامة (Generic payload)

## دعم DPDK وPF_RING

[The Data Plane Development Kit (DPDK)](https://www.dpdk.org/) هو مجموعة من مكتبات مستوى البيانات (data plane) وتعريفات بطاقات الشبكة لمعالجة الحزم بسرعة.

[PF_RING™](https://www.ntop.org/products/packet-capture/pf_ring/) هو نوع جديد من مقابس الشبكة (network socket) يحسّن سرعة التقاط الحزم تحسيناً كبيراً.

يوفّر كلا الإطارين معالجة سريعة جداً للحزم (حتى سرعة الخط) ويُستخدمان في كثير من تطبيقات الشبكات مثل الموجّهات وجدران الحماية وموازنات الحمل وغيرها.
يوفّر PcapPlusPlus طبقة تجريد بلغة C++‎ فوق DPDK وPF_RING. وتوفّر هذه الطبقة واجهة سهلة الاستخدام تزيل كثيراً من الشيفرة المتكررة اللازمة لاستخدام هذين الإطارين. ويمكنك معرفة المزيد بزيارة صفحتي دعم [DPDK](https://pcapplusplus.github.io/docs/dpdk) و[PF_RING](https://pcapplusplus.github.io/docs/features#pf_ring-support) في موقع PcapPlusPlus.

## اختبارات الأداء

استخدمنا مشروع [packet-capture-benchmarks](https://github.com/mfontanini/packet-capture-benchmarks) لـ Matias Fontanini لمقارنة أداء PcapPlusPlus بمكتبات C++‎ مشابهة أخرى (مثل `libtins` و`libcrafter`).

يمكنك الاطلاع على النتائج في صفحة [اختبارات الأداء](https://pcapplusplus.github.io/docs/benchmark) في موقع PcapPlusPlus.

## إرسال الملاحظات

يسعدنا جداً أن نتلقى ملاحظاتكم، فلا تترددوا في التواصل معنا بأي من الطرق التالية:

- افتح تذكرة (issue) على GitHub
- انشر رسالة في مجموعة PcapPlusPlus على Google: <https://groups.google.com/d/forum/pcapplusplus-support>
- اطرح سؤالاً على Stack Overflow: <https://stackoverflow.com/questions/tagged/pcapplusplus>
- أرسل بريداً إلكترونياً إلى: <pcapplusplus@gmail.com>
- تابعنا على X: <https://x.com/seladb>

إذا أعجبك هذا المشروع فيُرجى __منحنا نجمة على GitHub — فهذا يساعدنا!__ :star: :star:

يُرجى زيارة [موقع PcapPlusPlus](https://pcapplusplus.github.io/community) لمعرفة المزيد.

## المساهمة

نُقدّر كثيراً أي مساهمة في هذا المشروع. إذا كنت مهتماً بالمساهمة فيُرجى زيارة [صفحة المساهمة](https://pcapplusplus.github.io/community#contribute) في موقع PcapPlusPlus.

## الترخيص

PcapPlusPlus مُصدَر بموجب [رخصة Unlicense](https://choosealicense.com/licenses/unlicense/).

[![GitHub](https://img.shields.io/github/license/seladb/PcapPlusPlus?style=flat&color=blue&logo=unlicense)](https://choosealicense.com/licenses/unlicense/)

</div>
