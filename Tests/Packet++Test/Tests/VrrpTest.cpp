#define LOG_MODULE PacketLogModuleVrrpLayer

#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "Logger.h"
#include "Packet.h"
#include "EthLayer.h"
#include "VrrpLayer.h"
#include "IPv4Layer.h"
#include "IPv6Layer.h"
#include "PayloadLayer.h"
#include "SystemUtils.h"

using pcpp_tests::utils::createPacketFromHexResource;

PTF_TEST_CASE(VrrpParsingTest)
{
	timeval time = {};
	gettimeofday(&time, nullptr);

	PTF_ASSERT_EQUAL(pcpp::VrrpLayer::getVersionFromData(nullptr, 0), pcpp::UnknownProtocol);
	uint8_t fakeBuffer[10] = { 0xb4, 0xaf, 0x98, 0x1a, 0xb4, 0xaf, 0x98, 0x1a, 0x98, 0x1a };
	PTF_ASSERT_EQUAL(pcpp::VrrpLayer::getVersionFromData(fakeBuffer, 10), pcpp::UnknownProtocol);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/VRRP-V2.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/VRRP-V3-IPv4.dat");
	auto rawPacket3 = createPacketFromHexResource("PacketExamples/VRRP-V3-IPv6.dat");

	pcpp::Packet vrrpv2Packet(rawPacket1.get());
	pcpp::Packet vrrpv3IPv4Packet(rawPacket2.get());
	pcpp::Packet vrrpv3IPv6Packet(rawPacket3.get());

	PTF_ASSERT_TRUE(vrrpv2Packet.isPacketOfType(pcpp::VRRP))
	PTF_ASSERT_TRUE(vrrpv2Packet.isPacketOfType(pcpp::VRRPv2))
	PTF_ASSERT_FALSE(vrrpv2Packet.isPacketOfType(pcpp::VRRPv3))
	auto vrrpV2Layer = vrrpv2Packet.getLayerOfType<pcpp::VrrpV2Layer>();
	PTF_ASSERT_EQUAL(vrrpV2Layer->getType(), pcpp::VrrpLayer::VrrpType::VrrpType_Advertisement, enum)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getVersion(), 2)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getVirtualRouterID(), 1)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getPriority(), 100);
	PTF_ASSERT_EQUAL(vrrpV2Layer->getPriorityAsEnum(), pcpp::VrrpLayer::VrrpPriority::Default, enum)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getAddressType(), pcpp::IPAddress::IPv4AddressType, enum)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getAuthType(), 0)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getAuthTypeAsEnum(), pcpp::VrrpV2Layer::VrrpAuthType::NoAuthentication, enumclass)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getAdvInt(), 1)
	PTF_ASSERT_EQUAL(vrrpV2Layer->getChecksum(), 0x38fa)
	PTF_ASSERT_TRUE(vrrpV2Layer->isChecksumCorrect())
	PTF_ASSERT_EQUAL(vrrpV2Layer->toString(), "VRRP v2 Layer, virtual router ID: 1, IP address count: 3")
	PTF_ASSERT_EQUAL(vrrpV2Layer->getIPAddressesCount(), 3)
	auto ipAddressVec = vrrpV2Layer->getIPAddresses();
	std::vector<pcpp::IPAddress> expectedIpAddressVec = { pcpp::IPAddress("192.168.0.1"),
		                                                  pcpp::IPAddress("192.168.0.2"),
		                                                  pcpp::IPAddress("192.168.0.3") };
	PTF_ASSERT_TRUE(ipAddressVec == expectedIpAddressVec)
	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		vrrpV2Layer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"VRRPv2","protocolId":49,"length":20,"type":"Advertisement","virtualRouterID":1,"priority":"Default","priorityValue":100,"checksum":"0x38fa","advInt":1,"authType":"NoAuthentication","ipAddresses":["192.168.0.1","192.168.0.2","192.168.0.3"]})");
	}

	PTF_ASSERT_TRUE(vrrpv3IPv4Packet.isPacketOfType(pcpp::VRRP))
	PTF_ASSERT_FALSE(vrrpv3IPv4Packet.isPacketOfType(pcpp::VRRPv2))
	PTF_ASSERT_TRUE(vrrpv3IPv4Packet.isPacketOfType(pcpp::VRRPv3))
	auto vrrpV3IPv4Layer = vrrpv3IPv4Packet.getLayerOfType<pcpp::VrrpV3Layer>();
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getType(), pcpp::VrrpLayer::VrrpType::VrrpType_Advertisement, enum)
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getVersion(), 3)
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getVirtualRouterID(), 1)
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getPriority(), 100);
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getPriorityAsEnum(), pcpp::VrrpLayer::VrrpPriority::Default, enum)
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getAddressType(), pcpp::IPAddress::IPv4AddressType, enum)
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getMaxAdvInt(), 1)
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getChecksum(), 0x484d)
	PTF_ASSERT_TRUE(vrrpV3IPv4Layer->isChecksumCorrect())
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->toString(), "VRRP v3 Layer, virtual router ID: 1, IP address count: 2")
	PTF_ASSERT_EQUAL(vrrpV3IPv4Layer->getIPAddressesCount(), 2)
	ipAddressVec = vrrpV3IPv4Layer->getIPAddresses();
	expectedIpAddressVec = { pcpp::IPAddress("192.168.0.1"), pcpp::IPAddress("192.168.0.2") };
	PTF_ASSERT_TRUE(ipAddressVec == expectedIpAddressVec)
	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		vrrpV3IPv4Layer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"VRRPv3","protocolId":50,"length":16,"type":"Advertisement","virtualRouterID":1,"priority":"Default","priorityValue":100,"checksum":"0x484d","maxAdvInt":1,"ipAddresses":["192.168.0.1","192.168.0.2"]})");
	}

	PTF_ASSERT_TRUE(vrrpv3IPv6Packet.isPacketOfType(pcpp::VRRP))
	PTF_ASSERT_FALSE(vrrpv3IPv6Packet.isPacketOfType(pcpp::VRRPv2))
	PTF_ASSERT_TRUE(vrrpv3IPv6Packet.isPacketOfType(pcpp::VRRPv3))
	auto vrrpV3IPv6Layer = vrrpv3IPv6Packet.getLayerOfType<pcpp::VrrpV3Layer>();
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getType(), pcpp::VrrpLayer::VrrpType::VrrpType_Advertisement, enum)
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getVersion(), 3)
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getVirtualRouterID(), 1)
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getPriority(), 100);
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getPriorityAsEnum(), pcpp::VrrpLayer::VrrpPriority::Default, enum)
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getAddressType(), pcpp::IPAddress::IPv6AddressType, enum)
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getIPAddressesCount(), 3)
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getMaxAdvInt(), 1)
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->getChecksum(), 0x1071)
	PTF_ASSERT_TRUE(vrrpV3IPv6Layer->isChecksumCorrect())
	PTF_ASSERT_EQUAL(vrrpV3IPv6Layer->toString(), "VRRP v3 Layer, virtual router ID: 1, IP address count: 3")
	ipAddressVec = vrrpV3IPv6Layer->getIPAddresses();
	expectedIpAddressVec = { pcpp::IPAddress("fe80::254"), pcpp::IPAddress("2001:db8::1"),
		                     pcpp::IPAddress("2001:db8::2") };
	PTF_ASSERT_TRUE(ipAddressVec == expectedIpAddressVec)

	// A VRRP layer whose length leaves a partial virtual IP address at the end must stop before it.
	// getNextIPAddressPtr() only checked that the current address ends inside the layer, so it handed
	// back a pointer to a trailing partial address that getIPAddresses() then read in full, running
	// past the end of the buffer.
	{
		uint8_t truncated[] = { // Ethernet
			                    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00,
			                    // IPv4, total length 33, protocol 112 (VRRP)
			                    0x45, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0xff, 0x70, 0x00, 0x00, 0x0a, 0x00,
			                    0x00, 0x01, 0xe0, 0x00, 0x00, 0x12,
			                    // VRRP v2: 8-byte header, one full IPv4 address, then a single trailing byte
			                    0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01, 0xff
		};

		timeval truncatedTime = {};
		pcpp::RawPacket truncatedRawPacket(truncated, sizeof(truncated), truncatedTime, false, pcpp::LINKTYPE_ETHERNET);
		pcpp::Packet truncatedPacket(&truncatedRawPacket);

		auto truncatedVrrpLayer = truncatedPacket.getLayerOfType<pcpp::VrrpV2Layer>();
		PTF_ASSERT_NOT_NULL(truncatedVrrpLayer);
		PTF_ASSERT_EQUAL(truncatedVrrpLayer->getIPAddresses().size(), 1);
	}

	// A VRRP layer with exactly one virtual IP address (headerLen == VrrpPacketFixedLength + ipAddressLen)
	// must return that address rather than an empty list.
	{
		// VRRPv2 with 1 IPv4 address (12 bytes total)
		uint8_t singleV2[] = { // Ethernet
			                   0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00,
			                   // IPv4, total length 32, protocol 112 (VRRP)
			                   0x45, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0xff, 0x70, 0x00, 0x00, 0x0a, 0x00, 0x00,
			                   0x01, 0xe0, 0x00, 0x00, 0x12,
			                   // VRRP v2: 8-byte header + 1 IPv4 address (10.0.0.1)
			                   0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01
		};
		timeval singleTime = {};
		pcpp::RawPacket singleV2Raw(singleV2, sizeof(singleV2), singleTime, false, pcpp::LINKTYPE_ETHERNET);
		pcpp::Packet singleV2Pkt(&singleV2Raw);
		auto* singleV2Layer = singleV2Pkt.getLayerOfType<pcpp::VrrpV2Layer>();
		PTF_ASSERT_NOT_NULL(singleV2Layer);
		PTF_ASSERT_EQUAL(singleV2Layer->getIPAddressesCount(), 1);
		auto singleV2Addrs = singleV2Layer->getIPAddresses();
		PTF_ASSERT_EQUAL(singleV2Addrs.size(), 1);
		PTF_ASSERT_EQUAL(singleV2Addrs[0], pcpp::IPAddress("10.0.0.1"));

		// VRRPv3 with 1 IPv4 address (12 bytes total)
		uint8_t singleV3v4[] = { // Ethernet
			                     0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00,
			                     // IPv4, total length 32, protocol 112 (VRRP)
			                     0x45, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0xff, 0x70, 0x00, 0x00, 0x0a, 0x00,
			                     0x00, 0x01, 0xe0, 0x00, 0x00, 0x12,
			                     // VRRP v3: 8-byte header + 1 IPv4 address (192.168.1.1)
			                     0x31, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01
		};
		pcpp::RawPacket singleV3v4Raw(singleV3v4, sizeof(singleV3v4), singleTime, false, pcpp::LINKTYPE_ETHERNET);
		pcpp::Packet singleV3v4Pkt(&singleV3v4Raw);
		auto* singleV3v4Layer = singleV3v4Pkt.getLayerOfType<pcpp::VrrpV3Layer>();
		PTF_ASSERT_NOT_NULL(singleV3v4Layer);
		PTF_ASSERT_EQUAL(singleV3v4Layer->getIPAddressesCount(), 1);
		auto singleV3v4Addrs = singleV3v4Layer->getIPAddresses();
		PTF_ASSERT_EQUAL(singleV3v4Addrs.size(), 1);
		PTF_ASSERT_EQUAL(singleV3v4Addrs[0], pcpp::IPAddress("192.168.1.1"));

		// VRRPv3 with 1 IPv6 address (24 bytes total)
		uint8_t singleV3v6[] = { // Ethernet
			                     0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x86, 0xdd,
			                     // IPv6, payload length 24, next header 112 (VRRP)
			                     0x60, 0x00, 0x00, 0x00, 0x00, 0x18, 0x70, 0xff, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
			                     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x02, 0x00, 0x00,
			                     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12,
			                     // VRRP v3: 8-byte header + 1 IPv6 address (fe80::254)
			                     0x31, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
			                     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x54
		};
		pcpp::RawPacket singleV3v6Raw(singleV3v6, sizeof(singleV3v6), singleTime, false, pcpp::LINKTYPE_ETHERNET);
		pcpp::Packet singleV3v6Pkt(&singleV3v6Raw);
		auto* singleV3v6Layer = singleV3v6Pkt.getLayerOfType<pcpp::VrrpV3Layer>();
		PTF_ASSERT_NOT_NULL(singleV3v6Layer);
		PTF_ASSERT_EQUAL(singleV3v6Layer->getIPAddressesCount(), 1);
		auto singleV3v6Addrs = singleV3v6Layer->getIPAddresses();
		PTF_ASSERT_EQUAL(singleV3v6Addrs.size(), 1);
		PTF_ASSERT_EQUAL(singleV3v6Addrs[0], pcpp::IPAddress("fe80::254"));

		// Truncated VRRPv2 with only 3 bytes of the first IPv4 address (11 bytes total) must still return empty
		uint8_t partialFirst[] = { // Ethernet
			                       0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00,
			                       // IPv4, total length 31, protocol 112 (VRRP)
			                       0x45, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x00, 0xff, 0x70, 0x00, 0x00, 0x0a, 0x00,
			                       0x00, 0x01, 0xe0, 0x00, 0x00, 0x12,
			                       // VRRP v2: 8-byte header + 3 truncated bytes
			                       0x21, 0x01, 0x64, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00
		};
		pcpp::RawPacket partialFirstRaw(partialFirst, sizeof(partialFirst), singleTime, false, pcpp::LINKTYPE_ETHERNET);
		pcpp::Packet partialFirstPkt(&partialFirstRaw);
		auto* partialFirstLayer = partialFirstPkt.getLayerOfType<pcpp::VrrpV2Layer>();
		PTF_ASSERT_NOT_NULL(partialFirstLayer);
		PTF_ASSERT_TRUE(partialFirstLayer->getIPAddresses().empty());
	}
}  // VrrpParsingTest

PTF_TEST_CASE(VrrpCreateAndEditTest)
{
	auto resource1 = pcpp_tests::loadHexResourceToVector("PacketExamples/VRRP-V2.dat");
	auto resource2 = pcpp_tests::loadHexResourceToVector("PacketExamples/VRRP-V3-IPv4.dat");
	auto resource3 = pcpp_tests::loadHexResourceToVector("PacketExamples/VRRP-V3-IPv6.dat");

	// VRRP virtual IP addresses
	pcpp::IPAddress ipv4Address1("192.168.0.1");
	pcpp::IPAddress ipv4Address2("192.168.0.2");
	pcpp::IPAddress ipv4Address3("192.168.0.3");
	pcpp::IPAddress ipv6Address1("fe80::254");
	pcpp::IPAddress ipv6Address2("2001:db8::1");
	pcpp::IPAddress ipv6Address3("2001:db8::2");

	// VRRPv2 v2Packet
	pcpp::EthLayer ethLayer1(pcpp::MacAddress("00:00:5e:00:01:01"), pcpp::MacAddress("01:00:5e:00:00:12"));
	pcpp::IPv4Layer ipLayer1(pcpp::IPv4Address("192.168.0.30"), pcpp::IPv4Address("224.0.0.18"));
	ipLayer1.getIPv4Header()->timeToLive = 255;

	pcpp::VrrpV2Layer vrrpv2Layer(1, 100, 1);
	pcpp::Packet vrrpv2Packet(1);

	vrrpv2Layer.addIPAddress(ipv4Address1);
	PTF_ASSERT_EQUAL(vrrpv2Layer.getIPAddresses().size(), 1)
	PTF_ASSERT_EQUAL(vrrpv2Layer.getIPAddresses()[0], ipv4Address1)
	vrrpv2Layer.addIPAddress(ipv4Address2);
	vrrpv2Layer.addIPAddress(ipv4Address3);

	PTF_ASSERT_EQUAL(vrrpv2Layer.getIPAddresses().size(), 3)

	PTF_ASSERT_TRUE(vrrpv2Packet.addLayer(&ethLayer1))
	PTF_ASSERT_TRUE(vrrpv2Packet.addLayer(&ipLayer1))
	PTF_ASSERT_TRUE(vrrpv2Packet.addLayer(&vrrpv2Layer))

	vrrpv2Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(vrrpv2Packet.getRawPacket()->getRawDataLen(), resource1.size())
	PTF_ASSERT_BUF_COMPARE(vrrpv2Packet.getRawPacket()->getRawData(), resource1.data(), resource1.size())

	PTF_ASSERT_TRUE(vrrpv2Layer.removeAllIPAddresses())
	PTF_ASSERT_EQUAL(vrrpv2Layer.getIPAddressesCount(), 0)
	auto ipAddresses = vrrpv2Layer.getIPAddresses();
	PTF_ASSERT_TRUE(ipAddresses.empty());
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(vrrpv2Layer.removeIPAddressAtIndex(1))
	}

	PTF_ASSERT_TRUE(vrrpv2Layer.addIPAddress(ipv4Address1))
	PTF_ASSERT_TRUE(vrrpv2Layer.addIPAddress(ipv4Address2))
	PTF_ASSERT_TRUE(vrrpv2Layer.addIPAddress(ipv4Address3))

	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(vrrpv2Layer.addIPAddress(ipv6Address1))
	}

	vrrpv2Layer.removeIPAddressAtIndex(1);
	PTF_ASSERT_EQUAL(vrrpv2Layer.getIPAddressesCount(), 2)
	PTF_ASSERT_FALSE(vrrpv2Layer.isChecksumCorrect())

	vrrpv2Layer.addIPAddress(ipv4Address2);

	ipAddresses = vrrpv2Layer.getIPAddresses();
	std::vector<pcpp::IPAddress> expectedIpAddresses = {
		ipv4Address1,
		ipv4Address3,
		ipv4Address2,
	};
	PTF_ASSERT_TRUE(ipAddresses == expectedIpAddresses)

	PTF_ASSERT_TRUE(vrrpv2Layer.addIPAddresses(std::vector<pcpp::IPAddress>()))

	for (int i = 0; i < 255 - 3; i++)
	{
		PTF_ASSERT_TRUE(vrrpv2Layer.addIPAddress(ipv4Address1))
	}
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(vrrpv2Layer.addIPAddress(ipv4Address1))
	}

	vrrpv2Layer.setAuthType(1);
	PTF_ASSERT_EQUAL(vrrpv2Layer.getAuthTypeAsEnum(), pcpp::VrrpV2Layer::VrrpAuthType::SimpleTextPassword, enumclass)
	vrrpv2Layer.setAuthType(10);
	PTF_ASSERT_EQUAL(vrrpv2Layer.getAuthTypeAsEnum(), pcpp::VrrpV2Layer::VrrpAuthType::Other, enumclass)

	// VRRPv3 IPv4 Packet
	pcpp::EthLayer ethLayer2(pcpp::MacAddress("00:00:5e:00:01:01"), pcpp::MacAddress("01:00:5e:00:00:12"));
	pcpp::IPv4Layer ipv4Layer(pcpp::IPv4Address("192.168.0.30"), pcpp::IPv4Address("224.0.0.18"));
	ipv4Layer.getIPv4Header()->timeToLive = 255;

	pcpp::VrrpV3Layer vrrpv3IPv4Layer(pcpp::IPAddress::IPv4AddressType, 1, 100, 1);
	pcpp::Packet vrrpv3IPv4Packet(1);

	vrrpv3IPv4Layer.addIPAddress(ipv4Address1);
	vrrpv3IPv4Layer.addIPAddress(ipv4Address2);
	PTF_ASSERT_TRUE(vrrpv3IPv4Packet.addLayer(&ethLayer2))
	PTF_ASSERT_TRUE(vrrpv3IPv4Packet.addLayer(&ipv4Layer))
	PTF_ASSERT_TRUE(vrrpv3IPv4Packet.addLayer(&vrrpv3IPv4Layer))

	vrrpv3IPv4Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(vrrpv3IPv4Packet.getRawPacket()->getRawDataLen(), resource2.size())
	PTF_ASSERT_BUF_COMPARE(vrrpv3IPv4Packet.getRawPacket()->getRawData(), resource2.data(), resource2.size())

	vrrpv3IPv4Layer.setPriority(0);
	PTF_ASSERT_EQUAL(vrrpv3IPv4Layer.getPriorityAsEnum(), pcpp::VrrpLayer::VrrpPriority::Stop)
	vrrpv3IPv4Layer.setPriority(255);
	PTF_ASSERT_EQUAL(vrrpv3IPv4Layer.getPriorityAsEnum(), pcpp::VrrpLayer::VrrpPriority::Owner)
	vrrpv3IPv4Layer.setPriority(54);
	PTF_ASSERT_EQUAL(vrrpv3IPv4Layer.getPriorityAsEnum(), pcpp::VrrpLayer::VrrpPriority::Other)
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(vrrpv3IPv4Layer.addIPAddress(ipv6Address1))
	}

	vrrpv3IPv4Layer.getData()[0] = 0x55;
	PTF_ASSERT_EQUAL(vrrpv3IPv4Layer.getType(), pcpp::VrrpLayer::VrrpType::VrrpType_Unknown)

	PTF_ASSERT_RAISES(vrrpv3IPv4Layer.setMaxAdvInt(0x1234), std::invalid_argument,
	                  "maxAdvInt must not exceed 12 bits length")

	// VRRPv3 IPv6 Packet
	pcpp::EthLayer ethLayer3(pcpp::MacAddress("00:00:5e:00:01:01"), pcpp::MacAddress("01:00:5e:00:00:12"));
	pcpp::IPv6Layer ipv6Layer(pcpp::IPv6Address("fe80::1"), pcpp::IPv6Address("ff02::12"));
	ipv6Layer.getIPv6Header()->hopLimit = 255;

	pcpp::VrrpV3Layer vrrpv3IPv6Layer(pcpp::IPAddress::IPv6AddressType, 1, 100, 1);
	pcpp::Packet ipv6Packet(1);

	ipAddresses.clear();
	ipAddresses.push_back(ipv6Address1);
	ipAddresses.push_back(ipv6Address2);
	ipAddresses.push_back(ipv6Address3);
	vrrpv3IPv6Layer.addIPAddresses(ipAddresses);
	PTF_ASSERT_TRUE(ipv6Packet.addLayer(&ethLayer3))
	PTF_ASSERT_TRUE(ipv6Packet.addLayer(&ipv6Layer))
	PTF_ASSERT_TRUE(ipv6Packet.addLayer(&vrrpv3IPv6Layer))
	ipv6Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(ipv6Packet.getRawPacket()->getRawDataLen(), resource3.size())
	PTF_ASSERT_BUF_COMPARE(ipv6Packet.getRawPacket()->getRawData(), resource3.data(), resource3.size())

}  // VrrpCreateAndEditTest
