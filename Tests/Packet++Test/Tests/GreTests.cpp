#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "EndianPortable.h"
#include "Logger.h"
#include "EthLayer.h"
#include "TcpLayer.h"
#include "IPv4Layer.h"
#include "IPv6Layer.h"
#include "PPPoELayer.h"
#include "GreLayer.h"
#include "PayloadLayer.h"
#include "Packet.h"
#include "Serializers.h"
#include "SystemUtils.h"
#include <sstream>
#include <tuple>
#include <vector>

using pcpp_tests::utils::createPacketFromHexResource;

PTF_TEST_CASE(GreParsingTest)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/GREv0_1.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/GREv0_2.dat");
	auto rawPacket3 = createPacketFromHexResource("PacketExamples/GREv1_1.dat");
	auto rawPacket4 = createPacketFromHexResource("PacketExamples/GREv1_2.dat");
	auto rawPacket5 = createPacketFromHexResource("PacketExamples/GREv0_4.dat");

	pcpp::GREv0Layer* grev0Layer = nullptr;
	pcpp::GREv1Layer* grev1Layer = nullptr;
	pcpp::TcpLayer* tcpLayer = nullptr;

	pcpp::Packet grev0Packet1(rawPacket1.get());
	pcpp::Packet grev0Packet2(rawPacket2.get());
	pcpp::Packet grev1Packet1(rawPacket3.get());
	pcpp::Packet grev1Packet2(rawPacket4.get());
	pcpp::Packet grev0Packet4(rawPacket5.get());

	uint16_t value16 = 0;
	uint32_t value32 = 0;

	// GREv0 packet 1
	PTF_ASSERT_TRUE(grev0Packet1.isPacketOfType(pcpp::GRE) && grev0Packet1.isPacketOfType(pcpp::GREv0));
	grev0Layer = grev0Packet1.getLayerOfType<pcpp::GREv0Layer>();
	PTF_ASSERT_NOT_NULL(grev0Layer);
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 8);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->checksumBit, 1);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->routingBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->ackSequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->recursionControl, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->flags, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->protocol, htobe16(PCPP_ETHERTYPE_IP));
	PTF_ASSERT_TRUE(grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(value16, 30719);
	value16 = 40000;
	value32 = 40000;
	PTF_ASSERT_FALSE(grev0Layer->getOffset(value16));
	PTF_ASSERT_EQUAL(value16, 40000);
	PTF_ASSERT_FALSE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(value32, 40000);
	PTF_ASSERT_FALSE(grev0Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(value32, 40000);
	PTF_ASSERT_NOT_NULL(grev0Layer->getNextLayer());
	PTF_ASSERT_EQUAL(grev0Layer->getNextLayer()->getProtocol(), pcpp::IPv4, enum);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		grev0Layer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"GREv0","protocolId":15,"length":8,"checksumBit":true,"routingBit":false,"keyBit":false,"sequenceNumBit":false,"strictSourceRouteBit":false,"recursionControl":0,"flags":0,"version":0,"protocol":2048,"checksum":"0x77ff"})");
	}

	grev0Layer = nullptr;

	// GREv0 packet 2
	PTF_ASSERT_TRUE(grev0Packet2.isPacketOfType(pcpp::GRE) && grev0Packet2.isPacketOfType(pcpp::GREv0));
	grev0Layer = grev0Packet2.getLayerOfType<pcpp::GREv0Layer>();
	PTF_ASSERT_NOT_NULL(grev0Layer);
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 4);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->checksumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->recursionControl, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->protocol, htobe16(PCPP_ETHERTYPE_IP));
	value16 = 40000;
	value32 = 40000;
	PTF_ASSERT_FALSE(grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(value16, 40000);
	PTF_ASSERT_FALSE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(value32, 40000);
	PTF_ASSERT_NOT_NULL(grev0Layer->getNextLayer());
	PTF_ASSERT_EQUAL(grev0Layer->getNextLayer()->getProtocol(), pcpp::IPv4, enum);
	grev0Layer = grev0Packet2.getNextLayerOfType<pcpp::GREv0Layer>(grev0Layer);
	PTF_ASSERT_NOT_NULL(grev0Layer);
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 4);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->checksumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->recursionControl, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->protocol, htobe16(PCPP_ETHERTYPE_IP));
	PTF_ASSERT_NOT_NULL(grev0Layer->getNextLayer());
	PTF_ASSERT_EQUAL(grev0Layer->getNextLayer()->getProtocol(), pcpp::IPv4, enum);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		grev0Layer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"GREv0","protocolId":15,"length":4,"checksumBit":false,"routingBit":false,"keyBit":false,"sequenceNumBit":false,"strictSourceRouteBit":false,"recursionControl":0,"flags":0,"version":0,"protocol":2048})");
	}

	grev0Layer = nullptr;

	// GREv1 packet 1
	PTF_ASSERT_TRUE(grev1Packet1.isPacketOfType(pcpp::GRE) && grev1Packet1.isPacketOfType(pcpp::GREv1));
	grev1Layer = grev1Packet1.getLayerOfType<pcpp::GREv1Layer>();
	PTF_ASSERT_NOT_NULL(grev1Layer);
	PTF_ASSERT_EQUAL(grev1Layer->getHeaderLen(), 12);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->checksumBit, 0);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->keyBit, 1);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->ackSequenceNumBit, 1);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->callID, htobe16(6));
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->payloadLength, 0);
	value32 = 40000;
	PTF_ASSERT_FALSE(grev1Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(value32, 40000);
	PTF_ASSERT_TRUE(grev1Layer->getAcknowledgmentNum(value32));
	PTF_ASSERT_EQUAL(value32, 26);
	PTF_ASSERT_NULL(grev1Layer->getNextLayer());

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		grev1Layer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"GREv1","protocolId":16,"length":12,"checksumBit":false,"routingBit":false,"keyBit":true,"sequenceNumBit":false,"strictSourceRouteBit":false,"recursionControl":0,"flags":0,"version":1,"protocol":34827,"ackSequenceNumBit":true,"payloadLength":0,"callID":6,"acknowledgmentNumber":26})");
	}

	grev1Layer = nullptr;

	// GREv1 packet 2
	PTF_ASSERT_TRUE(grev1Packet2.isPacketOfType(pcpp::GRE) && grev1Packet2.isPacketOfType(pcpp::GREv1));
	PTF_ASSERT_TRUE(grev1Packet2.isPacketOfType(pcpp::PPP_PPTP));
	grev1Layer = grev1Packet2.getLayerOfType<pcpp::GREv1Layer>();
	PTF_ASSERT_NOT_NULL(grev1Layer);
	PTF_ASSERT_EQUAL(grev1Layer->getHeaderLen(), 12);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->checksumBit, 0);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->routingBit, 0);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->sequenceNumBit, 1);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->keyBit, 1);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->ackSequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->callID, htobe16(17));
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->payloadLength, htobe16(178));
	value32 = 40000;
	PTF_ASSERT_FALSE(grev1Layer->getAcknowledgmentNum(value32));
	PTF_ASSERT_EQUAL(value32, 40000);
	PTF_ASSERT_TRUE(grev1Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(value32, 539'320);
	PTF_ASSERT_NOT_NULL(grev1Layer->getNextLayer());
	PTF_ASSERT_EQUAL(grev1Layer->getNextLayer()->getProtocol(), pcpp::PPP_PPTP, enum);
	pcpp::PPP_PPTPLayer* pppLayer = grev1Packet2.getLayerOfType<pcpp::PPP_PPTPLayer>();
	PTF_ASSERT_NOT_NULL(pppLayer);
	PTF_ASSERT_EQUAL(pppLayer->getHeaderLen(), 4);
	PTF_ASSERT_EQUAL(pppLayer, grev1Layer->getNextLayer(), ptr);
	PTF_ASSERT_EQUAL(pppLayer->getPPP_PPTPHeader()->address, 0xff);
	PTF_ASSERT_EQUAL(pppLayer->getPPP_PPTPHeader()->control, 3);
	PTF_ASSERT_EQUAL(pppLayer->getPPP_PPTPHeader()->protocol, htobe16(PCPP_PPP_IP));
	PTF_ASSERT_NOT_NULL(pppLayer->getNextLayer());
	PTF_ASSERT_EQUAL(pppLayer->getNextLayer()->getProtocol(), pcpp::IPv4, enum);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		grev1Layer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"GREv1","protocolId":16,"length":12,"checksumBit":false,"routingBit":false,"keyBit":true,"sequenceNumBit":true,"strictSourceRouteBit":false,"recursionControl":0,"flags":0,"version":1,"protocol":34827,"sequenceNumber":539320,"ackSequenceNumBit":false,"payloadLength":178,"callID":17})");
	}

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		pppLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"PPP_PPTP","protocolId":17,"length":4,"address":255,"control":3,"protocol":33})");
	}

	grev1Layer = nullptr;

	// GREv0 packet 4 - Transparent Ethernet Bridging
	PTF_ASSERT_TRUE(grev0Packet4.isPacketOfType(pcpp::GRE) && grev0Packet4.isPacketOfType(pcpp::GREv0));
	grev0Layer = grev0Packet4.getLayerOfType<pcpp::GREv0Layer>();
	PTF_ASSERT_NOT_NULL(grev0Layer);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->keyBit, 1);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->protocol, htobe16(PCPP_ETHERTYPE_ETHBRIDGE));
	PTF_ASSERT_TRUE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(value32, 0xFDE8);
	// to ensure it parsed through GRE to next layers, find tcp from bottom
	tcpLayer = grev0Packet4.getLayerOfType<pcpp::TcpLayer>(true /* reverse */);
	PTF_ASSERT_NOT_NULL(tcpLayer);
	PTF_ASSERT_EQUAL(tcpLayer->getSrcPort(), 1232);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		grev0Layer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"GREv0","protocolId":15,"length":8,"checksumBit":false,"routingBit":false,"keyBit":true,"sequenceNumBit":false,"strictSourceRouteBit":false,"recursionControl":0,"flags":0,"version":0,"protocol":25944,"key":65000})");
	}

	PTF_ASSERT_EQUAL(pcpp::GreLayer::SerializedFields::all().size(), 13);
	PTF_ASSERT_EQUAL(pcpp::GREv0Layer::SerializedFields::all().size(), 16);
	PTF_ASSERT_EQUAL(pcpp::GREv1Layer::SerializedFields::all().size(), 17);
	PTF_ASSERT_EQUAL(pcpp::PPP_PPTPLayer::SerializedFields::all().size(), 6);

	// Truncated GRE headers: isDataValid() must reject headers that are too short for the optional fields
	// their flags claim are present
	{
		// Flags byte 1 (C | R | K | S | s | Recur), flags byte 2 (A | Flags | Ver), required data length
		using GreDataValidationTestCases = std::vector<std::tuple<uint8_t, uint8_t, size_t>>;

		// Each optional field adds 4 bytes to the header if its bit is set. Checksum and routing share one 4-byte field
		uint8_t data[20] = {};

		// GREv0
		{
			PTF_ASSERT_FALSE(pcpp::GREv0Layer::isDataValid(nullptr, sizeof(data)));
			PTF_ASSERT_FALSE(pcpp::GREv0Layer::isDataValid(data, 3));

			const GreDataValidationTestCases testCases = {
				{ 0x00, 0x00, 4  }, // no optional fields
				{ 0x80, 0x00, 8  }, // checksum
				{ 0x40, 0x00, 8  }, // routing
				{ 0xc0, 0x00, 8  }, // checksum + routing
				{ 0x20, 0x00, 8  }, // key
				{ 0x10, 0x00, 8  }, // sequence number
				{ 0x00, 0x80, 8  }, // ack sequence number
				{ 0xb0, 0x00, 16 }, // checksum + key + sequence number
				{ 0xf0, 0x80, 20 }, // all optional fields
			};

			for (const auto& testCase : testCases)
			{
				data[0] = std::get<0>(testCase);
				data[1] = std::get<1>(testCase);
				PTF_ASSERT_FALSE(pcpp::GREv0Layer::isDataValid(data, std::get<2>(testCase) - 1));
				PTF_ASSERT_TRUE(pcpp::GREv0Layer::isDataValid(data, std::get<2>(testCase)));
			}
		}

		// GREv1
		{
			PTF_ASSERT_FALSE(pcpp::GREv1Layer::isDataValid(nullptr, sizeof(data)));

			const GreDataValidationTestCases testCases = {
				{ 0x20, 0x01, 8  }, // key (mandatory in GREv1)
				{ 0x30, 0x01, 12 }, // key + sequence number
				{ 0x20, 0x81, 12 }, // key + ack sequence number
				{ 0xa0, 0x01, 12 }, // key + checksum
				{ 0x60, 0x01, 12 }, // key + routing
				{ 0x30, 0x81, 16 }, // key + sequence number + ack sequence number
				{ 0xf0, 0x81, 20 }, // all optional fields
			};

			for (const auto& testCase : testCases)
			{
				data[0] = std::get<0>(testCase);
				data[1] = std::get<1>(testCase);
				PTF_ASSERT_FALSE(pcpp::GREv1Layer::isDataValid(data, std::get<2>(testCase) - 1));
				PTF_ASSERT_TRUE(pcpp::GREv1Layer::isDataValid(data, std::get<2>(testCase)));
			}
		}

		// A GREv0 header that is too short for its optional fields becomes a payload layer
		{
			// Eth + IPv4 + GREv0 basic header with the sequence number bit set, but without the sequence number field
			uint8_t truncatedGreV0[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08,
				                         0x00, 0x45, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x40, 0x2f, 0x00, 0x00,
				                         0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02, 0x10, 0x00, 0x08, 0x00 };
			pcpp::RawPacket rawPacket(truncatedGreV0, sizeof(truncatedGreV0), timeval{ 0, 0 }, false);
			pcpp::Packet packet(&rawPacket);

			auto* ipv4Layer = packet.getLayerOfType<pcpp::IPv4Layer>();
			PTF_ASSERT_NOT_NULL(ipv4Layer);
			PTF_ASSERT_NULL(packet.getLayerOfType<pcpp::GREv0Layer>());
			PTF_ASSERT_NOT_NULL(ipv4Layer->getNextLayer());
			PTF_ASSERT_EQUAL(ipv4Layer->getNextLayer()->getProtocol(), pcpp::GenericPayload, enum);
		}

		// A GREv1 header that is too short for its optional fields becomes a payload layer
		{
			// Eth + IPv4 + GREv1 header with the sequence number bit set, but without the sequence number field
			uint8_t truncatedGreV1[] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				                         0x00, 0x08, 0x00, 0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00,
				                         0x40, 0x2f, 0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02,
				                         0x02, 0x30, 0x01, 0x88, 0x0b, 0x00, 0x00, 0x00, 0x00 };
			pcpp::RawPacket rawPacket(truncatedGreV1, sizeof(truncatedGreV1), timeval{ 0, 0 }, false);
			pcpp::Packet packet(&rawPacket);

			auto* ipv4Layer = packet.getLayerOfType<pcpp::IPv4Layer>();
			PTF_ASSERT_NOT_NULL(ipv4Layer);
			PTF_ASSERT_NULL(packet.getLayerOfType<pcpp::GREv1Layer>());
			PTF_ASSERT_NOT_NULL(ipv4Layer->getNextLayer());
			PTF_ASSERT_EQUAL(ipv4Layer->getNextLayer()->getProtocol(), pcpp::GenericPayload, enum);
		}
	}

	grev0Layer = nullptr;
	tcpLayer = nullptr;
}  // GreParsingTest

PTF_TEST_CASE(GreCreationTest)
{
	auto resource1 = pcpp_tests::loadHexResourceToVector("PacketExamples/GREv1_3.dat");
	auto resource2 = pcpp_tests::loadHexResourceToVector("PacketExamples/GREv0_3.dat");

	// GREv1 packet creation

	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:90:4b:1f:a4:f7"), pcpp::MacAddress("00:0d:ed:7b:48:f4"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("192.168.2.65"), pcpp::IPv4Address("192.168.2.254"));
	ipLayer.getIPv4Header()->ipId = htobe16(1660);
	ipLayer.getIPv4Header()->timeToLive = 128;

	pcpp::GREv1Layer grev1Layer(6);

	pcpp::PPP_PPTPLayer pppLayer(0xff, 3);
	pppLayer.getPPP_PPTPHeader()->protocol = htobe16(PCPP_PPP_CCP);

	uint8_t data[4] = { 0x06, 0x04, 0x00, 0x04 };
	pcpp::PayloadLayer payloadLayer(data, 4);

	pcpp::Packet grev1Packet(1);
	PTF_ASSERT_TRUE(grev1Packet.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(grev1Packet.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(grev1Packet.addLayer(&grev1Layer));
	PTF_ASSERT_TRUE(grev1Packet.addLayer(&pppLayer));
	PTF_ASSERT_TRUE(grev1Packet.addLayer(&payloadLayer));

	PTF_ASSERT_TRUE(grev1Layer.setAcknowledgmentNum(17));
	PTF_ASSERT_TRUE(grev1Layer.setSequenceNumber(34));

	grev1Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev1Packet.getRawPacket()->getRawDataLen(), resource1.size());
	PTF_ASSERT_BUF_COMPARE(grev1Packet.getRawPacket()->getRawData(), resource1.data(), resource1.size());

	// GREv0 packet creation

	pcpp::EthLayer ethLayer2(pcpp::MacAddress("00:01:01:00:00:01"), pcpp::MacAddress("00:01:01:00:00:02"));
	pcpp::IPv4Layer ipLayer2(pcpp::IPv4Address("127.0.0.1"), pcpp::IPv4Address("127.0.0.1"));
	ipLayer2.getIPv4Header()->ipId = htobe16(1);
	ipLayer2.getIPv4Header()->timeToLive = 64;
	pcpp::IPv4Layer ipLayer3(pcpp::IPv4Address("127.0.0.1"), pcpp::IPv4Address("127.0.0.1"));
	ipLayer3.getIPv4Header()->ipId = htobe16(46845);
	ipLayer3.getIPv4Header()->timeToLive = 64;

	pcpp::GREv0Layer grev0Layer1;
	PTF_ASSERT_TRUE(grev0Layer1.setChecksum(1));

	pcpp::GREv0Layer grev0Layer2;

	pcpp::Packet grev0Packet(12);
	PTF_ASSERT_TRUE(grev0Packet.addLayer(&ethLayer2));
	PTF_ASSERT_TRUE(grev0Packet.addLayer(&ipLayer2));
	PTF_ASSERT_TRUE(grev0Packet.addLayer(&grev0Layer1));
	PTF_ASSERT_TRUE(grev0Packet.addLayer(&ipLayer3));
	PTF_ASSERT_TRUE(grev0Packet.addLayer(&grev0Layer2));
	grev0Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev0Packet.getRawPacket()->getRawDataLen(), resource2.size());
	PTF_ASSERT_BUF_COMPARE(grev0Packet.getRawPacket()->getRawData(), resource2.data(), resource2.size());

}  // GreCreationTest

PTF_TEST_CASE(GreEditTest)
{
	// GREv0 packet edit

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/GREv0_3.dat");

	pcpp::Packet grev0Packet(rawPacket1.get());

	PTF_ASSERT_TRUE(grev0Packet.isPacketOfType(pcpp::GRE) && grev0Packet.isPacketOfType(pcpp::GREv0));
	pcpp::GREv0Layer* grev0Layer = grev0Packet.getLayerOfType<pcpp::GREv0Layer>();
	PTF_ASSERT_NOT_NULL(grev0Layer);
	PTF_ASSERT_TRUE(grev0Layer->setSequenceNumber(1234));
	PTF_ASSERT_TRUE(grev0Layer->setKey(2341));
	grev0Packet.computeCalculateFields();

	uint16_t value16 = 0;
	uint32_t value32 = 0;
	grev0Layer = grev0Packet.getLayerOfType<pcpp::GREv0Layer>();
	PTF_ASSERT_NOT_NULL(grev0Layer);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->checksumBit, 1);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 1);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->keyBit, 1);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->strictSourceRouteBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->routingBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 16);
	PTF_ASSERT_TRUE(grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(value16, 14856);
	PTF_ASSERT_TRUE(grev0Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(value32, 1234);
	PTF_ASSERT_TRUE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(value32, 2341);
	PTF_ASSERT_FALSE(grev0Layer->getOffset(value16));
	grev0Layer->getGreHeader()->routingBit = 1;
	PTF_ASSERT_TRUE(grev0Layer->getOffset(value16));
	PTF_ASSERT_EQUAL(value16, 0);
	auto* offsetBytes = grev0Layer->getData() + sizeof(pcpp::gre_basic_header) + sizeof(uint16_t);
	offsetBytes[0] = 0x12;
	offsetBytes[1] = 0x34;
	PTF_ASSERT_TRUE(grev0Layer->getOffset(value16));
	PTF_ASSERT_EQUAL(value16, 0x1234);
	offsetBytes[0] = offsetBytes[1] = 0;
	grev0Layer->getGreHeader()->routingBit = 0;

	PTF_ASSERT_TRUE(grev0Layer->setSequenceNumber(5678));
	grev0Packet.computeCalculateFields();

	PTF_ASSERT_TRUE(grev0Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(value32, 5678);
	PTF_ASSERT_TRUE(grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(value16, 10412);
	PTF_ASSERT_TRUE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(value32, 2341);

	PTF_ASSERT_TRUE(grev0Layer->unsetSequenceNumber());
	grev0Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 12);
	PTF_ASSERT_FALSE(grev0Layer->getSequenceNumber(value32));
	PTF_ASSERT_TRUE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(value32, 2341);
	PTF_ASSERT_TRUE(grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(value16, 20186);

	PTF_ASSERT_TRUE(grev0Layer->unsetChecksum());
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(grev0Layer->unsetSequenceNumber());
	}
	grev0Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->checksumBit, 0);
	PTF_ASSERT_TRUE(!grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 8);
	PTF_ASSERT_FALSE(grev0Layer->getSequenceNumber(value32));
	PTF_ASSERT_TRUE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(value32, 2341);

	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(grev0Layer->unsetChecksum());
		PTF_ASSERT_FALSE(grev0Layer->unsetSequenceNumber());
	}
	PTF_ASSERT_TRUE(grev0Layer->unsetKey());
	grev0Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->keyBit, 0);
	PTF_ASSERT_FALSE(grev0Layer->getKey(value32));
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 4);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->checksumBit, 0);
	PTF_ASSERT_FALSE(grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 0);

	PTF_ASSERT_TRUE(grev0Layer->setChecksum(0));
	grev0Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->checksumBit, 1);
	PTF_ASSERT_EQUAL(grev0Layer->getHeaderLen(), 8);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->keyBit, 0);
	PTF_ASSERT_EQUAL(grev0Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_TRUE(grev0Layer->getChecksum(value16));
	PTF_ASSERT_EQUAL(value16, 30719);

	// GREv1 packet edit

	auto rawPacket2 = createPacketFromHexResource("PacketExamples/GREv1_2.dat");

	pcpp::Packet grev1Packet(rawPacket2.get());

	value16 = 0;
	value32 = 0;
	pcpp::GREv1Layer* grev1Layer = grev1Packet.getLayerOfType<pcpp::GREv1Layer>();
	PTF_ASSERT_TRUE(grev1Layer->setAcknowledgmentNum(56789));
	grev1Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev1Layer->getHeaderLen(), 16);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->ackSequenceNumBit, 1);
	PTF_ASSERT_TRUE(grev1Layer->getAcknowledgmentNum(value32));
	PTF_ASSERT_EQUAL(value32, 56789);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->keyBit, 1);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->checksumBit, 0);
	PTF_ASSERT_TRUE(grev1Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(value32, 539'320);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->callID, htobe16(17));
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->payloadLength, htobe16(178));

	PTF_ASSERT_TRUE(grev1Layer->setSequenceNumber(12345));
	grev1Layer->getGreHeader()->callID = htobe16(123);
	grev1Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev1Layer->getHeaderLen(), 16);
	PTF_ASSERT_TRUE(grev1Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(value32, 12345);
	PTF_ASSERT_TRUE(grev1Layer->getAcknowledgmentNum(value32));
	PTF_ASSERT_EQUAL(value32, 56789);

	PTF_ASSERT_TRUE(grev1Layer->unsetSequenceNumber());
	grev1Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev1Layer->getHeaderLen(), 12);
	PTF_ASSERT_FALSE(grev1Layer->getSequenceNumber(value32));
	PTF_ASSERT_TRUE(grev1Layer->getAcknowledgmentNum(value32));
	PTF_ASSERT_EQUAL(value32, 56789);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->callID, htobe16(123));
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->payloadLength, htobe16(178));

	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(grev0Layer->unsetSequenceNumber());
	}
	PTF_ASSERT_TRUE(grev1Layer->unsetAcknowledgmentNum());
	grev1Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(grev1Layer->getHeaderLen(), 8);
	PTF_ASSERT_FALSE(grev1Layer->getAcknowledgmentNum(value32));
	PTF_ASSERT_FALSE(grev1Layer->getSequenceNumber(value32));
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->ackSequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->sequenceNumBit, 0);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->keyBit, 1);
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->callID, htobe16(123));
	PTF_ASSERT_EQUAL(grev1Layer->getGreHeader()->payloadLength, htobe16(178));

	PTF_ASSERT_NOT_NULL(grev1Layer->getNextLayer());
	PTF_ASSERT_EQUAL(grev1Layer->getNextLayer()->getProtocol(), pcpp::PPP_PPTP, enum);
	pcpp::PPP_PPTPLayer* pppLayer = dynamic_cast<pcpp::PPP_PPTPLayer*>(grev1Layer->getNextLayer());
	PTF_ASSERT_NOT_NULL(pppLayer);
	pppLayer->getPPP_PPTPHeader()->control = 255;

	PTF_ASSERT_TRUE(grev1Packet.removeAllLayersAfter(pppLayer));

	grev1Packet.computeCalculateFields();

	PTF_ASSERT_EQUAL(pppLayer->getPPP_PPTPHeader()->protocol, 0);

	auto ipv6Layer = new pcpp::IPv6Layer(pcpp::IPv6Address("2402:f000:1:8e01::5555"),
	                                     pcpp::IPv6Address("2607:fcd0:100:2300::b108:2a6b"));
	PTF_ASSERT_TRUE(grev1Packet.addLayer(ipv6Layer, true));
	grev1Packet.computeCalculateFields();

	PTF_ASSERT_NOT_NULL(pppLayer->getNextLayer());
	PTF_ASSERT_EQUAL(pppLayer->getNextLayer()->getProtocol(), pcpp::IPv6, enum);
	PTF_ASSERT_EQUAL(pppLayer->getPPP_PPTPHeader()->protocol, htobe16(PCPP_PPP_IPV6));
}  // GreEditTest
