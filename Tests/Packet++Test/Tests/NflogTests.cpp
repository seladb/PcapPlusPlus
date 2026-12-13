#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include <vector>
#include "EndianPortable.h"
#include "MacAddress.h"
#include "Packet.h"
#include "NflogLayer.h"
#include "IPv4Layer.h"
#include "UdpLayer.h"
#include "DnsLayer.h"
#include "SystemUtils.h"
#include "GeneralUtils.h"

PTF_TEST_CASE(NflogPacketParsingTest)
{
	auto rawPacket1 = pcpp_tests::utils::createPacketFromHexResource(
	    "PacketExamples/nflogPacket.dat", pcpp_tests::utils::PacketFactory(pcpp::LINKTYPE_NFLOG));

	pcpp::Packet nflogPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(nflogPacket.isPacketOfType(pcpp::NFLOG));
	PTF_ASSERT_EQUAL(nflogPacket.getFirstLayer()->getProtocol(), pcpp::NFLOG, enum);
	pcpp::NflogLayer* nflogLayer = nflogPacket.getLayerOfType<pcpp::NflogLayer>();
	PTF_ASSERT_NOT_NULL(nflogLayer->getNextLayer());

	PTF_ASSERT_EQUAL(nflogLayer->getFamily(), pcpp::IPv4);
	PTF_ASSERT_EQUAL(nflogLayer->getVersion(), 0);
	PTF_ASSERT_EQUAL(nflogLayer->getResourceId(), 42);

	PTF_ASSERT_EQUAL(nflogLayer->getNextLayer()->getProtocol(), pcpp::IPv4, enum);

	pcpp::NflogTlvType expectedTypes[6] = { pcpp::NflogTlvType::NFULA_PACKET_HDR,
		                                    pcpp::NflogTlvType::NFULA_PREFIX,
		                                    pcpp::NflogTlvType::NFULA_IFINDEX_OUTDEV,
		                                    pcpp::NflogTlvType::NFULA_UID,
		                                    pcpp::NflogTlvType::NFULA_GID,
		                                    pcpp::NflogTlvType::NFULA_PAYLOAD };

	int optSizes[6] = { 8, 8, 8, 8, 8, 68 };
	std::string optDataAsHexString[6] = {
		"0800010000000300",
		"05000a0000000000",
		"0800050000000002",
		"08000b0000000000",
		"08000e0000000000",
		"410009004500003d021040004011208f0a00020f0a000203a542003500294156c04e0100000100000000000003777777076578616d706c65036e657400000100012f0a31"
	};

	for (int i = 0; i < 6; i++)
	{
		pcpp::NflogTlv tlv = nflogLayer->getTlvByType(expectedTypes[i]);

		PTF_ASSERT_EQUAL(tlv.getTotalSize(), optSizes[i]);
		PTF_ASSERT_EQUAL(pcpp::byteArrayToHexString(tlv.getRecordBasePtr(), optSizes[i]), optDataAsHexString[i]);
	}

	/// sum of all TLVs before payload + size of nflog_header + size of (recordLength + recordType) variables of payload
	/// TLV
	PTF_ASSERT_EQUAL(nflogLayer->getHeaderLen(), 48);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		nflogLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"NFLOG","protocolId":47,"length":48,"family":2,"version":0,"resourceID":42,"attributes":["NFULA_PACKET_HDR","NFULA_PREFIX","NFULA_IFINDEX_OUTDEV","NFULA_UID","NFULA_GID","NFULA_PAYLOAD"]})");
	}
}

PTF_TEST_CASE(NflogPacketEditTest)
{
	// NFLOG + IPv4 + UDP + DNS packet without TLVs before NFULA_PAYLOAD and without alignment padding
	auto rawPacket1 = pcpp_tests::utils::createPacketFromHexResource(
	    "PacketExamples/nflogDnsPacket.dat", pcpp_tests::utils::PacketFactory(pcpp::LINKTYPE_NFLOG));

	pcpp::Packet nflogPacket(rawPacket1.get());

	auto nflogLayer = nflogPacket.getLayerOfType<pcpp::NflogLayer>();
	PTF_ASSERT_NOT_NULL(nflogLayer);
	PTF_ASSERT_EQUAL(nflogLayer->getHeaderLen(), 8);
	auto dnsLayer = nflogPacket.getLayerOfType<pcpp::DnsLayer>();
	PTF_ASSERT_NOT_NULL(dnsLayer);

	// Shorten the packet and then extend it by fewer bytes than were removed. The NFULA_PAYLOAD TLV length is stale
	// at this point, which must not change the header length of the NFLOG layer
	PTF_ASSERT_TRUE(dnsLayer->removeQuery("abcdefg.domain.example.com", true));
	PTF_ASSERT_NOT_NULL(dnsLayer->addQuery("abcdef.ghijkl.mnopqr.com", pcpp::DNS_TYPE_A, pcpp::DNS_CLASS_IN));

	PTF_ASSERT_EQUAL(nflogLayer->getHeaderLen(), 8);
	auto ipLayer = nflogPacket.getLayerOfType<pcpp::IPv4Layer>();
	PTF_ASSERT_NOT_NULL(ipLayer);
	PTF_ASSERT_TRUE(ipLayer->getData() == nflogLayer->getData() + 8);
	PTF_ASSERT_EQUAL(ipLayer->getHeaderLen(), 20);
	PTF_ASSERT_EQUAL(ipLayer->getDataLen(), 70);
	PTF_ASSERT_EQUAL(dnsLayer->getQueryCount(), 1);
	PTF_ASSERT_EQUAL(dnsLayer->getFirstQuery()->getName(), "abcdef.ghijkl.mnopqr.com");

	nflogPacket.computeCalculateFields();

	// the payload TLV length is updated according to the encapsulated data
	PTF_ASSERT_EQUAL(pcpp::byteArrayToHexString(nflogLayer->getData() + 4, 4), "4a000900");
	PTF_ASSERT_EQUAL(nflogLayer->getHeaderLen(), 8);

	// re-parse the edited packet
	pcpp::RawPacket editedRawPacket(nflogPacket.getRawPacket()->getRawData(),
	                                nflogPacket.getRawPacket()->getRawDataLen(), timeval{}, false,
	                                pcpp::LINKTYPE_NFLOG);
	pcpp::Packet editedPacket(&editedRawPacket);
	PTF_ASSERT_TRUE(editedPacket.isPacketOfType(pcpp::NFLOG));
	PTF_ASSERT_TRUE(editedPacket.isPacketOfType(pcpp::IPv4));
	PTF_ASSERT_TRUE(editedPacket.isPacketOfType(pcpp::UDP));
	auto editedDnsLayer = editedPacket.getLayerOfType<pcpp::DnsLayer>();
	PTF_ASSERT_NOT_NULL(editedDnsLayer);
	PTF_ASSERT_EQUAL(editedDnsLayer->getQueryCount(), 1);
	PTF_ASSERT_EQUAL(editedDnsLayer->getFirstQuery()->getName(), "abcdef.ghijkl.mnopqr.com");

	// an unmodified packet keeps the original payload TLV length, which doesn't include the alignment padding
	auto rawPacket2 = pcpp_tests::utils::createPacketFromHexResource(
	    "PacketExamples/nflogPacket.dat", pcpp_tests::utils::PacketFactory(pcpp::LINKTYPE_NFLOG));
	std::vector<uint8_t> originalData(rawPacket2->getRawData(), rawPacket2->getRawData() + rawPacket2->getRawDataLen());
	pcpp::Packet unmodifiedPacket(rawPacket2.get());
	unmodifiedPacket.computeCalculateFields();
	PTF_ASSERT_BUF_COMPARE(unmodifiedPacket.getRawPacket()->getRawData(), originalData.data(), originalData.size());
}

PTF_TEST_CASE(NflogPacketPayloadTlvBoundaryTest)
{
	// NFLOG header of an IPv4 packet: family = 2, version = 0, resource ID = 42
	const std::string nflogHeaderHex = "0200002a";

	struct BoundaryTestCase
	{
		std::string description;
		std::string tlvsHex;
		size_t expectedHeaderLen;
		size_t expectedPayloadLen;
	};

	const std::vector<BoundaryTestCase> testCases = {
		{ "NFLOG header only",		                                 "",                         4,  0 },
		// the value of the NFULA_MARK TLV looks like the length and type of a NFULA_PAYLOAD TLV
		{ "no payload TLV",		                                    "0800020008000900",         12, 0 },
		{ "payload TLV of size 4 as the last record",                  "04000900",                 8,  0 },
		{ "payload TLV of size 4 followed by another TLV",             "040009000800020000000001", 8,  0 },
		{ "payload TLV of size 0 followed by data",                    "000009004500001400000000", 8,  0 },
		{ "payload TLV with 1 byte of data without alignment padding", "05000900ab",               8,  1 },
	};

	for (const auto& testCase : testCases)
	{
		PTF_PRINT_VERBOSE("Test case: " << testCase.description);

		std::vector<uint8_t> buffer((nflogHeaderHex.size() + testCase.tlvsHex.size()) / 2);
		pcpp::hexStringToByteArray(nflogHeaderHex + testCase.tlvsHex, buffer.data(), buffer.size());

		pcpp::RawPacket rawPacket(buffer.data(), static_cast<int>(buffer.size()), timeval{}, false,
		                          pcpp::LINKTYPE_NFLOG);
		pcpp::Packet packet(&rawPacket);

		auto nflogLayer = packet.getLayerOfType<pcpp::NflogLayer>();
		PTF_ASSERT_NOT_NULL(nflogLayer);
		PTF_ASSERT_EQUAL(nflogLayer->getHeaderLen(), testCase.expectedHeaderLen);

		if (testCase.expectedPayloadLen == 0)
		{
			PTF_ASSERT_NULL(nflogLayer->getNextLayer());
		}
		else
		{
			PTF_ASSERT_NOT_NULL(nflogLayer->getNextLayer());
			PTF_ASSERT_EQUAL(nflogLayer->getNextLayer()->getProtocol(), pcpp::GenericPayload, enum);
			PTF_ASSERT_EQUAL(nflogLayer->getNextLayer()->getDataLen(), testCase.expectedPayloadLen);
		}
	}
}
