#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "EndianPortable.h"
#include "Logger.h"
#include "Packet.h"
#include "ArpLayer.h"
#include "VlanLayer.h"
#include "MplsLayer.h"
#include "VxlanLayer.h"
#include "PayloadLayer.h"
#include "UdpLayer.h"
#include "SystemUtils.h"
#include <string>
#include <tuple>
#include <vector>

using pcpp_tests::utils::createPacketAndBufferFromHexResource;
using pcpp_tests::utils::createPacketFromHexResource;

PTF_TEST_CASE(VlanParseAndCreation)
{
	for (int vid = 0; vid < 4096 * 2; vid++)
	{
		for (int prio = 0; prio < 8 * 2; prio++)
		{
			for (int cfi = 0; cfi < 2 * 2; cfi++)  // true or false
			{
				pcpp::VlanLayer testVlanLayer(vid, cfi, prio, PCPP_ETHERTYPE_VLAN);
				PTF_ASSERT_EQUAL(testVlanLayer.getVlanID(), (vid & 0xFFF));
				PTF_ASSERT_EQUAL(testVlanLayer.getPriority(), (prio & 7));
				PTF_ASSERT_EQUAL(testVlanLayer.getCFI(), (cfi != 0));
			}
		}
	}

	auto rawPacketAndBuf1 = createPacketAndBufferFromHexResource("PacketExamples/ArpRequestWithVlan.dat");
	auto& resource1 = rawPacketAndBuf1.resourceBuffer;
	auto& rawPacket1 = rawPacketAndBuf1.packet;

	pcpp::Packet arpWithVlan(rawPacket1.get());

	pcpp::VlanLayer* firstVlanLayerPtr = arpWithVlan.getLayerOfType<pcpp::VlanLayer>();
	PTF_ASSERT_NOT_NULL(firstVlanLayerPtr);
	pcpp::VlanLayer* secondVlanLayerPtr = arpWithVlan.getNextLayerOfType<pcpp::VlanLayer>(firstVlanLayerPtr);
	PTF_ASSERT_EQUAL(firstVlanLayerPtr->getVlanID(), 666);
	PTF_ASSERT_EQUAL(firstVlanLayerPtr->getCFI(), 1);
	PTF_ASSERT_EQUAL(firstVlanLayerPtr->getPriority(), 5);
	PTF_ASSERT_NOT_NULL(secondVlanLayerPtr);
	PTF_ASSERT_EQUAL(secondVlanLayerPtr->getVlanID(), 200);
	PTF_ASSERT_EQUAL(secondVlanLayerPtr->getCFI(), 0);
	PTF_ASSERT_EQUAL(secondVlanLayerPtr->getPriority(), 2);
	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		secondVlanLayerPtr->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"VLAN","protocolId":9,"length":4,"vlanID":200,"cfi":0,"priority":2,"etherType":2054})");
	}

	pcpp::MacAddress macSrc("ca:03:0d:b4:00:1c");
	pcpp::MacAddress macDest("ff:ff:ff:ff:ff:ff");
	// Don't set EtherType for EthLayer and the first VlanLayer,
	// they will be set automatically by computeCalculateFields()
	pcpp::EthLayer ethLayer(macSrc, macDest);
	pcpp::VlanLayer firstVlanLayer(666, 1, 5);
	pcpp::VlanLayer secondVlanLayer(200, 0, 2, PCPP_ETHERTYPE_ARP);
	pcpp::ArpLayer arpLayer(
	    pcpp::ArpRequest(macSrc, pcpp::IPv4Address("192.168.2.200"), pcpp::IPv4Address("192.168.2.254")));
	pcpp::Packet arpWithVlanNew(1);
	PTF_ASSERT_TRUE(arpWithVlanNew.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(arpWithVlanNew.addLayer(&firstVlanLayer));
	PTF_ASSERT_TRUE(arpWithVlanNew.addLayer(&secondVlanLayer));
	PTF_ASSERT_TRUE(arpWithVlanNew.addLayer(&arpLayer));

	arpWithVlanNew.computeCalculateFields();

	PTF_ASSERT_EQUAL(arpWithVlanNew.getRawPacket()->getRawDataLen(), resource1.length);
	PTF_ASSERT_BUF_COMPARE(arpWithVlanNew.getRawPacket()->getRawData(), resource1.data.get(), resource1.length);
}  // VlanParseAndCreation

PTF_TEST_CASE(QinQ802_1adParse)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/QinQ_802.1_AD.dat");
	pcpp::Packet qinq8021adPacket(rawPacket1.get());

	pcpp::VlanLayer* firstVlanLayerPtr = qinq8021adPacket.getLayerOfType<pcpp::VlanLayer>();
	PTF_ASSERT_NOT_NULL(firstVlanLayerPtr);
	pcpp::VlanLayer* secondVlanLayerPtr = qinq8021adPacket.getNextLayerOfType<pcpp::VlanLayer>(firstVlanLayerPtr);
	PTF_ASSERT_EQUAL(firstVlanLayerPtr->getVlanID(), 30);
	PTF_ASSERT_EQUAL(firstVlanLayerPtr->getCFI(), 0);
	PTF_ASSERT_EQUAL(firstVlanLayerPtr->getPriority(), 0);
	PTF_ASSERT_NOT_NULL(secondVlanLayerPtr);
	PTF_ASSERT_EQUAL(secondVlanLayerPtr->getVlanID(), 100);
	PTF_ASSERT_EQUAL(secondVlanLayerPtr->getCFI(), 0);
	PTF_ASSERT_EQUAL(secondVlanLayerPtr->getPriority(), 0);
	PTF_ASSERT_NOT_NULL(secondVlanLayerPtr->getNextLayer());
	PTF_ASSERT_EQUAL(secondVlanLayerPtr->getNextLayer()->getProtocol(), pcpp::IPv4, enum);
}  // QinQ802_1adParse

PTF_TEST_CASE(TruncatedArpAndVlanPayloadTest)
{
	using TruncatedPackets = std::vector<std::tuple<std::string, pcpp::LinkLayerType>>;

	// A protocol identifier alone must not create an ARP layer when its header is truncated.
	const TruncatedPackets truncatedArpPackets = {
		{ "PacketExamples/TruncatedArpVlan.dat", pcpp::LINKTYPE_ETHERNET   },
		{ "PacketExamples/TruncatedArpSll.dat",  pcpp::LINKTYPE_LINUX_SLL  },
		{ "PacketExamples/TruncatedArpSll2.dat", pcpp::LINKTYPE_LINUX_SLL2 },
	};
	for (const auto& testCase : truncatedArpPackets)
	{
		auto rawPacket =
		    createPacketFromHexResource(std::get<0>(testCase), pcpp_tests::utils::PacketFactory(std::get<1>(testCase)));
		pcpp::Packet packet(rawPacket.get());
		PTF_ASSERT_NULL(packet.getLayerOfType<pcpp::ArpLayer>());
		PTF_ASSERT_NOT_NULL(packet.getLayerOfType<pcpp::PayloadLayer>());
	}

	// The same goes for a VLAN layer that follows Linux cooked v1/v2 or GRE.
	const TruncatedPackets truncatedVlanPackets = {
		{ "PacketExamples/TruncatedVlanSll.dat",  pcpp::LINKTYPE_LINUX_SLL  },
		{ "PacketExamples/TruncatedVlanSll2.dat", pcpp::LINKTYPE_LINUX_SLL2 },
		{ "PacketExamples/TruncatedVlanGre.dat",  pcpp::LINKTYPE_ETHERNET   },
	};
	for (const auto& testCase : truncatedVlanPackets)
	{
		auto rawPacket =
		    createPacketFromHexResource(std::get<0>(testCase), pcpp_tests::utils::PacketFactory(std::get<1>(testCase)));
		pcpp::Packet packet(rawPacket.get());
		PTF_ASSERT_NULL(packet.getLayerOfType<pcpp::VlanLayer>());
		PTF_ASSERT_NOT_NULL(packet.getLayerOfType<pcpp::PayloadLayer>());
	}

	// A truncated VLAN layer behind a valid VLAN layer becomes a payload layer.
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/TruncatedVlanVlan.dat");
		pcpp::Packet packet(rawPacket.get());
		auto* firstVlan = packet.getLayerOfType<pcpp::VlanLayer>();
		PTF_ASSERT_NOT_NULL(firstVlan);
		PTF_ASSERT_NULL(packet.getNextLayerOfType<pcpp::VlanLayer>(firstVlan));
		auto* nextLayer = firstVlan->getNextLayer();
		PTF_ASSERT_NOT_NULL(nextLayer);
		PTF_ASSERT_EQUAL(nextLayer->getProtocol(), pcpp::GenericPayload, enum);
	}

	// A truncated ARP layer behind a valid VLAN layer becomes a payload layer.
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/TruncatedArpVlan.dat");
		pcpp::Packet packet(rawPacket.get());
		auto* vlan = packet.getLayerOfType<pcpp::VlanLayer>();
		PTF_ASSERT_NOT_NULL(vlan);
		auto* nextLayer = vlan->getNextLayer();
		PTF_ASSERT_NOT_NULL(nextLayer);
		PTF_ASSERT_EQUAL(nextLayer->getProtocol(), pcpp::GenericPayload, enum);
	}
}  // TruncatedArpAndVlanPayloadTest

PTF_TEST_CASE(MplsLayerTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/MplsPackets1.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/MplsPackets2.dat");

	pcpp::Packet mplsPacket1(rawPacket1.get());
	pcpp::Packet mplsPacket2(rawPacket2.get());

	pcpp::MplsLayer* mplsLayer = mplsPacket1.getLayerOfType<pcpp::MplsLayer>();
	PTF_ASSERT_NOT_NULL(mplsLayer);

	PTF_ASSERT_EQUAL(mplsLayer->getTTL(), 126);
	PTF_ASSERT_TRUE(mplsLayer->isBottomOfStack());
	PTF_ASSERT_EQUAL(mplsLayer->getExperimentalUseValue(), 0);
	PTF_ASSERT_EQUAL(mplsLayer->getMplsLabel(), 16000);
	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		mplsLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"MPLS","protocolId":14,"length":4,"label":16000,"ttl":126,"isBottomOfStack":true,"experimentalUseValue":0})");
	}

	PTF_ASSERT_NOT_NULL(mplsLayer->getNextLayer());
	PTF_ASSERT_EQUAL(mplsLayer->getNextLayer()->getProtocol(), pcpp::IPv4, enum);

	mplsLayer = mplsPacket2.getLayerOfType<pcpp::MplsLayer>();
	PTF_ASSERT_NOT_NULL(mplsLayer);

	PTF_ASSERT_EQUAL(mplsLayer->getTTL(), 254);
	PTF_ASSERT_FALSE(mplsLayer->isBottomOfStack());
	PTF_ASSERT_EQUAL(mplsLayer->getExperimentalUseValue(), 0);
	PTF_ASSERT_EQUAL(mplsLayer->getMplsLabel(), 18);

	mplsLayer = mplsPacket2.getNextLayerOfType<pcpp::MplsLayer>(mplsLayer);
	PTF_ASSERT_NOT_NULL(mplsLayer);

	PTF_ASSERT_EQUAL(mplsLayer->getTTL(), 255);
	PTF_ASSERT_TRUE(mplsLayer->isBottomOfStack());
	PTF_ASSERT_EQUAL(mplsLayer->getExperimentalUseValue(), 0);
	PTF_ASSERT_EQUAL(mplsLayer->getMplsLabel(), 16);

	PTF_ASSERT_NOT_NULL(mplsLayer->getNextLayer());
	PTF_ASSERT_EQUAL(mplsLayer->getNextLayer()->getProtocol(), pcpp::GenericPayload, enum);

	mplsLayer->setBottomOfStack(true);
	PTF_ASSERT_TRUE(mplsLayer->setExperimentalUseValue(6));
	mplsLayer->setTTL(111);
	PTF_ASSERT_TRUE(mplsLayer->setMplsLabel(100'000));
	uint8_t expectedResult[4] = { 0x18, 0x6A, 0x0d, 0x6f };
	PTF_ASSERT_BUF_COMPARE(mplsLayer->getData(), expectedResult, 4);
	PTF_ASSERT_EQUAL(mplsLayer->getTTL(), 111);
	PTF_ASSERT_EQUAL(mplsLayer->getMplsLabel(), 100'000);
	PTF_ASSERT_EQUAL(mplsLayer->getExperimentalUseValue(), 6);
	PTF_ASSERT_TRUE(mplsLayer->isBottomOfStack());

	pcpp::MplsLayer mplsLayer2(0xdff0f, 20, 7, false);
	uint8_t expectedResult2[4] = { 0xdf, 0xf0, 0xfe, 0x14 };
	PTF_ASSERT_BUF_COMPARE(mplsLayer2.getData(), expectedResult2, 4);

	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(mplsLayer->setMplsLabel(0xFFFFFF));
	}

	// create a new packet with MPLS
	pcpp::EthLayer eth1(*mplsPacket2.getLayerOfType<pcpp::EthLayer>());
	pcpp::MplsLayer mpls1(5000, 254, 0, true);
	pcpp::MplsLayer mpls2(18, 254, 0, true);
	pcpp::EthLayer eth2(*mplsPacket2.getLayerOfType<pcpp::EthLayer>());
	pcpp::PayloadLayer payload("00000000");
	pcpp::Packet newMplsPacket;
	newMplsPacket.addLayer(&eth1);
	newMplsPacket.addLayer(&mpls1);
	newMplsPacket.addLayer(&mpls2);
	newMplsPacket.addLayer(&payload);
	newMplsPacket.addLayer(&eth2);
	newMplsPacket.computeCalculateFields();
	mplsLayer = newMplsPacket.getLayerOfType<pcpp::MplsLayer>();
	PTF_ASSERT_EQUAL(mplsLayer->getMplsLabel(), 5000);
	PTF_ASSERT_EQUAL(mplsLayer->getExperimentalUseValue(), 0);
	PTF_ASSERT_FALSE(mplsLayer->isBottomOfStack());
	mplsLayer = newMplsPacket.getNextLayerOfType<pcpp::MplsLayer>(mplsLayer);
	PTF_ASSERT_EQUAL(mplsLayer->getMplsLabel(), 18);
	PTF_ASSERT_EQUAL(mplsLayer->getExperimentalUseValue(), 0);
	PTF_ASSERT_TRUE(mplsLayer->isBottomOfStack());

	// Protocol identifiers alone must not create an MPLS layer when its four-byte header is truncated.
	const std::vector<std::tuple<std::string, pcpp::LinkLayerType>> truncatedMplsPackets = {
		{ "PacketExamples/TruncatedMplsVlan.dat", pcpp::LINKTYPE_ETHERNET   },
		{ "PacketExamples/TruncatedMplsSll.dat",  pcpp::LINKTYPE_LINUX_SLL  },
		{ "PacketExamples/TruncatedMplsSll2.dat", pcpp::LINKTYPE_LINUX_SLL2 },
		{ "PacketExamples/TruncatedMplsGre.dat",  pcpp::LINKTYPE_ETHERNET   },
	};
	for (const auto& testCase : truncatedMplsPackets)
	{
		auto rawPacket =
		    createPacketFromHexResource(std::get<0>(testCase), pcpp_tests::utils::PacketFactory(std::get<1>(testCase)));
		pcpp::Packet packet(rawPacket.get());
		PTF_ASSERT_NULL(packet.getLayerOfType<pcpp::MplsLayer>());
		PTF_ASSERT_NOT_NULL(packet.getLayerOfType<pcpp::PayloadLayer>());
	}

	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/TruncatedMplsStacked.dat");
		pcpp::Packet packet(rawPacket.get());
		auto* firstMpls = packet.getLayerOfType<pcpp::MplsLayer>();
		PTF_ASSERT_NOT_NULL(firstMpls);
		auto* nextLayer = firstMpls->getNextLayer();
		PTF_ASSERT_NOT_NULL(nextLayer);
		PTF_ASSERT_EQUAL(nextLayer->getProtocol(), pcpp::GenericPayload, enum);
	}
}  // MplsLayerTest

PTF_TEST_CASE(VxlanParsingAndCreationTest)
{
	auto rawPacketAndBuf1 = createPacketAndBufferFromHexResource("PacketExamples/Vxlan1.dat");
	auto& resource1 = rawPacketAndBuf1.resourceBuffer;
	auto& rawPacket1 = rawPacketAndBuf1.packet;

	auto resource2 = pcpp_tests::loadHexResourceToVector("PacketExamples/Vxlan2.dat");

	pcpp::Packet vxlanPacket(rawPacket1.get());

	// test vxlan parsing
	pcpp::VxlanLayer* vxlanLayer = vxlanPacket.getLayerOfType<pcpp::VxlanLayer>();
	PTF_ASSERT_NOT_NULL(vxlanLayer);
	PTF_ASSERT_EQUAL(vxlanLayer->getVNI(), 3'000'001);
	PTF_ASSERT_EQUAL(vxlanLayer->getVxlanHeader()->groupPolicyID, htobe16(100));
	PTF_ASSERT_EQUAL(vxlanLayer->getVxlanHeader()->dontLearnFlag, 1);
	PTF_ASSERT_EQUAL(vxlanLayer->getVxlanHeader()->gbpFlag, 1);
	PTF_ASSERT_EQUAL(vxlanLayer->getVxlanHeader()->vniPresentFlag, 1);
	PTF_ASSERT_EQUAL(vxlanLayer->getVxlanHeader()->policyAppliedFlag, 1);
	PTF_ASSERT_NOT_NULL(vxlanLayer->getNextLayer());
	PTF_ASSERT_EQUAL(vxlanLayer->getNextLayer()->getProtocol(), pcpp::Ethernet, enum);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		vxlanLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"VXLAN","protocolId":26,"length":8,"validVNI":true,"groupPolicyID":100,"vni":3000001})");
	}

	// edit vxlan fields
	vxlanLayer->getVxlanHeader()->gbpFlag = 0;
	vxlanLayer->getVxlanHeader()->dontLearnFlag = 0;
	vxlanLayer->getVxlanHeader()->groupPolicyID = htobe16(32639);
	vxlanLayer->setVNI(300);

	vxlanPacket.computeCalculateFields();

	// verify edited fields
	PTF_ASSERT_EQUAL(vxlanPacket.getRawPacket()->getRawDataLen(), resource2.size());
	PTF_ASSERT_BUF_COMPARE(vxlanPacket.getRawPacket()->getRawData(), resource2.data(),
	                       vxlanPacket.getRawPacket()->getRawDataLen());

	// remove vxlan layer
	PTF_ASSERT_TRUE(vxlanPacket.removeLayer(pcpp::VXLAN));
	vxlanPacket.computeCalculateFields();

	// create new vxlan layer
	pcpp::VxlanLayer* newVxlanLayer = new pcpp::VxlanLayer(3'000'001, 100, true, true, true);
	PTF_ASSERT_TRUE(vxlanPacket.insertLayer(vxlanPacket.getLayerOfType<pcpp::UdpLayer>(), newVxlanLayer, true));

	// verify new vxlan layer
	PTF_ASSERT_EQUAL(vxlanPacket.getRawPacket()->getRawDataLen(), resource1.length);
	PTF_ASSERT_BUF_COMPARE(vxlanPacket.getRawPacket()->getRawData(), resource1.data.get(),
	                       vxlanPacket.getRawPacket()->getRawDataLen());
}  // VxlanParsingAndCreationTest
