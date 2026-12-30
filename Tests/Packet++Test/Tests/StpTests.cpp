#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "EndianPortable.h"
#include "GeneralUtils.h"
#include "SystemUtils.h"
#include "Packet.h"
#include "PayloadLayer.h"
#include "StpLayer.h"
#include <sstream>
#include <vector>

using pcpp_tests::utils::createPacketFromHexResource;

PTF_TEST_CASE(StpConfigurationParsingTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpConf.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::StpConfigurationBPDULayer* stpConfLayer = stpPacket.getLayerOfType<pcpp::StpConfigurationBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpConfLayer);
	auto* stpConfNextLayer = dynamic_cast<pcpp::PayloadLayer*>(stpConfLayer->getNextLayer());
	PTF_ASSERT_NOT_NULL(stpConfNextLayer);
	PTF_ASSERT_EQUAL(static_cast<const void*>(stpConfNextLayer->getData()),
	                 static_cast<const void*>(stpConfLayer->getLayerPayload()));
	PTF_ASSERT_EQUAL(stpConfNextLayer->getDataLen(), 8);
	const uint8_t expectedConfPadding[8] = { 0 };
	PTF_ASSERT_BUF_COMPARE(stpConfNextLayer->getData(), expectedConfPadding, sizeof(expectedConfPadding));

	// Stp Configuration Layer Tests
	PTF_ASSERT_EQUAL(stpConfLayer->getProtoId(), 0x0);
	PTF_ASSERT_EQUAL(stpConfLayer->getVersion(), 0x0);
	PTF_ASSERT_EQUAL(stpConfLayer->getType(), 0x0);
	PTF_ASSERT_EQUAL(stpConfLayer->getFlag(), 0x0);
	PTF_ASSERT_EQUAL(stpConfLayer->getRootId(), 0x8064001c0e877800);
	PTF_ASSERT_EQUAL(stpConfLayer->getRootPriority(), 32768);
	PTF_ASSERT_EQUAL(stpConfLayer->getRootSystemIDExtension(), 100);
	PTF_ASSERT_EQUAL(stpConfLayer->getRootSystemID(), pcpp::MacAddress("00:1c:0e:87:78:00"));
	PTF_ASSERT_EQUAL(stpConfLayer->getPathCost(), 0x4);
	PTF_ASSERT_EQUAL(stpConfLayer->getBridgeId(), 0x8064001c0e878500);
	PTF_ASSERT_EQUAL(stpConfLayer->getBridgePriority(), 32768);
	PTF_ASSERT_EQUAL(stpConfLayer->getBridgeSystemIDExtension(), 100);
	PTF_ASSERT_EQUAL(stpConfLayer->getBridgeSystemID(), pcpp::MacAddress("00:1c:0e:87:85:00"));
	PTF_ASSERT_EQUAL(stpConfLayer->getPortId(), 0x8004);
	PTF_ASSERT_EQUAL(stpConfLayer->getMessageAge(), 1);
	PTF_ASSERT_EQUAL(stpConfLayer->getMaximumAge(), 20);
	PTF_ASSERT_EQUAL(stpConfLayer->getTransmissionInterval(), 2);
	PTF_ASSERT_EQUAL(stpConfLayer->getForwardDelay(), 15);

	PTF_ASSERT_EQUAL(stpConfLayer->toString(), "Spanning Tree Configuration");

	{
		std::ostringstream output;
		pcpp::JsonSerializer serializer(output);
		stpConfLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    output.str(),
		    R"({"protocolName":"STP","protocolId":43,"length":35,"protoId":0,"version":0,"type":0,"flags":0,)"
		    R"("rootId":{"priority":32768,"systemIdExtension":100,"systemId":"00:1c:0e:87:78:00"},"pathCost":4,)"
		    R"("bridgeId":{"priority":32768,"systemIdExtension":100,"systemId":"00:1c:0e:87:85:00"},"portId":32772,)"
		    R"("messageAge":1,"maximumAge":20,"transmissionInterval":2,"forwardDelay":15})");
	}
}  // StpConfigurationParsingTests

PTF_TEST_CASE(StpConfigurationCreationTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpConf.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::StpConfigurationBPDULayer* stpConfLayerTgt = stpPacket.getLayerOfType<pcpp::StpConfigurationBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpConfLayerTgt);

	pcpp::StpConfigurationBPDULayer stpConfLayer;

	stpConfLayer.setFlag(0x0);
	stpConfLayer.setRootId(0x8064001c0e877800);
	stpConfLayer.setRootPriority(32768);
	stpConfLayer.setRootSystemIDExtension(100);
	stpConfLayer.setRootSystemID(pcpp::MacAddress("00:1c:0e:87:78:00"));
	stpConfLayer.setPathCost(0x4);
	stpConfLayer.setBridgeId(0x8064001c0e878500);
	stpConfLayer.setPortId(0x8004);
	stpConfLayer.setMessageAge(1);
	stpConfLayer.setMaximumAge(20);
	stpConfLayer.setTransmissionInterval(2);
	stpConfLayer.setForwardDelay(15);

	PTF_ASSERT_BUF_COMPARE(stpConfLayer.getData(), stpConfLayerTgt->getData(), stpConfLayer.getHeaderLen());
}  // StpConfigurationCreationTests

PTF_TEST_CASE(StpConfigurationEditTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	// Read base packet
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpConf.dat");
	pcpp::Packet stpPacket1(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket1.isPacketOfType(pcpp::STP));

	pcpp::StpConfigurationBPDULayer* stpConfLayerOrig = stpPacket1.getLayerOfType<pcpp::StpConfigurationBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpConfLayerOrig);

	// Read target packet
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/StpConfEdit1.dat");
	pcpp::Packet stpPacket2(rawPacket2.get());
	PTF_ASSERT_TRUE(stpPacket2.isPacketOfType(pcpp::STP));

	pcpp::StpConfigurationBPDULayer* stpConfLayerTgt1 = stpPacket2.getLayerOfType<pcpp::StpConfigurationBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpConfLayerTgt1);

	// Set fields
	stpConfLayerOrig->setFlag(0x13);
	stpConfLayerOrig->setRootId(0x1122334455667788);
	stpConfLayerOrig->setPathCost(0x7);
	stpConfLayerOrig->setBridgeId(0xab12348765998877);
	stpConfLayerOrig->setPortId(0x1111);
	stpConfLayerOrig->setMessageAge(7);
	stpConfLayerOrig->setMaximumAge(12);
	stpConfLayerOrig->setTransmissionInterval(3);
	stpConfLayerOrig->setForwardDelay(9);

	PTF_ASSERT_BUF_COMPARE(stpConfLayerOrig->getData(), stpConfLayerTgt1->getData(), stpConfLayerOrig->getHeaderLen());

	auto rawPacket3 = createPacketFromHexResource("PacketExamples/StpConfEdit2.dat");
	pcpp::Packet stpPacket3(rawPacket3.get());
	PTF_ASSERT_TRUE(stpPacket3.isPacketOfType(pcpp::STP));

	pcpp::StpConfigurationBPDULayer* stpConfLayerTgt2 = stpPacket3.getLayerOfType<pcpp::StpConfigurationBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpConfLayerTgt2);

	// Set fields
	stpConfLayerOrig->setRootSystemID("AA:BB:CC:DD:EE:FF");
	stpConfLayerOrig->setRootPriority(20480);
	stpConfLayerOrig->setRootSystemIDExtension(7);

	stpConfLayerOrig->setBridgePriority(28672);
	stpConfLayerOrig->setBridgeSystemIDExtension(11);
	stpConfLayerOrig->setBridgeSystemID("FF:EE:DD:CC:BB:AA");

	PTF_ASSERT_BUF_COMPARE(stpConfLayerOrig->getData(), stpConfLayerTgt2->getData(), stpConfLayerOrig->getHeaderLen());
}  // StpConfigurationEditTests

PTF_TEST_CASE(StpTopologyChangeParsingTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpTcn.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::StpTopologyChangeBPDULayer* stpTopologyLayer = stpPacket.getLayerOfType<pcpp::StpTopologyChangeBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpTopologyLayer);
	auto* stpTcnNextLayer = dynamic_cast<pcpp::PayloadLayer*>(stpTopologyLayer->getNextLayer());
	PTF_ASSERT_NOT_NULL(stpTcnNextLayer);
	PTF_ASSERT_EQUAL(static_cast<const void*>(stpTcnNextLayer->getData()),
	                 static_cast<const void*>(stpTopologyLayer->getLayerPayload()));
	PTF_ASSERT_EQUAL(stpTcnNextLayer->getDataLen(), 39);
	const uint8_t expectedTcnPadding[39] = { 0 };
	PTF_ASSERT_BUF_COMPARE(stpTcnNextLayer->getData(), expectedTcnPadding, sizeof(expectedTcnPadding));

	// Stp Topology Change Layer Tests
	PTF_ASSERT_EQUAL(stpTopologyLayer->getProtoId(), 0x0);
	PTF_ASSERT_EQUAL(stpTopologyLayer->getVersion(), 0x0);
	PTF_ASSERT_EQUAL(stpTopologyLayer->getType(), 0x80);

	PTF_ASSERT_EQUAL(stpTopologyLayer->toString(), "Spanning Tree Topology Change Notification");

	{
		std::ostringstream output;
		pcpp::JsonSerializer serializer(output);
		stpTopologyLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(output.str(),
		                 R"({"protocolName":"STP","protocolId":43,"length":4,"protoId":0,"version":0,"type":128})");
	}
}  // StpTopologyChangeParsingTests

PTF_TEST_CASE(StpTopologyChangeCreationTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpTcn.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::StpTopologyChangeBPDULayer* stpTopologyLayerTgt =
	    stpPacket.getLayerOfType<pcpp::StpTopologyChangeBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpTopologyLayerTgt);

	pcpp::StpTopologyChangeBPDULayer stpTopologyLayer;

	PTF_ASSERT_BUF_COMPARE(stpTopologyLayer.getData(), stpTopologyLayerTgt->getData(), stpTopologyLayer.getHeaderLen());
}  // StpTopologyChangeCreationTests

PTF_TEST_CASE(StpTopologyChangeEditTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	// Read base packet
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpTcn.dat");
	pcpp::Packet stpPacket1(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket1.isPacketOfType(pcpp::STP));

	pcpp::StpTopologyChangeBPDULayer* stpTopologyLayerOrig =
	    stpPacket1.getLayerOfType<pcpp::StpTopologyChangeBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpTopologyLayerOrig);

	// Read target packet
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/StpTopologyEdit.dat");
	pcpp::Packet stpPacket2(rawPacket2.get());
	PTF_ASSERT_TRUE(stpPacket2.isPacketOfType(pcpp::STP));

	pcpp::StpTopologyChangeBPDULayer* stpTopologyLayerTgt =
	    stpPacket2.getLayerOfType<pcpp::StpTopologyChangeBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpTopologyLayerTgt);

	// Set fields
	stpTopologyLayerOrig->setProtoId(0xaa);
	stpTopologyLayerOrig->setVersion(0x13);

	PTF_ASSERT_BUF_COMPARE(stpTopologyLayerOrig->getData(), stpTopologyLayerTgt->getData(),
	                       stpTopologyLayerOrig->getHeaderLen());
}  // StpTopologyChangeEditTests

PTF_TEST_CASE(RapidStpParsingTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpRapid.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::RapidStpLayer* stpRapidLayer = stpPacket.getLayerOfType<pcpp::RapidStpLayer>();
	PTF_ASSERT_NOT_NULL(stpRapidLayer);
	PTF_ASSERT_NULL(stpRapidLayer->getNextLayer());

	// Rapid Stp Layer Tests
	PTF_ASSERT_EQUAL(stpRapidLayer->getProtoId(), 0x0);
	PTF_ASSERT_EQUAL(stpRapidLayer->getVersion(), 0x2);
	PTF_ASSERT_EQUAL(stpRapidLayer->getType(), 0x2);
	PTF_ASSERT_EQUAL(stpRapidLayer->getFlag(), 0x3d);
	PTF_ASSERT_EQUAL(stpRapidLayer->getRootId(), 0x6001000d65adf600);
	PTF_ASSERT_EQUAL(stpRapidLayer->getRootPriority(), 24576);
	PTF_ASSERT_EQUAL(stpRapidLayer->getRootSystemIDExtension(), 1);
	PTF_ASSERT_EQUAL(stpRapidLayer->getRootSystemID(), pcpp::MacAddress("00:0d:65:ad:f6:00"));
	PTF_ASSERT_EQUAL(stpRapidLayer->getPathCost(), 0x0a);
	PTF_ASSERT_EQUAL(stpRapidLayer->getBridgeId(), 0x8001000bfd860f00);
	PTF_ASSERT_EQUAL(stpRapidLayer->getBridgePriority(), 32768);
	PTF_ASSERT_EQUAL(stpRapidLayer->getBridgeSystemIDExtension(), 1);
	PTF_ASSERT_EQUAL(stpRapidLayer->getBridgeSystemID(), pcpp::MacAddress("00:0b:fd:86:0f:00"));
	PTF_ASSERT_EQUAL(stpRapidLayer->getPortId(), 0x8001);
	PTF_ASSERT_EQUAL(stpRapidLayer->getMessageAge(), 1);
	PTF_ASSERT_EQUAL(stpRapidLayer->getMaximumAge(), 20);
	PTF_ASSERT_EQUAL(stpRapidLayer->getTransmissionInterval(), 2);
	PTF_ASSERT_EQUAL(stpRapidLayer->getForwardDelay(), 15);
	PTF_ASSERT_EQUAL(stpRapidLayer->getVersion1Len(), 0);

	PTF_ASSERT_EQUAL(stpRapidLayer->toString(), "Rapid Spanning Tree");

	{
		std::ostringstream output;
		pcpp::JsonSerializer serializer(output);
		stpRapidLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    output.str(),
		    R"({"protocolName":"STP","protocolId":43,"length":36,"protoId":0,"version":2,"type":2,"flags":61,)"
		    R"("rootId":{"priority":24576,"systemIdExtension":1,"systemId":"00:0d:65:ad:f6:00"},"pathCost":10,)"
		    R"("bridgeId":{"priority":32768,"systemIdExtension":1,"systemId":"00:0b:fd:86:0f:00"},"portId":32769,)"
		    R"("messageAge":1,"maximumAge":20,"transmissionInterval":2,"forwardDelay":15,"version1Length":0})");
	}

	// Verify trailing payload after RSTP header starts past the RSTP header
	{
		const uint8_t trailingBytes[] = { 0xde, 0xad, 0xbe, 0xef };
		std::vector<uint8_t> extendedBuf(rawPacket1->getRawData(),
		                                 rawPacket1->getRawData() + rawPacket1->getRawDataLen());
		extendedBuf.insert(extendedBuf.end(), trailingBytes, trailingBytes + sizeof(trailingBytes));
		pcpp::RawPacket extendedRawPacket(extendedBuf.data(), static_cast<int>(extendedBuf.size()), time, false);
		pcpp::Packet extendedPacket(&extendedRawPacket);

		auto* rapidLayer = extendedPacket.getLayerOfType<pcpp::RapidStpLayer>();
		PTF_ASSERT_NOT_NULL(rapidLayer);
		auto* nextLayer = dynamic_cast<pcpp::PayloadLayer*>(rapidLayer->getNextLayer());
		PTF_ASSERT_NOT_NULL(nextLayer);
		PTF_ASSERT_EQUAL(static_cast<const void*>(nextLayer->getData()),
		                 static_cast<const void*>(rapidLayer->getLayerPayload()));
		PTF_ASSERT_EQUAL(nextLayer->getDataLen(), sizeof(trailingBytes));
		PTF_ASSERT_BUF_COMPARE(nextLayer->getData(), trailingBytes, sizeof(trailingBytes));
	}
}  // RapidStpParsingTests

PTF_TEST_CASE(RapidStpCreationTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpRapid.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::RapidStpLayer* stpRapidLayerTgt = stpPacket.getLayerOfType<pcpp::RapidStpLayer>();
	PTF_ASSERT_NOT_NULL(stpRapidLayerTgt);

	pcpp::RapidStpLayer stpRapidLayer;

	stpRapidLayer.setProtoId(0x0);
	stpRapidLayer.setVersion(0x2);
	stpRapidLayer.setType(0x2);
	stpRapidLayer.setFlag(0x3d);
	stpRapidLayer.setRootId(0x6001000d65adf600);
	stpRapidLayer.setPathCost(0x0a);
	stpRapidLayer.setBridgeId(0x8001000bfd860f00);
	stpRapidLayer.setPortId(0x8001);
	stpRapidLayer.setMessageAge(1);
	stpRapidLayer.setMaximumAge(20);
	stpRapidLayer.setTransmissionInterval(2);
	stpRapidLayer.setForwardDelay(15);
	stpRapidLayer.setVersion1Len(0);

	PTF_ASSERT_BUF_COMPARE(stpRapidLayer.getData(), stpRapidLayerTgt->getData(), stpRapidLayer.getHeaderLen());
}  // RapidStpCreationTests

PTF_TEST_CASE(RapidStpEditTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpRapid.dat");
	pcpp::Packet stpPacket1(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket1.isPacketOfType(pcpp::STP));

	pcpp::RapidStpLayer* stpRapidLayerOrig = stpPacket1.getLayerOfType<pcpp::RapidStpLayer>();
	PTF_ASSERT_NOT_NULL(stpRapidLayerOrig);

	// Read target packet
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/StpRapidEdit.dat");
	pcpp::Packet stpPacket2(rawPacket2.get());
	PTF_ASSERT_TRUE(stpPacket2.isPacketOfType(pcpp::STP));

	pcpp::RapidStpLayer* stpRapidLayerTgt = stpPacket2.getLayerOfType<pcpp::RapidStpLayer>();
	PTF_ASSERT_NOT_NULL(stpRapidLayerTgt);

	// Set fields
	stpRapidLayerOrig->setPortId(0x1234);
	stpRapidLayerOrig->setMessageAge(13);
	stpRapidLayerOrig->setMaximumAge(21);
	stpRapidLayerOrig->setTransmissionInterval(7);
	stpRapidLayerOrig->setForwardDelay(18);
	stpRapidLayerOrig->setVersion1Len(2);

	PTF_ASSERT_BUF_COMPARE(stpRapidLayerOrig->getData(), stpRapidLayerTgt->getData(), stpRapidLayerTgt->getHeaderLen());
}  // RapidStpEditTests

PTF_TEST_CASE(MultipleStpParsingTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpMultiple.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::MultipleStpLayer* stpMultipleLayer = stpPacket.getLayerOfType<pcpp::MultipleStpLayer>();
	PTF_ASSERT_NOT_NULL(stpMultipleLayer);
	PTF_ASSERT_NULL(stpMultipleLayer->getNextLayer());

	// Multiple Stp Tests
	PTF_ASSERT_EQUAL(stpMultipleLayer->getProtoId(), 0x0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getVersion(), 0x3);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getType(), 0x2);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getFlag(), 0x7c);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getRootId(), 0x8000000c305dd100);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getRootPriority(), 32768);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getRootSystemIDExtension(), 0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getRootSystemID(), pcpp::MacAddress("00:0c:30:5d:d1:00"));
	PTF_ASSERT_EQUAL(stpMultipleLayer->getPathCost(), 0x0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getBridgeId(), 0x8000000c305dd100);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getBridgePriority(), 32768);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getBridgeSystemIDExtension(), 0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getBridgeSystemID(), pcpp::MacAddress("00:0c:30:5d:d1:00"));
	PTF_ASSERT_EQUAL(stpMultipleLayer->getPortId(), 0x8005);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getMessageAge(), 0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getMaximumAge(), 20);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getTransmissionInterval(), 2);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getForwardDelay(), 15);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getVersion1Len(), 0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getVersion3Len(), 80);

	PTF_ASSERT_EQUAL(stpMultipleLayer->getMstConfigurationFormatSelector(), 0x0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getMstConfigurationName(), std::string());
	PTF_ASSERT_EQUAL(stpMultipleLayer->getMstConfigRevision(), 0x0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getCISTIrpc(), 200'000);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getCISTBridgeId(), 0x8000001aa197d180);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getCISTBridgePriority(), 32768);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getCISTBridgeSystemIDExtension(), 0);
	PTF_ASSERT_EQUAL(stpMultipleLayer->getCISTBridgeSystemID(), pcpp::MacAddress("00:1a:a1:97:d1:80"));
	PTF_ASSERT_EQUAL(stpMultipleLayer->getRemainingHopCount(), 19);

	PTF_ASSERT_EQUAL(stpMultipleLayer->getNumberOfMSTIConfMessages(), 1);

	pcpp::msti_conf_msg* ptrExtension = stpMultipleLayer->getMstiConfMessages();
	PTF_ASSERT_NOT_NULL(ptrExtension);

	PTF_ASSERT_EQUAL(ptrExtension->flags, 0x7c);
	PTF_ASSERT_EQUAL(ptrExtension->regionalRootId, be64toh(0x8005000c305dd100));
	PTF_ASSERT_EQUAL(ptrExtension->pathCost, be32toh(200'000));
	PTF_ASSERT_EQUAL(ptrExtension->bridgePriority, 8 << 4);
	PTF_ASSERT_EQUAL(ptrExtension->portPriority, 8 << 4);
	PTF_ASSERT_EQUAL(ptrExtension->remainingHops, 19);

	PTF_ASSERT_EQUAL(stpMultipleLayer->toString(), "Multiple Spanning Tree");

	{
		std::ostringstream output;
		pcpp::JsonSerializer serializer(output);
		stpMultipleLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    output.str(),
		    R"({"protocolName":"STP","protocolId":43,"length":36,"protoId":0,"version":3,"type":2,"flags":124,)"
		    R"("rootId":{"priority":32768,"systemIdExtension":0,"systemId":"00:0c:30:5d:d1:00"},"pathCost":0,)"
		    R"("bridgeId":{"priority":32768,"systemIdExtension":0,"systemId":"00:0c:30:5d:d1:00"},"portId":32773,)"
		    R"("messageAge":0,"maximumAge":20,"transmissionInterval":2,"forwardDelay":15,"version1Length":0,)"
		    R"("version3Length":80,"configFormatSelector":0,"configName":"","configRevision":0,)"
		    R"("configDigest":"55bf4e8a44b25d442868549c1bf7720f","cistInternalRootPathCost":200000,)"
		    R"("cistBridgeId":{"priority":32768,"systemIdExtension":0,"systemId":"00:1a:a1:97:d1:80"},"remainingHopCount":19})");
	}

	const auto fields = pcpp::MultipleStpLayer::SerializedFields::all();
	const auto baseFieldCount = pcpp::Layer::SerializedFields::all().size();
	PTF_ASSERT_EQUAL(fields.size(), baseFieldCount + 21);
	size_t identifierCount = 0;
	for (size_t i = baseFieldCount; i < fields.size(); ++i)
	{
		PTF_ASSERT_EQUAL(fields[i].id, pcpp::Layer::SerializedFields::MaxID + i - baseFieldCount + 1);
		if (fields[i].hasChildren())
		{
			++identifierCount;
			const auto children = fields[i].getChildren();
			PTF_ASSERT_EQUAL(children.size(), 3);
			PTF_ASSERT_EQUAL(children[0].name, "priority");
			PTF_ASSERT_EQUAL(children[1].name, "systemIdExtension");
			PTF_ASSERT_EQUAL(children[2].name, "systemId");
			for (size_t j = 0; j < children.size(); ++j)
			{
				PTF_ASSERT_EQUAL(children[j].id, j);
			}
		}
	}
	PTF_ASSERT_EQUAL(identifierCount, 3);

	auto rawPacketWithoutConfig = createPacketFromHexResource("PacketExamples/StpMultipleWithoutConfig.dat");
	pcpp::Packet packetWithoutConfig(rawPacketWithoutConfig.get());
	auto* layerWithoutConfig = packetWithoutConfig.getLayerOfType<pcpp::MultipleStpLayer>();
	PTF_ASSERT_NOT_NULL(layerWithoutConfig);

	{
		std::ostringstream output;
		pcpp::JsonSerializer serializer(output);
		layerWithoutConfig->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    output.str(),
		    R"({"protocolName":"STP","protocolId":43,"length":36,"protoId":0,"version":3,"type":2,"flags":124,)"
		    R"("rootId":{"priority":32768,"systemIdExtension":0,"systemId":"00:0c:30:5d:d1:00"},"pathCost":0,)"
		    R"("bridgeId":{"priority":32768,"systemIdExtension":0,"systemId":"00:0c:30:5d:d1:00"},"portId":32773,)"
		    R"("messageAge":0,"maximumAge":20,"transmissionInterval":2,"forwardDelay":15,"version1Length":0,)"
		    R"("version3Length":64,"configFormatSelector":0,"configName":"Test Message","configRevision":0,)"
		    R"("configDigest":"00000000000000000000000000000000","cistInternalRootPathCost":200000,)"
		    R"("cistBridgeId":{"priority":32768,"systemIdExtension":0,"systemId":"00:1a:a1:97:d1:80"},"remainingHopCount":19})");
	}

	// Configuration names occupy the full 32-byte field when not null-terminated.
	layerWithoutConfig->setMstConfigurationName(std::string(32, 'A'));
	{
		std::ostringstream output;
		pcpp::JsonSerializer serializer(output);
		layerWithoutConfig->serialize(serializer);
		PTF_ASSERT_CONTAINS(output.str(), "\"configName\":\"" + std::string(32, 'A') + "\"");
	}

	// This layer is exactly sizeof(mstp_conf_bpdu) long, so it holds no MSTI configuration messages
	// regardless of what version3Len says
	PTF_ASSERT_EQUAL(layerWithoutConfig->getDataLen(), sizeof(pcpp::mstp_conf_bpdu));
	layerWithoutConfig->setVersion3Len(0);
	PTF_ASSERT_EQUAL(layerWithoutConfig->getNumberOfMSTIConfMessages(), 0);
	PTF_ASSERT_NULL(layerWithoutConfig->getMstiConfMessages());
	layerWithoutConfig->setVersion3Len(64 + 64 * 16);  // 64 MSTI messages that aren't in the packet
	PTF_ASSERT_EQUAL(layerWithoutConfig->getNumberOfMSTIConfMessages(), 0);
	PTF_ASSERT_NULL(layerWithoutConfig->getMstiConfMessages());
}  // MultipleStpParsingTests

PTF_TEST_CASE(MultipleStpCreationTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpMultipleWithoutConfig.dat");

	pcpp::Packet stpPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket.isPacketOfType(pcpp::STP));

	pcpp::MultipleStpLayer* stpMultipleLayerTgt = stpPacket.getLayerOfType<pcpp::MultipleStpLayer>();
	PTF_ASSERT_NOT_NULL(stpMultipleLayerTgt);

	pcpp::MultipleStpLayer stpMultipleLayer;

	stpMultipleLayer.setProtoId(0x0);
	stpMultipleLayer.setVersion(0x3);
	stpMultipleLayer.setType(0x2);
	stpMultipleLayer.setFlag(0x7c);
	stpMultipleLayer.setRootId(0x8000000c305dd100);
	stpMultipleLayer.setPathCost(0x0);
	stpMultipleLayer.setBridgeId(0x8000000c305dd100);
	stpMultipleLayer.setPortId(0x8005);
	stpMultipleLayer.setMessageAge(0);
	stpMultipleLayer.setMaximumAge(20);
	stpMultipleLayer.setTransmissionInterval(2);
	stpMultipleLayer.setForwardDelay(15);
	stpMultipleLayer.setVersion1Len(0);
	stpMultipleLayer.setVersion3Len(64);

	stpMultipleLayer.setMstConfigurationFormatSelector(0x0);
	stpMultipleLayer.setMstConfigurationName(std::string("Test Message"));
	stpMultipleLayer.setMstConfigRevision(0x0);
	stpMultipleLayer.setCISTIrpc(200'000);
	stpMultipleLayer.setCISTBridgeId(0x8000001aa197d180);
	stpMultipleLayer.setRemainingHopCount(19);

	PTF_ASSERT_EQUAL(stpMultipleLayer.getDataLen(), stpMultipleLayerTgt->getDataLen());
	PTF_ASSERT_BUF_COMPARE(stpMultipleLayer.getData(), stpMultipleLayerTgt->getData(), stpMultipleLayer.getDataLen());
}  // MultipleStpCreationTests

PTF_TEST_CASE(MultipleStpEditTests)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/StpMultiple.dat");
	pcpp::Packet stpPacket1(rawPacket1.get());
	PTF_ASSERT_TRUE(stpPacket1.isPacketOfType(pcpp::STP));

	// Read target packet
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/StpMultipleEdit1.dat");
	pcpp::Packet stpPacket2(rawPacket2.get());
	PTF_ASSERT_TRUE(stpPacket2.isPacketOfType(pcpp::STP));

	pcpp::RapidStpLayer* stpMultipleLayerTgt = stpPacket2.getLayerOfType<pcpp::RapidStpLayer>();
	PTF_ASSERT_NOT_NULL(stpMultipleLayerTgt);

	pcpp::MultipleStpLayer* stpMultipleLayerOrig = stpPacket1.getLayerOfType<pcpp::MultipleStpLayer>();
	PTF_ASSERT_NOT_NULL(stpMultipleLayerOrig);

	// Set fields
	stpMultipleLayerOrig->setVersion3Len(15);

	stpMultipleLayerOrig->setMstConfigurationFormatSelector(0x3);
	stpMultipleLayerOrig->setMstConfigurationName("Test String");
	stpMultipleLayerOrig->setMstConfigRevision(0x11);
	stpMultipleLayerOrig->setCISTIrpc(212'345);
	stpMultipleLayerOrig->setCISTBridgeId(0x7000003bb79180d1);
	stpMultipleLayerOrig->setRemainingHopCount(17);

	PTF_ASSERT_EQUAL(stpMultipleLayerOrig->getDataLen(), stpMultipleLayerTgt->getDataLen());
	PTF_ASSERT_BUF_COMPARE(stpMultipleLayerOrig->getData(), stpMultipleLayerTgt->getData(),
	                       stpMultipleLayerTgt->getDataLen());

	auto rawPacket3 = createPacketFromHexResource("PacketExamples/StpMultipleEdit2.dat");
	pcpp::Packet stpPacket3(rawPacket3.get());
	PTF_ASSERT_TRUE(stpPacket3.isPacketOfType(pcpp::STP));

	pcpp::StpConfigurationBPDULayer* stpMultipleLayerTgt2 =
	    stpPacket3.getLayerOfType<pcpp::StpConfigurationBPDULayer>();
	PTF_ASSERT_NOT_NULL(stpMultipleLayerTgt2);

	stpMultipleLayerOrig->setCISTBridgePriority(24576);
	stpMultipleLayerOrig->setCISTBridgeSystemIDExtension(5);
	stpMultipleLayerOrig->setCISTBridgeSystemID("FF:EE:DD:CC:BB:AA");

	PTF_ASSERT_EQUAL(stpMultipleLayerOrig->getDataLen(), stpMultipleLayerTgt2->getDataLen());
	PTF_ASSERT_BUF_COMPARE(stpMultipleLayerOrig->getData(), stpMultipleLayerTgt2->getData(),
	                       stpMultipleLayerTgt2->getDataLen());
}  // MultipleStpEditTests
