#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "EndianPortable.h"
#include "Packet.h"
#include "EthLayer.h"
#include "IPv4Layer.h"
#include "TcpLayer.h"
#include "BgpLayer.h"
#include "PayloadLayer.h"
#include "SystemUtils.h"
#include "Serializers.h"
#include <sstream>

using pcpp_tests::utils::createPacketAndBufferFromHexResource;
using pcpp_tests::utils::createPacketFromHexResource;

PTF_TEST_CASE(BgpLayerParsingTest)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/Bgp_keepalive.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/Bgp_open.dat");
	auto rawPacket3 = createPacketFromHexResource("PacketExamples/Bgp_notification.dat");
	auto rawPacket4 = createPacketFromHexResource("PacketExamples/Bgp_notification2.dat");
	auto rawPacket5 = createPacketFromHexResource("PacketExamples/Bgp_route-refresh.dat");
	auto rawPacket6 = createPacketFromHexResource("PacketExamples/Bgp_update1.dat");
	auto rawPacket7 = createPacketFromHexResource("PacketExamples/Bgp_update2.dat");

	// parse BGP KEEPALIVE message

	pcpp::Packet bgpKAPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(bgpKAPacket.isPacketOfType(pcpp::BGP));
	pcpp::BgpLayer* bgpLayer = bgpKAPacket.getLayerOfType<pcpp::BgpLayer>();
	pcpp::BgpKeepaliveMessageLayer* bgpKALayer = bgpKAPacket.getLayerOfType<pcpp::BgpKeepaliveMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpLayer);
	PTF_ASSERT_NOT_NULL(bgpKALayer);
	PTF_ASSERT_EQUAL(bgpLayer->getBgpMessageType(), pcpp::BgpLayer::Keepalive, enum);
	PTF_ASSERT_EQUAL(bgpKALayer->getBgpMessageType(), pcpp::BgpLayer::Keepalive, enum);
	PTF_ASSERT_EQUAL(bgpLayer->getHeaderLen(), 19);
	PTF_ASSERT_EQUAL(bgpKALayer->getHeaderLen(), 19);
	for (int ind = 0; ind < 16; ind++)
	{
		PTF_ASSERT_EQUAL(bgpKALayer->getKeepaliveHeader()->marker[ind], 0xff);
	}
	PTF_ASSERT_EQUAL(be16toh(bgpKALayer->getKeepaliveHeader()->length), 19);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		bgpKALayer->serialize(serializer);
		PTF_ASSERT_EQUAL(oss.str(), R"({"protocolName":"BGP","protocolId":34,"length":19,"messageType":"KEEPALIVE"})");
	}

	// parse BGP OPEN message

	pcpp::Packet bgpOpenPacket(rawPacket2.get());

	PTF_ASSERT_TRUE(bgpOpenPacket.isPacketOfType(pcpp::BGP));
	bgpLayer = bgpOpenPacket.getLayerOfType<pcpp::BgpLayer>();
	pcpp::BgpOpenMessageLayer* bgpOpenLayer = bgpOpenPacket.getLayerOfType<pcpp::BgpOpenMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpLayer);
	PTF_ASSERT_NOT_NULL(bgpOpenLayer);
	PTF_ASSERT_EQUAL(bgpLayer->getBgpMessageType(), pcpp::BgpLayer::Open, enum);
	PTF_ASSERT_EQUAL(bgpOpenLayer->getBgpMessageType(), pcpp::BgpLayer::Open, enum);
	PTF_ASSERT_EQUAL(bgpLayer->getHeaderLen(), 57);
	PTF_ASSERT_EQUAL(bgpOpenLayer->getHeaderLen(), 57);
	for (int ind = 0; ind < 16; ind++)
	{
		PTF_ASSERT_EQUAL(bgpOpenLayer->getOpenMsgHeader()->marker[ind], 0xff);
	}
	PTF_ASSERT_EQUAL(be16toh(bgpOpenLayer->getOpenMsgHeader()->myAutonomousSystem), 1);
	PTF_ASSERT_EQUAL(be16toh(bgpOpenLayer->getOpenMsgHeader()->holdTime), 180);
	PTF_ASSERT_EQUAL(bgpOpenLayer->getOpenMsgHeader()->optionalParameterLength, 28);
	PTF_ASSERT_EQUAL(bgpOpenLayer->getBgpId(), pcpp::IPv4Address("1.1.1.1"));
	PTF_ASSERT_EQUAL(bgpOpenLayer->getOptionalParametersLength(), 28);
	std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams;
	bgpOpenLayer->getOptionalParameters(optionalParams);
	PTF_ASSERT_EQUAL(optionalParams.size(), 5);
	uint8_t optParamsLength[5] = { 6, 2, 2, 2, 6 };
	int optParamsDataInedx[5] = { 3, 1, 0, 0, 5 };
	uint8_t optParamsData[5] = { 1, 0, 2, 0x46, 1 };
	for (int i = 0; i < 5; i++)
	{
		pcpp::BgpOpenMessageLayer::optional_parameter optParam = optionalParams[i];
		PTF_ASSERT_EQUAL(optParam.type, 2);
		PTF_ASSERT_EQUAL(optParam.length, optParamsLength[i]);
		PTF_ASSERT_EQUAL(optParam.value[optParamsDataInedx[i]], optParamsData[i]);
	}

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		bgpOpenLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"BGP","protocolId":34,"length":57,"messageType":"OPEN","version":4,"myAutonomousSystem":1,"holdTime":180,"bgpId":"1.1.1.1","optionalParameters":[)"
		    R"({"type":2,"length":6},{"type":2,"length":2},{"type":2,"length":2},{"type":2,"length":2},{"type":2,"length":6}]})");
	}

	// parse BGP NOTIFICATION message

	pcpp::Packet bgpNotificationPacket(rawPacket3.get());

	PTF_ASSERT_TRUE(bgpNotificationPacket.isPacketOfType(pcpp::BGP));
	pcpp::BgpNotificationMessageLayer* bgpNotificationLayer =
	    bgpNotificationPacket.getLayerOfType<pcpp::BgpNotificationMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpNotificationLayer);
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getBgpMessageType(), pcpp::BgpLayer::Notification, enum);
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getHeaderLen(), 146);
	for (int ind = 0; ind < 16; ind++)
	{
		PTF_ASSERT_EQUAL(bgpNotificationLayer->getNotificationMsgHeader()->marker[ind], 0xff);
	}
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getNotificationMsgHeader()->errorCode, 6);
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getNotificationMsgHeader()->errorSubCode, 2);
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getNotificationDataLen(), 125);

	std::string notificationDataAsHexString =
	    "7c4e54542077696c6c20706572666f726d206d61696e74656e616e6365206f6e207468697320726f757465722e20546869732069732074"
	    "7261636b656420696e205449434b45542d312d32343832343239342e20436f6e74616374206e6f63406e74742e6e657420666f72206d6f"
	    "726520696e666f726d6174696f6e2e";
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getNotificationDataAsHexString(), notificationDataAsHexString);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		bgpNotificationLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"BGP","protocolId":34,"length":146,"messageType":"NOTIFICATION","errorCode":6,"errorSubCode":2})");
	}

	pcpp::Packet bgpNotificationNoDataPacket(rawPacket4.get());

	PTF_ASSERT_TRUE(bgpNotificationNoDataPacket.isPacketOfType(pcpp::BGP));
	bgpNotificationLayer = bgpNotificationNoDataPacket.getLayerOfType<pcpp::BgpNotificationMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpNotificationLayer);
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getNotificationDataLen(), 0);
	PTF_ASSERT_NULL(bgpNotificationLayer->getNotificationData());
	PTF_ASSERT_EQUAL(bgpNotificationLayer->getNotificationDataAsHexString(), "");

	// parse BGP ROUTE-REFRESH message

	pcpp::Packet bgpRRPacket(rawPacket5.get());

	PTF_ASSERT_TRUE(bgpRRPacket.isPacketOfType(pcpp::BGP));
	pcpp::BgpRouteRefreshMessageLayer* bgpRRLayer = bgpRRPacket.getLayerOfType<pcpp::BgpRouteRefreshMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpRRLayer);
	PTF_ASSERT_EQUAL(bgpRRLayer->getBgpMessageType(), pcpp::BgpLayer::RouteRefresh, enum);
	PTF_ASSERT_EQUAL(bgpRRLayer->getHeaderLen(), 23);
	PTF_ASSERT_EQUAL(be16toh(bgpRRLayer->getRouteRefreshHeader()->afi), 1);
	PTF_ASSERT_EQUAL(bgpRRLayer->getRouteRefreshHeader()->safi, 1);
	PTF_ASSERT_EQUAL(bgpRRLayer->getRouteRefreshHeader()->reserved, 1);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		bgpRRLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"BGP","protocolId":34,"length":23,"messageType":"ROUTE-REFRESH","afi":1,"safi":1})");
	}

	// parse BGP UPDATE message with Withdrawn Routes

	pcpp::Packet bgpUpdatePacket1(rawPacket6.get());

	PTF_ASSERT_TRUE(bgpUpdatePacket1.isPacketOfType(pcpp::BGP));
	pcpp::BgpUpdateMessageLayer* bgpUpdateLayer = bgpUpdatePacket1.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpUpdateLayer);
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getBgpMessageType(), pcpp::BgpLayer::Update, enum);
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getHeaderLen(), 38);
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getWithdrawnRoutesLength(), 15);
	std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> withdrawnRoutes;
	bgpUpdateLayer->getWithdrawnRoutes(withdrawnRoutes);
	PTF_ASSERT_EQUAL(withdrawnRoutes.size(), 4);
	pcpp::BgpUpdateMessageLayer::prefix_and_ip wr = withdrawnRoutes[0];
	PTF_ASSERT_EQUAL(wr.prefix, 24);
	PTF_ASSERT_EQUAL(wr.ipAddr, pcpp::IPv4Address("40.1.1.0"));
	wr = withdrawnRoutes[1];
	PTF_ASSERT_EQUAL(wr.prefix, 24);
	PTF_ASSERT_EQUAL(wr.ipAddr, pcpp::IPv4Address("40.40.40.0"));
	wr = withdrawnRoutes[2];
	PTF_ASSERT_EQUAL(wr.prefix, 16);
	PTF_ASSERT_EQUAL(wr.ipAddr, pcpp::IPv4Address("103.103.0.0"));
	wr = withdrawnRoutes[3];
	PTF_ASSERT_EQUAL(wr.prefix, 24);
	PTF_ASSERT_EQUAL(wr.ipAddr, pcpp::IPv4Address("103.103.40.0"));
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getPathAttributesLength(), 0);
	std::vector<pcpp::BgpUpdateMessageLayer::path_attribute> pathAttributes;
	bgpUpdateLayer->getPathAttributes(pathAttributes);
	PTF_ASSERT_EQUAL(pathAttributes.size(), 0);
	PTF_ASSERT_NOT_NULL(bgpUpdateLayer->getNextLayer());
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getNextLayer()->getProtocol(), pcpp::BGP, enum);

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		bgpUpdateLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(), R"({"protocolName":"BGP","protocolId":34,"length":38,"messageType":"UPDATE","withdrawnRoutes":[)"
		               R"({"prefix":24,"ipAddr":"40.1.1.0"},{"prefix":24,"ipAddr":"40.40.40.0"},)"
		               R"({"prefix":16,"ipAddr":"103.103.0.0"},{"prefix":24,"ipAddr":"103.103.40.0"}],)"
		               R"("pathAttributes":[],"networkLayerReachabilityInfo":[]})");
	}

	// parse BGP UPDATE message with Path Attributes

	pcpp::Packet bgpUpdatePacket2(rawPacket7.get());

	PTF_ASSERT_TRUE(bgpUpdatePacket2.isPacketOfType(pcpp::BGP));
	bgpUpdateLayer = bgpUpdatePacket2.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpUpdateLayer);
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getBgpMessageType(), pcpp::BgpLayer::Update, enum);
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getHeaderLen(), 55);
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getWithdrawnRoutesLength(), 0);
	withdrawnRoutes.clear();
	bgpUpdateLayer->getWithdrawnRoutes(withdrawnRoutes);
	PTF_ASSERT_EQUAL(withdrawnRoutes.size(), 0);
	pathAttributes.clear();
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getPathAttributesLength(), 28);
	bgpUpdateLayer->getPathAttributes(pathAttributes);
	PTF_ASSERT_EQUAL(pathAttributes.size(), 3);
	pcpp::BgpUpdateMessageLayer::path_attribute pathAttr;
	pathAttr = pathAttributes[0];
	PTF_ASSERT_EQUAL(pathAttr.flags, 0x40);
	PTF_ASSERT_EQUAL(pathAttr.type, 1);
	PTF_ASSERT_EQUAL(pathAttr.length, 1);
	PTF_ASSERT_EQUAL(pathAttr.data[0], 2);
	pathAttr = pathAttributes[1];
	PTF_ASSERT_EQUAL(pathAttr.flags, 0x40);
	PTF_ASSERT_EQUAL(pathAttr.type, 2);
	PTF_ASSERT_EQUAL(pathAttr.length, 14);
	PTF_ASSERT_EQUAL(pathAttr.data[5], 0x0a);
	pathAttr = pathAttributes[2];
	PTF_ASSERT_EQUAL(pathAttr.flags, 0x40);
	PTF_ASSERT_EQUAL(pathAttr.type, 3);
	PTF_ASSERT_EQUAL(pathAttr.length, 4);
	PTF_ASSERT_EQUAL(pathAttr.data[2], 0x1e);
	PTF_ASSERT_EQUAL(bgpUpdateLayer->getNetworkLayerReachabilityInfoLength(), 4);
	std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> nlriVec;
	bgpUpdateLayer->getNetworkLayerReachabilityInfo(nlriVec);
	PTF_ASSERT_EQUAL(nlriVec.size(), 1);
	pcpp::BgpUpdateMessageLayer::prefix_and_ip nlri = nlriVec[0];
	PTF_ASSERT_EQUAL(nlri.prefix, 24);
	PTF_ASSERT_EQUAL(nlri.ipAddr, pcpp::IPv4Address("104.104.40.0"));

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		bgpUpdateLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"json({"protocolName":"BGP","protocolId":34,"length":55,"messageType":"UPDATE","withdrawnRoutes":[],"pathAttributes":[{"flags":64,"type":1,"length":1},{"flags":64,"type":2,"length":14},{"flags":64,"type":3,"length":4}],"networkLayerReachabilityInfo":[{"prefix":24,"ipAddr":"104.104.40.0"}]})json");
	}

	size_t pathAttrSize[3] = { 28, 24, 0 };
	for (int i = 0; i < 3; i++)
	{
		PTF_ASSERT_NOT_NULL(bgpUpdateLayer->getNextLayer());
		PTF_ASSERT_EQUAL(bgpUpdateLayer->getNextLayer()->getProtocol(), pcpp::BGP, enum);
		bgpUpdateLayer = dynamic_cast<pcpp::BgpUpdateMessageLayer*>(bgpUpdateLayer->getNextLayer());
		PTF_ASSERT_NOT_NULL(bgpUpdateLayer);
		PTF_ASSERT_EQUAL(bgpUpdateLayer->getPathAttributesLength(), pathAttrSize[i]);
	}
}  // BgpLayerParsingTest

PTF_TEST_CASE(BgpLayerCreationTest)
{
	auto rawPacketAndBuf1 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_keepalive.dat");
	auto& resource1 = rawPacketAndBuf1.resourceBuffer;
	auto& rawPacket1 = rawPacketAndBuf1.packet;

	auto rawPacketAndBuf2 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_route-refresh.dat");
	auto& resource2 = rawPacketAndBuf2.resourceBuffer;
	auto& rawPacket2 = rawPacketAndBuf2.packet;

	auto rawPacketAndBuf3 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_notification.dat");
	auto& resource3 = rawPacketAndBuf3.resourceBuffer;
	auto& rawPacket3 = rawPacketAndBuf3.packet;

	auto rawPacketAndBuf4 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_notification2.dat");
	auto& resource4 = rawPacketAndBuf4.resourceBuffer;
	auto& rawPacket4 = rawPacketAndBuf4.packet;

	auto rawPacketAndBuf5 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_update1.dat");
	auto& resource5 = rawPacketAndBuf5.resourceBuffer;
	auto& rawPacket5 = rawPacketAndBuf5.packet;

	auto rawPacketAndBuf6 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_update2.dat");
	auto& resource6 = rawPacketAndBuf6.resourceBuffer;
	auto& rawPacket6 = rawPacketAndBuf6.packet;

	auto rawPacketAndBuf7 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_open.dat");
	auto& resource7 = rawPacketAndBuf7.resourceBuffer;
	auto& rawPacket7 = rawPacketAndBuf7.packet;

	uint8_t origBuffer[1500];

	// create BGP KEEPALIVE message

	memcpy(origBuffer, resource1.data.get(), resource1.length);
	pcpp::BgpKeepaliveMessageLayer newKAMessage;
	pcpp::Packet bgpKAPacket(rawPacket1.get());
	pcpp::BgpKeepaliveMessageLayer* origKAMessage =
	    dynamic_cast<pcpp::BgpKeepaliveMessageLayer*>(bgpKAPacket.detachLayer(pcpp::BGP));
	PTF_ASSERT_NOT_NULL(origKAMessage);
	PTF_ASSERT_EQUAL(newKAMessage.getDataLen(), origKAMessage->getDataLen());
	PTF_ASSERT_BUF_COMPARE(newKAMessage.getData(), origKAMessage->getData(), origKAMessage->getDataLen());
	PTF_ASSERT_TRUE(bgpKAPacket.addLayer(&newKAMessage));
	bgpKAPacket.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpKAPacket.getRawPacket()->getRawDataLen(), resource1.length);
	PTF_ASSERT_BUF_COMPARE(bgpKAPacket.getRawPacket()->getRawData(), origBuffer, resource1.length);
	delete origKAMessage;

	// create BGP ROUTE-REFRESH message

	memcpy(origBuffer, resource2.data.get(), resource2.length);
	pcpp::BgpRouteRefreshMessageLayer newRouteRefreshMessage(1, 1);
	pcpp::Packet bgpRouteRefreshPacket(rawPacket2.get());
	pcpp::BgpRouteRefreshMessageLayer* origRouteRefreshMessage =
	    dynamic_cast<pcpp::BgpRouteRefreshMessageLayer*>(bgpRouteRefreshPacket.detachLayer(pcpp::BGP));
	PTF_ASSERT_NOT_NULL(origRouteRefreshMessage);
	newRouteRefreshMessage.getRouteRefreshHeader()->reserved = 1;
	PTF_ASSERT_EQUAL(newRouteRefreshMessage.getDataLen(), origRouteRefreshMessage->getDataLen());
	PTF_ASSERT_BUF_COMPARE(newRouteRefreshMessage.getData(), origRouteRefreshMessage->getData(),
	                       origRouteRefreshMessage->getDataLen());
	PTF_ASSERT_TRUE(bgpRouteRefreshPacket.addLayer(&newRouteRefreshMessage));
	bgpRouteRefreshPacket.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpRouteRefreshPacket.getRawPacket()->getRawDataLen(), resource2.length);
	PTF_ASSERT_BUF_COMPARE(bgpRouteRefreshPacket.getRawPacket()->getRawData(), origBuffer, resource2.length);
	delete origRouteRefreshMessage;

	// create BGP NOTIFICATION message with notification data

	memcpy(origBuffer, resource3.data.get(), resource3.length);
	std::string notificationData =
	    "7c4e54542077696c6c20706572666f726d206d61696e74656e616e6365206f6e207468697320726f757465722e20546869732069732074"
	    "7261636b656420696e205449434b45542d312d32343832343239342e20436f6e74616374206e6f63406e74742e6e657420666f72206d6f"
	    "726520696e666f726d6174696f6e2e";
	pcpp::BgpNotificationMessageLayer newNotificationMessage(6, 2, notificationData);
	pcpp::Packet bgpNotificationPacket(rawPacket3.get());
	pcpp::BgpNotificationMessageLayer* origNotificationMessage =
	    dynamic_cast<pcpp::BgpNotificationMessageLayer*>(bgpNotificationPacket.detachLayer(pcpp::BGP));
	PTF_ASSERT_NOT_NULL(origNotificationMessage);
	PTF_ASSERT_EQUAL(newNotificationMessage.getDataLen(), origNotificationMessage->getDataLen());
	PTF_ASSERT_BUF_COMPARE(newNotificationMessage.getData(), origNotificationMessage->getData(),
	                       origNotificationMessage->getDataLen());
	PTF_ASSERT_TRUE(bgpNotificationPacket.addLayer(&newNotificationMessage));
	bgpNotificationPacket.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpNotificationPacket.getRawPacket()->getRawDataLen(), resource3.length);
	PTF_ASSERT_BUF_COMPARE(bgpNotificationPacket.getRawPacket()->getRawData(), origBuffer, resource3.length);
	delete origNotificationMessage;

	// create BGP NOTIFICATION message without notification data

	memcpy(origBuffer, resource4.data.get(), resource4.length);
	pcpp::BgpNotificationMessageLayer newNotificationMessage2(6, 4);
	pcpp::Packet bgpNotificationPacket2(rawPacket4.get());
	origNotificationMessage =
	    dynamic_cast<pcpp::BgpNotificationMessageLayer*>(bgpNotificationPacket2.detachLayer(pcpp::BGP));
	PTF_ASSERT_NOT_NULL(origNotificationMessage);
	PTF_ASSERT_EQUAL(newNotificationMessage2.getDataLen(), origNotificationMessage->getDataLen());
	PTF_ASSERT_BUF_COMPARE(newNotificationMessage2.getData(), origNotificationMessage->getData(),
	                       origNotificationMessage->getDataLen());
	PTF_ASSERT_TRUE(bgpNotificationPacket2.addLayer(&newNotificationMessage2));
	bgpNotificationPacket2.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpNotificationPacket2.getRawPacket()->getRawDataLen(), resource4.length);
	PTF_ASSERT_BUF_COMPARE(bgpNotificationPacket2.getRawPacket()->getRawData(), origBuffer, resource4.length);
	delete origNotificationMessage;

	// a null notification data pointer means no notification data, as in setNotificationData()
	pcpp::BgpNotificationMessageLayer newNotificationMessage3(6, 4, nullptr, 5);
	PTF_ASSERT_EQUAL(newNotificationMessage3.getDataLen(), newNotificationMessage2.getDataLen());
	PTF_ASSERT_EQUAL(newNotificationMessage3.getNotificationDataLen(), 0);
	PTF_ASSERT_BUF_COMPARE(newNotificationMessage3.getData(), newNotificationMessage2.getData(),
	                       newNotificationMessage2.getDataLen());

	// create BGP UPDATE message with Withdrawn Routes

	memcpy(origBuffer, resource5.data.get(), resource5.length);
	std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> withdrawnRoutes;
	withdrawnRoutes.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "40.1.1.0"));
	withdrawnRoutes.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "40.40.40.0"));
	withdrawnRoutes.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(16, "103.103.0.0"));
	withdrawnRoutes.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "103.103.40.0"));
	pcpp::BgpUpdateMessageLayer newUpdateMessage(withdrawnRoutes);
	pcpp::Packet bgpUpdatePacket1(rawPacket5.get());
	pcpp::BgpUpdateMessageLayer* origUpdateMessage =
	    dynamic_cast<pcpp::BgpUpdateMessageLayer*>(bgpUpdatePacket1.detachLayer(pcpp::BGP));
	PTF_ASSERT_NOT_NULL(origUpdateMessage);
	PTF_ASSERT_EQUAL(newUpdateMessage.getDataLen(), origUpdateMessage->getDataLen());
	PTF_ASSERT_BUF_COMPARE(newUpdateMessage.getData(), origUpdateMessage->getData(), origUpdateMessage->getDataLen());
	PTF_ASSERT_TRUE(bgpUpdatePacket1.insertLayer(bgpUpdatePacket1.getLayerOfType(pcpp::TCP), &newUpdateMessage));
	bgpUpdatePacket1.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpUpdatePacket1.getRawPacket()->getRawDataLen(), resource5.length);
	PTF_ASSERT_BUF_COMPARE(bgpUpdatePacket1.getRawPacket()->getRawData(), origBuffer, resource5.length);
	delete origUpdateMessage;

	// create BGP UPDATE message with Path Attributes and NLRI

	memcpy(origBuffer, resource6.data.get(), resource6.length);
	std::vector<pcpp::BgpUpdateMessageLayer::path_attribute> pathAttributes;
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 1, "02"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 2, "02030000000a0000001400000028"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 3, "1e031e03"));
	std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> nlri;
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "104.104.40.0"));
	pcpp::BgpUpdateMessageLayer newUpdateMessage2(std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip>(),
	                                              pathAttributes, nlri);
	pcpp::Packet bgpUpdatePacket2(rawPacket6.get());
	origUpdateMessage = dynamic_cast<pcpp::BgpUpdateMessageLayer*>(bgpUpdatePacket2.detachLayer(pcpp::BGP));
	PTF_ASSERT_NOT_NULL(origUpdateMessage);
	PTF_ASSERT_EQUAL(newUpdateMessage2.getDataLen(), origUpdateMessage->getDataLen());
	PTF_ASSERT_BUF_COMPARE(newUpdateMessage2.getData(), origUpdateMessage->getData(), origUpdateMessage->getDataLen());
	PTF_ASSERT_TRUE(bgpUpdatePacket2.insertLayer(bgpUpdatePacket2.getLayerOfType(pcpp::TCP), &newUpdateMessage2));
	bgpUpdatePacket2.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpUpdatePacket2.getRawPacket()->getRawDataLen(), resource6.length);
	PTF_ASSERT_BUF_COMPARE(bgpUpdatePacket2.getRawPacket()->getRawData(), origBuffer, resource6.length);
	delete origUpdateMessage;

	// create BGP OPEN message

	memcpy(origBuffer, resource7.data.get(), resource7.length);
	std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams;
	optionalParams.push_back(pcpp::BgpOpenMessageLayer::optional_parameter(2, "010400010001"));
	optionalParams.push_back(pcpp::BgpOpenMessageLayer::optional_parameter(2, "8000"));
	optionalParams.push_back(pcpp::BgpOpenMessageLayer::optional_parameter(2, "0200"));
	optionalParams.push_back(pcpp::BgpOpenMessageLayer::optional_parameter(2, "4600"));
	optionalParams.push_back(pcpp::BgpOpenMessageLayer::optional_parameter(2, "410400000001"));
	pcpp::BgpOpenMessageLayer newOpenMessage(1, 180, pcpp::IPv4Address("1.1.1.1"), optionalParams);
	pcpp::Packet bgpOpenPacket(rawPacket7.get());
	pcpp::BgpOpenMessageLayer* origOpenMessage =
	    dynamic_cast<pcpp::BgpOpenMessageLayer*>(bgpOpenPacket.detachLayer(pcpp::BGP));
	PTF_ASSERT_NOT_NULL(origOpenMessage);
	PTF_ASSERT_EQUAL(newOpenMessage.getDataLen(), origOpenMessage->getDataLen());
	PTF_ASSERT_BUF_COMPARE(newOpenMessage.getData(), origOpenMessage->getData(), origOpenMessage->getDataLen());
	PTF_ASSERT_TRUE(bgpOpenPacket.addLayer(&newOpenMessage));
	bgpOpenPacket.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpOpenPacket.getRawPacket()->getRawDataLen(), resource7.length);
	PTF_ASSERT_BUF_COMPARE(bgpOpenPacket.getRawPacket()->getRawData(), origBuffer, resource7.length);
	delete origOpenMessage;

	// create packet with multiple BGP layers

	pcpp::EthLayer ethLayer(pcpp::MacAddress("fa:16:3e:34:89:43"), pcpp::MacAddress("fa:16:3e:22:35:cf"));

	pcpp::IPv4Layer ip4Layer(pcpp::IPv4Address("30.3.30.3"), pcpp::IPv4Address("30.3.30.30"));
	ip4Layer.getIPv4Header()->typeOfService = 0xc0;
	ip4Layer.getIPv4Header()->ipId = htobe16(11890);
	ip4Layer.getIPv4Header()->timeToLive = 1;
	ip4Layer.getIPv4Header()->fragmentOffset = 0x40;

	pcpp::TcpLayer tcpLayer(20576, 179);
	tcpLayer.getTcpHeader()->sequenceNumber = htobe32(3'136'152'551);
	tcpLayer.getTcpHeader()->ackNumber = htobe32(4'120'889'265);
	tcpLayer.getTcpHeader()->windowSize = htobe16(16306);
	tcpLayer.getTcpHeader()->pshFlag = 1;
	tcpLayer.getTcpHeader()->ackFlag = 1;

	withdrawnRoutes.clear();
	pathAttributes.clear();
	nlri.clear();
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 1, "02"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 2, "02030000000a0000001400000028"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 3, "1e031e03"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "104.104.40.0"));
	pcpp::BgpUpdateMessageLayer newBgpUpdateMessage1(withdrawnRoutes, pathAttributes, nlri);

	pathAttributes.clear();
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 1, "00"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 2, "02030000000a0000001400000028"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 3, "1e031e03"));
	nlri.clear();
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "40.1.1.0"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "40.40.40.0"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(16, "103.103.0.0"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "103.103.40.0"));
	pcpp::BgpUpdateMessageLayer newBgpUpdateMessage2(withdrawnRoutes, pathAttributes, nlri);

	pathAttributes.clear();
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 1, "00"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 2, "02020000000a00000014"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 3, "1e031e03"));
	nlri.clear();
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(32, "20.100.100.20"));
	pcpp::BgpUpdateMessageLayer newBgpUpdateMessage3(withdrawnRoutes, pathAttributes, nlri);

	pcpp::BgpUpdateMessageLayer newBgpUpdateMessage4;

	pcpp::Packet newBgpMultiLayerPacket;
	PTF_ASSERT_TRUE(newBgpMultiLayerPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(newBgpMultiLayerPacket.addLayer(&ip4Layer));
	PTF_ASSERT_TRUE(newBgpMultiLayerPacket.addLayer(&tcpLayer));
	PTF_ASSERT_TRUE(newBgpMultiLayerPacket.addLayer(&newBgpUpdateMessage1));
	PTF_ASSERT_TRUE(newBgpMultiLayerPacket.addLayer(&newBgpUpdateMessage2));
	PTF_ASSERT_TRUE(newBgpMultiLayerPacket.addLayer(&newBgpUpdateMessage3));
	PTF_ASSERT_TRUE(newBgpMultiLayerPacket.addLayer(&newBgpUpdateMessage4));
	newBgpMultiLayerPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(newBgpMultiLayerPacket.getRawPacket()->getRawDataLen(),
	                 bgpUpdatePacket2.getRawPacket()->getRawDataLen());
	PTF_ASSERT_BUF_COMPARE(newBgpMultiLayerPacket.getRawPacket()->getRawData(),
	                       bgpUpdatePacket2.getRawPacket()->getRawData(),
	                       bgpUpdatePacket2.getRawPacket()->getRawDataLen());

}  // BgpLayerCreationTest

PTF_TEST_CASE(BgpLayerEditTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacketAndBuf1 = createPacketAndBufferFromHexResource("PacketExamples/Bgp_notification.dat");
	auto& resource1 = rawPacketAndBuf1.resourceBuffer;
	auto& rawPacket1 = rawPacketAndBuf1.packet;

	auto rawPacket2 = createPacketFromHexResource("PacketExamples/Bgp_notification2.dat");
	auto rawPacket3 = createPacketFromHexResource("PacketExamples/Bgp_open.dat");
	auto rawPacket4 = createPacketFromHexResource("PacketExamples/Bgp_open2.dat");
	auto rawPacket5 = createPacketFromHexResource("PacketExamples/Bgp_update1.dat");
	auto rawPacket6 = createPacketFromHexResource("PacketExamples/Bgp_update2.dat");

	uint8_t origBuffer[1500];

	// edit BGP NOTIFICATION message

	memcpy(origBuffer, resource1.data.get(), resource1.length);
	pcpp::Packet bgpNotificationPacket1(rawPacket1.get());
	pcpp::Packet bgpNotificationPacket2(rawPacket2.get());
	pcpp::BgpNotificationMessageLayer* bgpNotificationMessage1 =
	    bgpNotificationPacket1.getLayerOfType<pcpp::BgpNotificationMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpNotificationMessage1);
	PTF_ASSERT_TRUE(bgpNotificationMessage1->setNotificationData(nullptr, 0));
	bgpNotificationMessage1->getNotificationMsgHeader()->errorSubCode = 4;
	bgpNotificationPacket1.computeCalculateFields();
	pcpp::BgpNotificationMessageLayer* bgpNotificationMessage2 =
	    bgpNotificationPacket2.getLayerOfType<pcpp::BgpNotificationMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpNotificationMessage2);
	PTF_ASSERT_EQUAL(bgpNotificationMessage1->getDataLen(), bgpNotificationMessage2->getDataLen());
	PTF_ASSERT_BUF_COMPARE(bgpNotificationMessage1->getData(), bgpNotificationMessage2->getData(),
	                       bgpNotificationMessage2->getDataLen());

	pcpp_tests::utils::PacketFactory factory;
	auto rawPacket1Tag = factory.createFromBufferNonOwning(origBuffer, resource1.length);

	bgpNotificationPacket1.setRawPacket(rawPacket1Tag.get(), false);
	bgpNotificationMessage1 = bgpNotificationPacket1.getLayerOfType<pcpp::BgpNotificationMessageLayer>();
	std::string notificationData =
	    "7c4e54542077696c6c20706572666f726d206d61696e74656e616e6365206f6e207468697320726f757465722e20546869732069732074"
	    "7261636b656420696e205449434b45542d312d32343832343239342e20436f6e74616374206e6f63406e74742e6e657420666f72206d6f"
	    "726520696e666f726d6174696f6e2e";
	PTF_ASSERT_TRUE(bgpNotificationMessage2->setNotificationData(notificationData));
	bgpNotificationMessage2->getNotificationMsgHeader()->errorSubCode = 2;
	bgpNotificationPacket2.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpNotificationMessage1->getDataLen(), bgpNotificationMessage2->getDataLen());
	PTF_ASSERT_BUF_COMPARE(bgpNotificationMessage1->getData(), bgpNotificationMessage2->getData(),
	                       bgpNotificationMessage2->getDataLen());

	// edit BGP OPEN message

	pcpp::Packet bgpOpenPacket1(rawPacket3.get());
	pcpp::Packet bgpOpenPacket2(rawPacket4.get());
	pcpp::BgpOpenMessageLayer* bgpOpenMessage1 = bgpOpenPacket1.getLayerOfType<pcpp::BgpOpenMessageLayer>();
	pcpp::BgpOpenMessageLayer* bgpOpenMessage2 = bgpOpenPacket2.getLayerOfType<pcpp::BgpOpenMessageLayer>();
	PTF_ASSERT_NOT_NULL(bgpOpenMessage1);
	PTF_ASSERT_NOT_NULL(bgpOpenMessage2);
	bgpOpenMessage1->getOpenMsgHeader()->myAutonomousSystem = htobe16(64512);
	bgpOpenMessage1->setBgpId(pcpp::IPv4Address("10.0.0.6"));
	std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams;
	bgpOpenMessage1->getOptionalParameters(optionalParams);
	optionalParams.insert(optionalParams.begin() + 4, pcpp::BgpOpenMessageLayer::optional_parameter(2, "450400010103"));
	optionalParams.pop_back();
	optionalParams.push_back(pcpp::BgpOpenMessageLayer::optional_parameter(2, "41040000fc00"));
	PTF_ASSERT_TRUE(bgpOpenMessage1->setOptionalParameters(optionalParams));
	bgpOpenPacket1.computeCalculateFields();
	PTF_ASSERT_EQUAL(bgpOpenMessage1->getDataLen(), bgpOpenMessage2->getDataLen());
	PTF_ASSERT_BUF_COMPARE(bgpOpenMessage1->getData(), bgpOpenMessage2->getData(), bgpOpenMessage2->getDataLen());
	PTF_ASSERT_TRUE(bgpOpenMessage2->clearOptionalParameters());
	PTF_ASSERT_EQUAL(bgpOpenMessage2->getHeaderLen(), 29);
	PTF_ASSERT_EQUAL(bgpOpenMessage2->getOptionalParametersLength(), 0);

	// edit BGP UPDATE message

	pcpp::Packet bgpUpdatePacket1(rawPacket5.get());
	pcpp::Packet bgpUpdatePacket2(rawPacket6.get());
	pcpp::BgpUpdateMessageLayer* bgpUpdateMessage1Packet1 =
	    bgpUpdatePacket1.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
	pcpp::BgpUpdateMessageLayer* bgpUpdateMessage2Packet1 =
	    bgpUpdatePacket1.getNextLayerOfType<pcpp::BgpUpdateMessageLayer>(bgpUpdateMessage1Packet1);
	pcpp::BgpUpdateMessageLayer* bgpUpdateMessage1Packet2 =
	    bgpUpdatePacket2.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
	pcpp::BgpUpdateMessageLayer* bgpUpdateMessage2Packet2 =
	    bgpUpdatePacket2.getNextLayerOfType<pcpp::BgpUpdateMessageLayer>(bgpUpdateMessage1Packet2);
	pcpp::BgpUpdateMessageLayer* bgpUpdateMessage3Packet2 =
	    bgpUpdatePacket2.getNextLayerOfType<pcpp::BgpUpdateMessageLayer>(bgpUpdateMessage2Packet2);
	pcpp::BgpUpdateMessageLayer* bgpUpdateMessage4Packet2 =
	    bgpUpdatePacket2.getNextLayerOfType<pcpp::BgpUpdateMessageLayer>(bgpUpdateMessage3Packet2);
	PTF_ASSERT_NOT_NULL(bgpUpdateMessage1Packet1);
	PTF_ASSERT_NOT_NULL(bgpUpdateMessage2Packet1);
	PTF_ASSERT_NOT_NULL(bgpUpdateMessage1Packet2);
	PTF_ASSERT_NOT_NULL(bgpUpdateMessage2Packet2);
	PTF_ASSERT_NOT_NULL(bgpUpdateMessage3Packet2);
	PTF_ASSERT_NOT_NULL(bgpUpdateMessage4Packet2);

	std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> withdrawnRoutes;
	withdrawnRoutes.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "104.104.40.0"));
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->setWithdrawnRoutes(withdrawnRoutes));
	PTF_ASSERT_EQUAL(bgpUpdateMessage1Packet1->getHeaderLen(), bgpUpdateMessage2Packet1->getHeaderLen());
	PTF_ASSERT_BUF_COMPARE(bgpUpdateMessage1Packet1->getData(), bgpUpdateMessage2Packet1->getData(),
	                       bgpUpdateMessage2Packet1->getHeaderLen());

	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->clearWithdrawnRoutes());
	std::vector<pcpp::BgpUpdateMessageLayer::path_attribute> pathAttributes;
	std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> nlri;
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 1, "02"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 2, "02030000000a0000001400000028"));
	pathAttributes.push_back(pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 3, "1e031e03"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "104.104.40.0"));
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->setPathAttributes(pathAttributes));
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->setNetworkLayerReachabilityInfo(nlri));
	PTF_ASSERT_EQUAL(bgpUpdateMessage1Packet1->getHeaderLen(), bgpUpdateMessage1Packet2->getHeaderLen());
	PTF_ASSERT_BUF_COMPARE(bgpUpdateMessage1Packet1->getData(), bgpUpdateMessage1Packet2->getData(),
	                       bgpUpdateMessage1Packet2->getHeaderLen());

	pathAttributes.erase(pathAttributes.begin());
	pathAttributes.insert(pathAttributes.begin(), pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 1, "00"));
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->setPathAttributes(pathAttributes));
	nlri.clear();
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "40.1.1.0"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "40.40.40.0"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(16, "103.103.0.0"));
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(24, "103.103.40.0"));
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->setNetworkLayerReachabilityInfo(nlri));
	PTF_ASSERT_EQUAL(bgpUpdateMessage1Packet1->getHeaderLen(), bgpUpdateMessage2Packet2->getHeaderLen());
	PTF_ASSERT_BUF_COMPARE(bgpUpdateMessage1Packet1->getData(), bgpUpdateMessage2Packet2->getData(),
	                       bgpUpdateMessage2Packet2->getHeaderLen());

	pathAttributes.erase(pathAttributes.begin() + 1);
	pathAttributes.insert(pathAttributes.begin() + 1,
	                      pcpp::BgpUpdateMessageLayer::path_attribute(0x40, 2, "02020000000a00000014"));
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->setPathAttributes(pathAttributes));
	nlri.clear();
	nlri.push_back(pcpp::BgpUpdateMessageLayer::prefix_and_ip(32, "20.100.100.20"));
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->setNetworkLayerReachabilityInfo(nlri));
	PTF_ASSERT_EQUAL(bgpUpdateMessage1Packet1->getHeaderLen(), bgpUpdateMessage3Packet2->getHeaderLen());
	PTF_ASSERT_BUF_COMPARE(bgpUpdateMessage1Packet1->getData(), bgpUpdateMessage3Packet2->getData(),
	                       bgpUpdateMessage3Packet2->getHeaderLen());

	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->clearNetworkLayerReachabilityInfo());
	PTF_ASSERT_TRUE(bgpUpdateMessage1Packet1->clearPathAttributes());
	PTF_ASSERT_EQUAL(bgpUpdateMessage1Packet1->getHeaderLen(), bgpUpdateMessage4Packet2->getHeaderLen());
	PTF_ASSERT_BUF_COMPARE(bgpUpdateMessage1Packet1->getData(), bgpUpdateMessage4Packet2->getData(),
	                       bgpUpdateMessage4Packet2->getHeaderLen());

}  // BgpLayerEditTest

PTF_TEST_CASE(BgpOpenMalformedOptionalParamsTest)
{
	// Suppress expected error/warning logs from malformed packet parsing
	SuppressLogs suppress;

	// Test 1: BGP OPEN with header too short for bgp_open_message (headerLen < sizeof(bgp_open_message))
	// BGP message length = 25 bytes, which is less than sizeof(bgp_open_message) = 29
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_open_too_short_header.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpOpenLayer = packet.getLayerOfType<pcpp::BgpOpenMessageLayer>();
		PTF_ASSERT_NULL(bgpOpenLayer);
	}

	// Test 2: BGP OPEN with truncated optional parameter header
	// optionalParameterLength=5 but only 1 byte of actual data remains (headerLen - sizeof(bgp_open_message) = 1)
	// The loop should break because remaining(1) < optParamHdrSize(2)
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_open_truncated_opt_param_hdr.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpOpenLayer = packet.getLayerOfType<pcpp::BgpOpenMessageLayer>();
		PTF_ASSERT_NOT_NULL(bgpOpenLayer);
		PTF_ASSERT_EQUAL(bgpOpenLayer->getHeaderLen(), 30);

		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams;
		bgpOpenLayer->getOptionalParameters(optionalParams);
		PTF_ASSERT_EQUAL(optionalParams.size(), 0);

		PTF_ASSERT_EQUAL(bgpOpenLayer->getOptionalParametersLength(), 1);
	}

	// Test 3: BGP OPEN with individual optional parameter length exceeding remaining data
	// optionalParameterLength=5, first param claims length=16 but only 3 value bytes available
	// The loop should break because totalLen(18) > remaining(5)
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_open_malformed_opt_param_len.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpOpenLayer = packet.getLayerOfType<pcpp::BgpOpenMessageLayer>();
		PTF_ASSERT_NOT_NULL(bgpOpenLayer);
		PTF_ASSERT_EQUAL(bgpOpenLayer->getHeaderLen(), 34);

		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams;
		bgpOpenLayer->getOptionalParameters(optionalParams);
		PTF_ASSERT_EQUAL(optionalParams.size(), 0);

		PTF_ASSERT_EQUAL(bgpOpenLayer->getOptionalParametersLength(), 5);
	}

	// Test 4: BGP OPEN with one valid optional parameter followed by a truncated one
	// optionalParameterLength=4, first param: type=2 length=0 (valid, 2 bytes), second param: type=2 length=5 (OOB)
	// Should parse exactly 1 valid parameter
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_open_partial_valid_opt_params.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpOpenLayer = packet.getLayerOfType<pcpp::BgpOpenMessageLayer>();
		PTF_ASSERT_NOT_NULL(bgpOpenLayer);
		PTF_ASSERT_EQUAL(bgpOpenLayer->getHeaderLen(), 33);

		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams;
		bgpOpenLayer->getOptionalParameters(optionalParams);
		PTF_ASSERT_EQUAL(optionalParams.size(), 1);

		PTF_ASSERT_EQUAL(optionalParams[0].type, 2);
		PTF_ASSERT_EQUAL(optionalParams[0].length, 0);

		PTF_ASSERT_EQUAL(bgpOpenLayer->getOptionalParametersLength(), 4);
	}

	// Test 5: Verify optional_parameter default constructor zeroes all fields
	{
		pcpp::BgpOpenMessageLayer::optional_parameter op;
		PTF_ASSERT_EQUAL(op.type, 0);
		PTF_ASSERT_EQUAL(op.length, 0);
		for (int i = 0; i < 32; i++)
		{
			PTF_ASSERT_EQUAL(op.value[i], 0);
		}
	}

	// Test 6: Reject an invalid parameter without partially replacing existing parameters
	{
		pcpp::BgpOpenMessageLayer::optional_parameter originalParam;
		originalParam.type = 2;
		originalParam.length = 1;
		originalParam.value[0] = 0x42;
		pcpp::BgpOpenMessageLayer bgpOpenLayer(1, 180, pcpp::IPv4Address("1.1.1.1"), { originalParam });
		const size_t originalHeaderLen = bgpOpenLayer.getHeaderLen();

		pcpp::BgpOpenMessageLayer::optional_parameter validParam;
		validParam.type = 3;
		validParam.length = 1;
		validParam.value[0] = 0x24;
		pcpp::BgpOpenMessageLayer::optional_parameter invalidParam;
		invalidParam.type = 4;
		invalidParam.length = 33;

		{
			SuppressLogs logSuppress;
			PTF_ASSERT_FALSE(bgpOpenLayer.setOptionalParameters({ validParam, invalidParam }));
		}
		PTF_ASSERT_EQUAL(bgpOpenLayer.getHeaderLen(), originalHeaderLen);
		PTF_ASSERT_EQUAL(bgpOpenLayer.getOpenMsgHeader()->optionalParameterLength, 3);

		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams;
		bgpOpenLayer.getOptionalParameters(optionalParams);
		PTF_ASSERT_EQUAL(optionalParams.size(), 1);
		PTF_ASSERT_EQUAL(static_cast<unsigned int>(optionalParams.at(0).type),
		                 static_cast<unsigned int>(originalParam.type));
		PTF_ASSERT_EQUAL(static_cast<unsigned int>(optionalParams.at(0).value[0]),
		                 static_cast<unsigned int>(originalParam.value[0]));
	}

	// Test 7: Accept parameter data that exactly fills the one-byte optional parameter length
	{
		pcpp::BgpOpenMessageLayer bgpOpenLayer(1, 180, pcpp::IPv4Address("1.1.1.1"));
		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams(8);
		for (auto& param : optionalParams)
		{
			param.type = 2;
			param.length = sizeof(param.value);
		}
		optionalParams.back().length = 15;

		PTF_ASSERT_TRUE(bgpOpenLayer.setOptionalParameters(optionalParams));
		PTF_ASSERT_EQUAL(bgpOpenLayer.getOpenMsgHeader()->optionalParameterLength, 255);
		PTF_ASSERT_EQUAL(bgpOpenLayer.getOptionalParametersLength(), 255);
	}

	// Test 8: Reject parameter data that cannot fit in the one-byte optional parameter length
	{
		pcpp::BgpOpenMessageLayer::optional_parameter originalParam;
		originalParam.type = 2;
		originalParam.length = 1;
		originalParam.value[0] = 0x42;
		pcpp::BgpOpenMessageLayer bgpOpenLayer(1, 180, pcpp::IPv4Address("1.1.1.1"), { originalParam });
		const size_t originalHeaderLen = bgpOpenLayer.getHeaderLen();

		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> optionalParams(8);
		for (auto& param : optionalParams)
		{
			param.type = 2;
			param.length = sizeof(param.value);
		}

		{
			SuppressLogs logSuppress;
			PTF_ASSERT_FALSE(bgpOpenLayer.setOptionalParameters(optionalParams));
		}
		PTF_ASSERT_EQUAL(bgpOpenLayer.getHeaderLen(), originalHeaderLen);
		PTF_ASSERT_EQUAL(bgpOpenLayer.getOpenMsgHeader()->optionalParameterLength, 3);

		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> actualParams;
		bgpOpenLayer.getOptionalParameters(actualParams);
		PTF_ASSERT_EQUAL(actualParams.size(), 1);
		PTF_ASSERT_EQUAL(static_cast<unsigned int>(actualParams.at(0).type),
		                 static_cast<unsigned int>(originalParam.type));
		PTF_ASSERT_EQUAL(static_cast<unsigned int>(actualParams.at(0).value[0]),
		                 static_cast<unsigned int>(originalParam.value[0]));
	}

	// Test 9: Reject invalid optional parameters when constructing a BGP OPEN layer
	{
		pcpp::BgpOpenMessageLayer::optional_parameter validParam;
		validParam.type = 2;
		validParam.length = 1;
		validParam.value[0] = 0x42;
		pcpp::BgpOpenMessageLayer::optional_parameter invalidParam;
		invalidParam.type = 3;
		invalidParam.length = 33;

		PTF_ASSERT_RAISES(pcpp::BgpOpenMessageLayer(1, 180, pcpp::IPv4Address("1.1.1.1"), { validParam, invalidParam }),
		                  std::invalid_argument,
		                  "Illegal BGP OPEN optional parameter length 33, must be 32 bytes or less");

		std::vector<pcpp::BgpOpenMessageLayer::optional_parameter> oversizedParams(8);
		for (auto& param : oversizedParams)
		{
			param.type = 2;
			param.length = sizeof(param.value);
		}

		PTF_ASSERT_RAISES(pcpp::BgpOpenMessageLayer(1, 180, pcpp::IPv4Address("1.1.1.1"), oversizedParams),
		                  std::invalid_argument,
		                  "The BGP OPEN optional parameters exceed the maximum length of 255 bytes");
	}

}  // BgpOpenMalformedOptionalParamsTest

PTF_TEST_CASE(BgpMessageTooShortTest)
{
	// NOTIFICATION with message length 19: no room for the error code and subcode
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_notification_too_short.dat");
		pcpp::Packet packet(rawPacket.get());

		PTF_ASSERT_NULL(packet.getLayerOfType<pcpp::BgpLayer>());
		PTF_ASSERT_NOT_NULL(packet.getLayerOfType<pcpp::PayloadLayer>());
		PTF_ASSERT_EQUAL(packet.getLayerOfType<pcpp::PayloadLayer>()->getDataLen(), 19);
	}

	// ROUTE-REFRESH with message length 19: no room for the AFI, reserved and SAFI fields
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_route-refresh_too_short.dat");
		pcpp::Packet packet(rawPacket.get());

		PTF_ASSERT_NULL(packet.getLayerOfType<pcpp::BgpLayer>());
		PTF_ASSERT_NOT_NULL(packet.getLayerOfType<pcpp::PayloadLayer>());
		PTF_ASSERT_EQUAL(packet.getLayerOfType<pcpp::PayloadLayer>()->getDataLen(), 19);
	}
}  // BgpMessageTooShortTest

PTF_TEST_CASE(BgpUpdateTruncatedRecordsTest)
{
	// Suppress expected error/warning logs from malformed packet parsing
	SuppressLogs suppress;

	// Withdrawn routes field of 3 bytes: a valid /8 route followed by the prefix octet of a /32 route
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_update_truncated_withdrawn_route.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpUpdateLayer = packet.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
		PTF_ASSERT_NOT_NULL(bgpUpdateLayer);
		PTF_ASSERT_EQUAL(bgpUpdateLayer->getWithdrawnRoutesLength(), 3);

		std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> withdrawnRoutes;
		bgpUpdateLayer->getWithdrawnRoutes(withdrawnRoutes);
		PTF_ASSERT_EQUAL(withdrawnRoutes.size(), 1);
		PTF_ASSERT_EQUAL(withdrawnRoutes[0].prefix, 8);
		PTF_ASSERT_EQUAL(withdrawnRoutes[0].ipAddr, pcpp::IPv4Address("10.0.0.0"));
	}

	// Path attributes field of 3 bytes: the attribute header declares 32 value bytes that aren't there
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_update_truncated_path_attr_value.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpUpdateLayer = packet.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
		PTF_ASSERT_NOT_NULL(bgpUpdateLayer);
		PTF_ASSERT_EQUAL(bgpUpdateLayer->getPathAttributesLength(), 3);

		std::vector<pcpp::BgpUpdateMessageLayer::path_attribute> pathAttributes;
		bgpUpdateLayer->getPathAttributes(pathAttributes);
		PTF_ASSERT_EQUAL(pathAttributes.size(), 0);
	}

	// Path attributes field of 4 bytes: a valid zero-length attribute followed by a single flags octet
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_update_truncated_path_attr_header.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpUpdateLayer = packet.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
		PTF_ASSERT_NOT_NULL(bgpUpdateLayer);
		PTF_ASSERT_EQUAL(bgpUpdateLayer->getPathAttributesLength(), 4);

		std::vector<pcpp::BgpUpdateMessageLayer::path_attribute> pathAttributes;
		bgpUpdateLayer->getPathAttributes(pathAttributes);
		PTF_ASSERT_EQUAL(pathAttributes.size(), 1);
		PTF_ASSERT_EQUAL(pathAttributes[0].flags, 0x40);
		PTF_ASSERT_EQUAL(pathAttributes[0].type, 1);
		PTF_ASSERT_EQUAL(pathAttributes[0].length, 0);
	}

	// NLRI field of 6 bytes: a valid /32 route followed by the prefix octet of a /32 route
	{
		auto rawPacket = createPacketFromHexResource("PacketExamples/Bgp_update_truncated_nlri.dat");
		pcpp::Packet packet(rawPacket.get());

		auto* bgpUpdateLayer = packet.getLayerOfType<pcpp::BgpUpdateMessageLayer>();
		PTF_ASSERT_NOT_NULL(bgpUpdateLayer);
		PTF_ASSERT_EQUAL(bgpUpdateLayer->getNetworkLayerReachabilityInfoLength(), 6);

		std::vector<pcpp::BgpUpdateMessageLayer::prefix_and_ip> nlri;
		bgpUpdateLayer->getNetworkLayerReachabilityInfo(nlri);
		PTF_ASSERT_EQUAL(nlri.size(), 1);
		PTF_ASSERT_EQUAL(nlri[0].prefix, 32);
		PTF_ASSERT_EQUAL(nlri[0].ipAddr, pcpp::IPv4Address("10.0.0.1"));

		// Packet::serialize() reaches all three getters through BgpUpdateMessageLayer::serializeLayer()
		std::ostringstream jsonStream;
		pcpp::JsonSerializer serializer(jsonStream);
		packet.serialize(serializer);
	}
}  // BgpUpdateTruncatedRecordsTest
