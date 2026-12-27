#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "EndianPortable.h"
#include "Packet.h"
#include "EthLayer.h"
#include "IPv4Layer.h"
#include "TcpLayer.h"
#include "UdpLayer.h"
#include "PayloadLayer.h"
#include "SystemUtils.h"
#include "PacketUtils.h"
#include "DeprecationUtils.h"
#include <memory>
#include <array>
#include "DoIpLayer.h"
#include "GeneralUtils.h"
#include "Serializers.h"
#include <sstream>

using pcpp_tests::utils::createPacketFromHexResource;

static std::string serializeToJson(const pcpp::Layer& layer)
{
	std::ostringstream output;
	pcpp::JsonSerializer serializer(output);
	layer.serialize(serializer);
	return output.str();
}

// DoIpRoutActReqParsing
PTF_TEST_CASE(DoIpRoutActReqParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpRoutingActivationRequestPacket.dat");

	pcpp::Packet routingActivationRequestPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(routingActivationRequestPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = routingActivationRequestPacket.getLayerOfType<pcpp::DoIpRoutingActivationRequest>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::ROUTING_ACTIVATION_REQUEST, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Routing activation request");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 11);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Routing activation request (0x0005)");
	PTF_ASSERT_EQUAL(doipLayer->getSourceAddress(), 0x0e80);
	PTF_ASSERT_EQUAL(doipLayer->getActivationType(), pcpp::DoIpActivationTypes::DEFAULT, enumclass);
	std::array<uint8_t, 4> isoField = { 0x0, 0x0, 0x0, 0x0 };
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getReservedIso(), isoField);
	PTF_ASSERT_TRUE(doipLayer->hasReservedOem());
	std::array<uint8_t, 4> oemField = { 0x0, 0x0, 0x0, 0x0 };
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getReservedOem(), oemField);

	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "Source Address: 0xe80\nActivation type: Default (0x0)\nReserved by ISO: 00000000\nReserved by OEM: 00000000\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":19,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":5,"payloadTypeName":"Routing activation request","payloadLength":11,"sourceAddress":3712,"activationType":0,"activationTypeName":"Default","reservedOem":"00000000"})");
}  // DoIpRoutActReqParsing

// DoIpRoutActReqCreation
PTF_TEST_CASE(DoIpRoutActReqCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::TcpLayer tcpLayer(13400, 13400);

	tcpLayer.getTcpHeader()->windowSize = 64240;
	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char routingActivationRequestLayer[] = { 0x2, 0xfd, 0x0, 0x5, 0x0, 0x0,  0x0,  0xb,  0xe, 0x80,
		                                              0x0, 0x1,  0x2, 0x3, 0x4, 0x05, 0x05, 0x05, 0x05 };
	unsigned char routingActivationRequestLayerWithoutOem[] = { 0x2, 0xfd, 0x0, 0x5, 0x0, 0x0, 0x0, 0x7,
		                                                        0xe, 0x80, 0x0, 0x1, 0x2, 0x3, 0x4 };
	std::array<uint8_t, 4> isoReserved{ 0x1, 0x2, 0x3, 0x4 };
	std::array<uint8_t, 4> oemField{ 0x5, 0x5, 0x5, 0x5 };

	pcpp::DoIpRoutingActivationRequest doipLayer(0x0e80, pcpp::DoIpActivationTypes::DEFAULT);

	doipLayer.setReservedIso(isoReserved);
	doipLayer.setReservedOem(oemField);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&tcpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&doipLayer));
	doIpPacket.computeCalculateFields();
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 73);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (73 - 19), routingActivationRequestLayer, 19);
	// check for setting invalid protocol version, will be applicable for all derived classes
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	doipLayer.setProtocolVersion(0x55);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::UNKNOWN, enumclass);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersionAsStr(), "Unknown Protocol Version");
	doipLayer.setProtocolVersion(pcpp::DoIpProtocolVersion::ISO13400_2012);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);

	PTF_ASSERT_TRUE(doipLayer.hasReservedOem());
	PTF_ASSERT_VECTORS_EQUAL(doipLayer.getReservedOem(), oemField);

	doipLayer.clearReservedOem();

	PTF_ASSERT_FALSE(doipLayer.hasReservedOem());
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 73 - 4);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (73 - 4) - 15,
	                       routingActivationRequestLayerWithoutOem, 15);
	PTF_ASSERT_VECTORS_EQUAL(doipLayer.getReservedIso(), isoReserved);
	PTF_ASSERT_EQUAL(doipLayer.getSummary(),
	                 "Source Address: 0xe80\nActivation type: Default (0x0)\nReserved by ISO: 01020304\n");
	doipLayer.setReservedOem(oemField);
	PTF_ASSERT_TRUE(doipLayer.hasReservedOem());
	PTF_ASSERT_EQUAL(
	    doipLayer.getSummary(),
	    "Source Address: 0xe80\nActivation type: Default (0x0)\nReserved by ISO: 01020304\nReserved by OEM: 05050505\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":19,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":5,"payloadTypeName":"Routing activation request","payloadLength":11,"sourceAddress":3712,"activationType":0,"activationTypeName":"Default","reservedOem":"05050505"})");
}  // DoIpRoutActReqCreation

// DoIpRoutActResParsing
PTF_TEST_CASE(DoIpRoutActResParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpRoutingActivationResponsePacket.dat");

	pcpp::Packet routingActivationResponsePacket(rawPacket1.get());
	PTF_ASSERT_TRUE(routingActivationResponsePacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = routingActivationResponsePacket.getLayerOfType<pcpp::DoIpRoutingActivationResponse>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::ROUTING_ACTIVATION_RESPONSE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Routing activation response");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 9);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Routing activation response (0x0006)");
	PTF_ASSERT_EQUAL(doipLayer->getLogicalAddressExternalTester(), 0x0e80);
	PTF_ASSERT_EQUAL(doipLayer->getSourceAddress(), 0x4010);
	PTF_ASSERT_EQUAL(doipLayer->getResponseCode(), pcpp::DoIpRoutingResponseCodes::ROUTING_SUCCESSFULLY_ACTIVATED,
	                 enumclass);
	std::array<uint8_t, 4> resISO{};
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getReservedIso(), resISO);
	PTF_ASSERT_FALSE(doipLayer->hasReservedOem());
	PTF_ASSERT_RAISES(
	    doipLayer->getReservedOem(), std::runtime_error,
	    "Reserved OEM field not present!");  // Check that reserved OEM field is not present and raises an error
	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "Logical Address (Tester): 0xe80\nSource Address: 0x4010\nRouting activation response code: Routing successfully activated (0x10)\nReserved by ISO: 00000000\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":17,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":6,"payloadTypeName":"Routing activation response","payloadLength":9,"logicalAddressExternalTester":3712,"sourceAddress":16400,"responseCode":16})");
}  // DoIpRoutActResParsing

// DoIpRoutActResCreation
PTF_TEST_CASE(DoIpRoutActResCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::TcpLayer tcpLayer(13400, 13400);

	tcpLayer.getTcpHeader()->windowSize = 64240;
	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char routingActivationResponseLayer[] = { 0x2,  0xfd, 0x0, 0x6, 0x0, 0x0, 0x0, 0xd, 0xe, 0x80, 0x40,
		                                               0x10, 0x10, 0x1, 0x2, 0x3, 0x4, 0x5, 0x5, 0x5, 0x5 };
	std::array<uint8_t, 4> resISO{ 0x1, 0x2, 0x3, 0x4 };
	std::array<uint8_t, 4> resOEM{ 0x5, 0x5, 0x5, 0x5 };

	pcpp::DoIpRoutingActivationResponse doipLayer(0x0e80, 0x4010,
	                                              pcpp::DoIpRoutingResponseCodes::ROUTING_SUCCESSFULLY_ACTIVATED);
	doipLayer.setReservedIso(resISO);
	doipLayer.setReservedOem(resOEM);

	// check for setting invalid protocol version, will be applicable for all derived classes
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	doipLayer.setProtocolVersion(0x55);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::UNKNOWN, enumclass);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersionAsStr(), "Unknown Protocol Version");
	doipLayer.setProtocolVersion(pcpp::DoIpProtocolVersion::ISO13400_2012);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&tcpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&doipLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 75);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (75 - 21), routingActivationResponseLayer, 21);

	PTF_ASSERT_VECTORS_EQUAL(doipLayer.getReservedIso(), resISO);
	PTF_ASSERT_TRUE(doipLayer.hasReservedOem());
	PTF_ASSERT_VECTORS_EQUAL(doipLayer.getReservedOem(), resOEM);
	PTF_ASSERT_EQUAL(
	    doipLayer.getSummary(),
	    "Logical Address (Tester): 0xe80\nSource Address: 0x4010\nRouting activation response code: Routing successfully activated (0x10)\nReserved by ISO: 01020304\nReserved by OEM: 05050505\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":21,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":6,"payloadTypeName":"Routing activation response","payloadLength":13,"logicalAddressExternalTester":3712,"sourceAddress":16400,"responseCode":16,"reservedOem":"05050505"})");
	doipLayer.clearReservedOem();
	PTF_ASSERT_FALSE(doipLayer.hasReservedOem());
	PTF_ASSERT_EQUAL(
	    doipLayer.getSummary(),
	    "Logical Address (Tester): 0xe80\nSource Address: 0x4010\nRouting activation response code: Routing successfully activated (0x10)\nReserved by ISO: 01020304\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":17,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":6,"payloadTypeName":"Routing activation response","payloadLength":9,"logicalAddressExternalTester":3712,"sourceAddress":16400,"responseCode":16})");
}  // DoIpRoutActResCreation

// DoIpGenHdrNackParsing
PTF_TEST_CASE(DoIpGenHdrNackParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpGenericHeaderNackPacket.dat");

	pcpp::Packet genericHeaderNackPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(genericHeaderNackPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = genericHeaderNackPacket.getLayerOfType<pcpp::DoIpGenericHeaderNack>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::GENERIC_HEADER_NACK, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Generic DOIP header Nack");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 1);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Generic DOIP header Nack (0x0000)");
	PTF_ASSERT_EQUAL(doipLayer->getNackCode(), pcpp::DoIpGenericHeaderNackCodes::UNKNOWN_PAYLOAD_TYPE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getSummary(), "Generic header nack code: Unknown payload type (0x1)\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":9,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":0,"payloadTypeName":"Generic DOIP header Nack","payloadLength":1,"nackCode":1,"nackCodeName":"Unknown payload type"})");
}  // DoIpGenHdrNackParsing

// DoIpGenHdrNackCreation
PTF_TEST_CASE(DoIpGenHdrNackCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char genericHeaderNackLayer[] = { 0x2, 0xfd, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0x1 };
	pcpp::DoIpGenericHeaderNack doipLayer(pcpp::DoIpGenericHeaderNackCodes::UNKNOWN_PAYLOAD_TYPE);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&doipLayer));
	doIpPacket.computeCalculateFields();

	// check for setting invalid protocol version, will be applicable for all derived classes
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	doipLayer.setProtocolVersion(0x55);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::UNKNOWN, enumclass);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersionAsStr(), "Unknown Protocol Version");
	doipLayer.setProtocolVersion(pcpp::DoIpProtocolVersion::ISO13400_2012);
	PTF_ASSERT_EQUAL(doipLayer.getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 51);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (51 - 9), genericHeaderNackLayer, 9);

	PTF_ASSERT_EQUAL(doipLayer.getNackCode(), pcpp::DoIpGenericHeaderNackCodes::UNKNOWN_PAYLOAD_TYPE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer.getSummary(), "Generic header nack code: Unknown payload type (0x1)\n");
}  // DoIpGenHdrNackCreation

// DoIpVehIdenReqWithEIDParsing
PTF_TEST_CASE(DoIpVehIdenReqWithEIDParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpVehicleIdentificationRequestWithEIDPacket.dat");

	pcpp::Packet vehicleIdentificationRequestWEIDPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(vehicleIdentificationRequestWEIDPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer =
	    vehicleIdentificationRequestWEIDPacket.getLayerOfType<pcpp::DoIpVehicleIdentificationRequestWithEID>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getSummary(), "EID: 4241554e4545\n");

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::VEHICLE_IDENTIFICATION_REQUEST_WITH_EID,
	                 enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Vehicle identification request with EID");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 0x6);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Vehicle identification request with EID (0x0002)");
	std::array<uint8_t, 6> eid{ 0x42, 0x41, 0x55, 0x4e, 0x45, 0x45 };
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getEID(), eid);
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":14,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":2,"payloadTypeName":"Vehicle identification request with EID","payloadLength":6,"eid":"4241554e4545"})");
}  // DoIpVehIdenReqWithEIDParsing

// DoIpVehIdenReqWithEIDCreation
PTF_TEST_CASE(DoIpVehIdenReqWithEIDCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(65300, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char vehicleIdentificationRequestWEIDLayer[] = { 0x2, 0xfd, 0x0,  0x2,  0x0,  0x0,  0x0,
		                                                      0x6, 0x42, 0x41, 0x55, 0x4e, 0x45, 0x45 };
	std::array<uint8_t, 6> eid{ 0x42, 0x41, 0x55, 0x4e, 0x45, 0x45 };

	pcpp::DoIpVehicleIdentificationRequestWithEID newVehicleIdentificationRequestWEID(eid);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newVehicleIdentificationRequestWEID));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 56);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (56 - 14), vehicleIdentificationRequestWEIDLayer,
	                       14);

	PTF_ASSERT_VECTORS_EQUAL(newVehicleIdentificationRequestWEID.getEID(), eid);
	PTF_ASSERT_EQUAL(newVehicleIdentificationRequestWEID.getSummary(), "EID: 4241554e4545\n");
}  // DoIpVehIdenReqWithEIDCreation

// DoIpVehIdenReqWithVINParsing
PTF_TEST_CASE(DoIpVehIdenReqWithVINParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpVehicleIdentificationRequestWithVINPacket.dat");

	pcpp::Packet vehicleIdentificationRequestWVINPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(vehicleIdentificationRequestWVINPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer =
	    vehicleIdentificationRequestWVINPacket.getLayerOfType<pcpp::DoIpVehicleIdentificationRequestWithVIN>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::VEHICLE_IDENTIFICATION_REQUEST_WITH_VIN,
	                 enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Vehicle identification request with VIN");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 0x11);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Vehicle identification request with VIN (0x0003)");
	PTF_ASSERT_EQUAL(doipLayer->getSummary(), "VIN: BAUNEE4MZ17042403\n");
	std::array<uint8_t, 17> vin{ 0x42, 0x41, 0x55, 0x4e, 0x45, 0x45, 0x34, 0x4d, 0x5a,
		                         0x31, 0x37, 0x30, 0x34, 0x32, 0x34, 0x30, 0x33 };

	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getVIN(), vin);
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":25,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":3,"payloadTypeName":"Vehicle identification request with VIN","payloadLength":17,"vin":"BAUNEE4MZ17042403"})");
}  // DoIpVehIdenReqWithVINParsing

// DoIpVehIdenReqWithVINCreation
PTF_TEST_CASE(DoIpVehIdenReqWithVINCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(65300, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char VehicleIdentificationRequestWVINLayer[] = { 0x2,  0xfd, 0x0,  0x3,  0x0,  0x0,  0x0,  0x11, 0x42,
		                                                      0x41, 0x55, 0x4e, 0x45, 0x45, 0x34, 0x4d, 0x5a, 0x31,
		                                                      0x37, 0x30, 0x34, 0x32, 0x34, 0x30, 0x33 };
	std::array<uint8_t, 17> vin{ 0x42, 0x41, 0x55, 0x4e, 0x45, 0x45, 0x34, 0x4d, 0x5a,
		                         0x31, 0x37, 0x30, 0x34, 0x32, 0x34, 0x30, 0x33 };

	pcpp::DoIpVehicleIdentificationRequestWithVIN newVehicleIdentificationRequestWVIN(vin);
	newVehicleIdentificationRequestWVIN.setVIN(vin);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newVehicleIdentificationRequestWVIN));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 67);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (67 - 25), VehicleIdentificationRequestWVINLayer,
	                       25);

	PTF_ASSERT_EQUAL(newVehicleIdentificationRequestWVIN.getSummary(), "VIN: BAUNEE4MZ17042403\n");
	PTF_ASSERT_VECTORS_EQUAL(newVehicleIdentificationRequestWVIN.getVIN(), vin);
}  // DoIpVehIdenReqWithVINCreation

// DoIpVehAnnMessParsing
PTF_TEST_CASE(DoIpVehAnnMessParsing)
{
	// Dissect Vehicle Announcement message
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpVehicleAnnouncementMessagePacket.dat");

	std::array<uint8_t, 6> eid{ 0x0, 0x1a, 0x37, 0xbf, 0xee, 0x74 };
	std::array<uint8_t, 6> gid{ 0x0, 0x1a, 0x37, 0xbf, 0xee, 0x74 };
	std::array<uint8_t, 17> vin{ 0x42, 0x41, 0x55, 0x4e, 0x45, 0x45, 0x34, 0x4d, 0x5a,
		                         0x31, 0x37, 0x30, 0x34, 0x32, 0x34, 0x30, 0x33 };

	pcpp::Packet vehicleAnnouncementPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(vehicleAnnouncementPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = vehicleAnnouncementPacket.getLayerOfType<pcpp::DoIpVehicleAnnouncementMessage>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "VIN: BAUNEE4MZ17042403\nLogical address: 0x4010\nEID: 001a37bfee74\nGID: 001a37bfee74\nFurther action required: No further action required (0x0)\n");

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::VEHICLE_ANNOUNCEMENT_MESSAGE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(),
	                 "Vehicle announcement message / vehicle identification response message");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 32);
	PTF_ASSERT_EQUAL(doipLayer->toString(),
	                 "DoIP Layer, Vehicle announcement message / vehicle identification response message (0x0004)");
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getVIN(), vin);
	PTF_ASSERT_EQUAL(doipLayer->getLogicalAddress(), 0x4010);
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getEID(), eid);
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getGID(), gid);
	PTF_ASSERT_EQUAL(doipLayer->getFurtherActionRequired(), pcpp::DoIpActionCodes::NO_FURTHER_ACTION_REQUIRED,
	                 enumclass);
	PTF_ASSERT_FALSE(doipLayer->hasSyncStatus());
	PTF_ASSERT_RAISES(doipLayer->getSyncStatus(), std::runtime_error, "Sync status field not present!");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":40,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":4,"payloadTypeName":"Vehicle announcement message / vehicle identification response message","payloadLength":32,"vin":"BAUNEE4MZ17042403","logicalAddress":16400,"eid":"001a37bfee74","gid":"001a37bfee74","furtherActionRequired":0,"furtherActionRequiredName":"No further action required"})");
}  // DoIpVehAnnMessParsing

// DoIpVehAnnMessCreation
PTF_TEST_CASE(DoIpVehAnnMessCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char vehicleAnnouncementLayer[] = { 0x2,  0xfd, 0x0,  0x4,  0x0,  0x0,  0x0,  0x21, 0x42, 0x41, 0x55,
		                                         0x4e, 0x45, 0x45, 0x34, 0x4d, 0x5a, 0x31, 0x37, 0x30, 0x34, 0x32,
		                                         0x34, 0x30, 0x33, 0x40, 0x10, 0x0,  0x1a, 0x37, 0xbf, 0xee, 0x74,
		                                         0x0,  0x1a, 0x37, 0xbf, 0xee, 0x74, 0x0,  0x0 };
	std::array<uint8_t, 6> eid{ 0x0, 0x1a, 0x37, 0xbf, 0xee, 0x74 };
	std::array<uint8_t, 6> gid{ 0x0, 0x1a, 0x37, 0xbf, 0xee, 0x74 };
	std::array<uint8_t, 17> vin{ 0x42, 0x41, 0x55, 0x4e, 0x45, 0x45, 0x34, 0x4d, 0x5a,
		                         0x31, 0x37, 0x30, 0x34, 0x32, 0x34, 0x30, 0x33 };

	pcpp::DoIpVehicleAnnouncementMessage newVehicleAnnouncement(vin, 0x4010, eid, gid,
	                                                            pcpp::DoIpActionCodes::NO_FURTHER_ACTION_REQUIRED);
	newVehicleAnnouncement.setSyncStatus(pcpp::DoIpSyncStatus::VIN_AND_OR_GID_ARE_SINCHRONIZED);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newVehicleAnnouncement));
	doIpPacket.computeCalculateFields();
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 83);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (83 - 41), vehicleAnnouncementLayer, 41);
	auto* doipLayer = doIpPacket.getLayerOfType<pcpp::DoIpVehicleAnnouncementMessage>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_TRUE(doipLayer->hasSyncStatus());
	PTF_ASSERT_EQUAL(doipLayer->getSyncStatus(), pcpp::DoIpSyncStatus::VIN_AND_OR_GID_ARE_SINCHRONIZED, enumclass);
	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "VIN: BAUNEE4MZ17042403\nLogical address: 0x4010\nEID: 001a37bfee74\nGID: 001a37bfee74\nFurther action required: No further action required (0x0)\nVIN/GID sync status: VIN and/or GID are synchronized (0x0)\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":41,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":4,"payloadTypeName":"Vehicle announcement message / vehicle identification response message","payloadLength":33,"vin":"BAUNEE4MZ17042403","logicalAddress":16400,"eid":"001a37bfee74","gid":"001a37bfee74","furtherActionRequired":0,"furtherActionRequiredName":"No further action required","syncStatus":0,"syncStatusName":"VIN and/or GID are synchronized"})");
	doipLayer->clearSyncStatus();
	PTF_ASSERT_FALSE(doipLayer->hasSyncStatus());
	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "VIN: BAUNEE4MZ17042403\nLogical address: 0x4010\nEID: 001a37bfee74\nGID: 001a37bfee74\nFurther action required: No further action required (0x0)\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":40,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":4,"payloadTypeName":"Vehicle announcement message / vehicle identification response message","payloadLength":32,"vin":"BAUNEE4MZ17042403","logicalAddress":16400,"eid":"001a37bfee74","gid":"001a37bfee74","furtherActionRequired":0,"furtherActionRequiredName":"No further action required"})");
}  // DoIpVehAnnMessCreation

// DoIpVehIdenReqParsing
PTF_TEST_CASE(DoIpVehIdenReqParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpVehicleIdentificationRequestPacket.dat");

	pcpp::Packet vehicleIdentificationRequestPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(vehicleIdentificationRequestPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = vehicleIdentificationRequestPacket.getLayerOfType<pcpp::DoIpVehicleIdentificationRequest>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::VEHICLE_IDENTIFICATION_REQUEST, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Vehicle identification request");
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Vehicle identification request (0x0001)");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 0x0);
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":8,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":1,"payloadTypeName":"Vehicle identification request","payloadLength":0})");
}  // DoIpVehIdenReqParsing

// DoIpVehIdenReqCreation
PTF_TEST_CASE(DoIpVehIdenReqCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));

	ipLayer.getIPv4Header()->ipId = htobe16(20370);
	ipLayer.getIPv4Header()->timeToLive = 128;
	pcpp::UdpLayer udpLayer(65300, 13400);

	unsigned char vehicleIdentificationRequestLayer[] = { 0x2, 0xfd, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0 };

	pcpp::DoIpVehicleIdentificationRequest newVehicleIdentificationRequest;
	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newVehicleIdentificationRequest));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 50);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (50 - 8), vehicleIdentificationRequestLayer, 8);
}  // DoIpVehIdenReqCreation

// DoIpAliveCheckRespParsing
PTF_TEST_CASE(DoIpAliveCheckRespParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpAliveCheckResponsePacket.dat");

	pcpp::Packet aliveCheckResponsePacket(rawPacket1.get());
	PTF_ASSERT_TRUE(aliveCheckResponsePacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = aliveCheckResponsePacket.getLayerOfType<pcpp::DoIpAliveCheckResponse>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::ALIVE_CHECK_RESPONSE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Alive check response");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 2);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Alive check response (0x0008)");
	PTF_ASSERT_EQUAL(doipLayer->getSourceAddress(), 0x00);
	PTF_ASSERT_EQUAL(doipLayer->getSummary(), "Source Address: 0x0\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":10,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":8,"payloadTypeName":"Alive check response","payloadLength":2,"sourceAddress":0})");
}  // DoIpAliveCheckRespParsing

// DoIpAliveCheckRespCreation
PTF_TEST_CASE(DoIpAliveCheckRespCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char aliveCheckResponseLayer[] = { 0x2, 0xfd, 0x0, 0x8, 0x0, 0x0, 0x0, 0x2, 0x10, 0x20 };
	pcpp::DoIpAliveCheckResponse newAliveCheckResponse(0x1020);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newAliveCheckResponse));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 52);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (52 - 10), aliveCheckResponseLayer, 10);
}  // DoIpAliveCheckRespCreation

// DoIpDiagPowerModeRespParsing
PTF_TEST_CASE(DoIpDiagPowerModeRespParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpPowerModeResponsePacket.dat");

	pcpp::Packet diagnosticPowerModeResponsePacket(rawPacket1.get());
	PTF_ASSERT_TRUE(diagnosticPowerModeResponsePacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = diagnosticPowerModeResponsePacket.getLayerOfType<pcpp::DoIpDiagnosticPowerModeResponse>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getSummary(), "Diagnostic power mode: Not ready (0x0)\n");

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::DIAGNOSTIC_POWER_MODE_RESPONSE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Diagnostic power mode response information");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 1);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Diagnostic power mode response information (0x4004)");
	PTF_ASSERT_EQUAL(doipLayer->getPowerModeCode(), pcpp::DoIpDiagnosticPowerModeCodes::NOT_READY, enumclass);
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":9,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":16388,"payloadTypeName":"Diagnostic power mode response information","payloadLength":1,"powerModeCode":0,"powerModeCodeName":"Not ready"})");
}  // DoIpDiagPowerModeRespParsing

// DoIpDiagPowerModeRespCreation
PTF_TEST_CASE(DoIpDiagPowerModeRespCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char diagnosticPowerModeResponseLayer[] = { 0x2, 0xfd, 0x40, 0x4, 0x0, 0x0, 0x0, 0x1, 0x1 };
	pcpp::DoIpDiagnosticPowerModeResponse newDiagnosticPowerModeResponse(pcpp::DoIpDiagnosticPowerModeCodes::READY);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newDiagnosticPowerModeResponse));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 51);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (51 - 9), diagnosticPowerModeResponseLayer, 9);
}  // DoIpDiagPowerModeRespCreation

// DoIpEntityStatusRespParsing
PTF_TEST_CASE(DoIpEntityStatusRespParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpEntityStatusResponsePacket.dat");

	pcpp::Packet entityStatusResponsePacket(rawPacket1.get());
	PTF_ASSERT_TRUE(entityStatusResponsePacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = entityStatusResponsePacket.getLayerOfType<pcpp::DoIpEntityStatusResponse>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "Entity status: DoIP gateway (0x0)\nMax Concurrent Socket: 1\nCurrently Opened Socket: 0\nMax Data Size: 0x00000fff\n");

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::ENTITY_STATUS_RESPONSE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "DOIP entity status response");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 7);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, DOIP entity status response (0x4002)");
	PTF_ASSERT_EQUAL(doipLayer->getNodeType(), pcpp::DoIpEntityStatusResponseCode::GATEWAY, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getMaxConcurrentSockets(), 1);
	PTF_ASSERT_EQUAL(doipLayer->getCurrentlyOpenSockets(), 0);
	PTF_ASSERT_TRUE(doipLayer->hasMaxDataSize());
	const uint32_t maxDataSize = 0x000000fff;
	PTF_ASSERT_EQUAL(doipLayer->getMaxDataSize(), maxDataSize);
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":15,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":16386,"payloadTypeName":"DOIP entity status response","payloadLength":7,"nodeType":0,"nodeTypeName":"DoIP gateway","maxConcurrentSockets":1,"currentlyOpenSockets":0,"maxDataSize":4095})");
}  // DoIpEntityStatusRespParsing

// DoIpEntityStatusRespCreation
PTF_TEST_CASE(DoIpEntityStatusRespCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char entityStatusResponseWithoutMaxDataSizeLayer[] = { 0x2, 0xfd, 0x40, 0x2, 0x0, 0x0,
		                                                            0x0, 0x3,  0x0,  0x5, 0x2 };
	unsigned char entityStatusResponse[] = { 0x2, 0xfd, 0x40, 0x2,  0x0,  0x0,  0x0, 0x7,
		                                     0x0, 0x5,  0x2,  0x11, 0x22, 0x33, 0x44 };
	pcpp::DoIpEntityStatusResponse newEntityStatusResponse(pcpp::DoIpEntityStatusResponseCode::GATEWAY, 5, 2);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newEntityStatusResponse));
	doIpPacket.computeCalculateFields();

	auto* doipLayer = doIpPacket.getLayerOfType<pcpp::DoIpEntityStatusResponse>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_FALSE(doipLayer->hasMaxDataSize());
	PTF_ASSERT_RAISES(
	    doipLayer->getMaxDataSize(), std::runtime_error,
	    "MaxDataSize field not present!");  // Check that max data size field is not present and raises an error
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 53);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (57 - 15),
	                       entityStatusResponseWithoutMaxDataSizeLayer, 11);

	// add max data size
	const uint32_t maxDataSize = 0x11223344;
	doipLayer->setMaxDataSize(maxDataSize);
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 57);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (57 - 15), entityStatusResponse, 15);

	PTF_ASSERT_TRUE(doipLayer->hasMaxDataSize());
	PTF_ASSERT_EQUAL(doipLayer->getMaxDataSize(), maxDataSize);

	doipLayer->clearMaxDataSize();
	PTF_ASSERT_FALSE(doipLayer->hasMaxDataSize());
	PTF_ASSERT_RAISES(doipLayer->getMaxDataSize(), std::runtime_error, "MaxDataSize field not present!");
}  // DoIpEntityStatusRespCreation

// DoIpDiagMessParsing
PTF_TEST_CASE(DoIpDiagMessParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpDiagnosticMessagePacket.dat");

	pcpp::Packet diagnosticMessagePacket(rawPacket1.get());
	PTF_ASSERT_TRUE(diagnosticMessagePacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = diagnosticMessagePacket.getLayerOfType<pcpp::DoIpDiagnosticMessage>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	unsigned char diagnosticMessageLayer[] = { 0x2, 0xfd, 0x80, 0x1,  0x0,  0x0,  0x0,
		                                       0x6, 0xe,  0x80, 0x40, 0x10, 0x10, 0x3 };
	PTF_ASSERT_EQUAL(diagnosticMessagePacket.getRawPacket()->getRawDataLen(), 68);
	PTF_ASSERT_BUF_COMPARE(diagnosticMessagePacket.getRawPacket()->getRawData() + (68 - 14), diagnosticMessageLayer,
	                       14);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::DIAGNOSTIC_MESSAGE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Diagnostic message");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 6);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Diagnostic message (0x8001)");
	PTF_ASSERT_EQUAL(doipLayer->getSourceAddress(), 0xe80);
	PTF_ASSERT_EQUAL(doipLayer->getTargetAddress(), 0x4010);
	PTF_ASSERT_EQUAL(doipLayer->getSummary(), "Source Address: 0xe80\nTarget Address: 0x4010\n");

	const std::vector<uint8_t>& diagData{ 0x10, 0x03 };
	std::vector<uint8_t> actual = doipLayer->getDiagnosticData();
	PTF_ASSERT_VECTORS_EQUAL(actual, diagData);
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":12,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":32769,"payloadTypeName":"Diagnostic message","payloadLength":6,"sourceAddress":3712,"targetAddress":16400})");
}  // DoIpDiagMessParsing

// DoIpDiagMessCreation
PTF_TEST_CASE(DoIpDiagMessCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::TcpLayer tcpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char diagnosticMessageLayer[] = { 0x2, 0xfd, 0x80, 0x1,  0x0,  0x0,  0x0,
		                                       0x6, 0x20, 0x30, 0x40, 0x40, 0x10, 0x02 };
	const std::vector<uint8_t>& diagnosticData{ 0x10, 0x02 };
	pcpp::DoIpDiagnosticMessage newDiagnosticMessage(0x2030, 0x4040, diagnosticData);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&tcpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newDiagnosticMessage));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 66);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (66 - 12), diagnosticMessageLayer, 12);

	std::vector<uint8_t> newDiagnosticData{ 0x10, 0x02, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0x0a };
	newDiagnosticMessage.setDiagnosticData(newDiagnosticData);

	// setDiagnosticData() throws if the layer can't be extended, e.g. when the
	// packet buffer is pre-allocated and full, and leaves the layer unchanged
	{
		uint8_t buffer[16] = {};
		pcpp::DoIpDiagnosticMessage preallocatedMessage(0x2030, 0x4040,
		                                               std::vector<uint8_t>{ 0x01, 0x02, 0x03, 0x04 });
		pcpp::Packet preallocatedPacket(buffer, sizeof(buffer));
		PTF_ASSERT_TRUE(preallocatedPacket.addLayer(&preallocatedMessage));
		size_t dataLenBefore = preallocatedMessage.getDataLen();
		size_t diagnosticDataSizeBefore = preallocatedMessage.getDiagnosticData().size();
		SuppressLogs suppressLogs;
		PTF_ASSERT_RAISES(preallocatedMessage.setDiagnosticData(std::vector<uint8_t>(64, 0xab)),
		                  std::runtime_error, "Could not extend the DoIp layer to fit the diagnostic data");
		PTF_ASSERT_EQUAL(preallocatedMessage.getDataLen(), dataLenBefore);
		PTF_ASSERT_EQUAL(preallocatedMessage.getDiagnosticData().size(), diagnosticDataSizeBefore);
	}

	PTF_ASSERT_VECTORS_EQUAL(newDiagnosticMessage.getDiagnosticData(), newDiagnosticData);
	PTF_ASSERT_EQUAL(newDiagnosticMessage.getSummary(), "Source Address: 0x2030\nTarget Address: 0x4040\n");
}  // DoIpDiagMessCreation

// DoIpDiagMessAckParsing
PTF_TEST_CASE(DoIpDiagMessAckParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpDiagnosticMessageAckPacket.dat");

	pcpp::Packet diagnosticAckMessagePacket(rawPacket1.get());
	PTF_ASSERT_TRUE(diagnosticAckMessagePacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = diagnosticAckMessagePacket.getLayerOfType<pcpp::DoIpDiagnosticMessageAck>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::DIAGNOSTIC_MESSAGE_ACK, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Diagnostic message Ack");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 8);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Diagnostic message Ack (0x8002)");
	PTF_ASSERT_EQUAL(doipLayer->getSourceAddress(), 0x4010);
	PTF_ASSERT_EQUAL(doipLayer->getTargetAddress(), 0x0e80);
	PTF_ASSERT_EQUAL(doipLayer->getAckCode(), pcpp::DoIpDiagnosticAckCodes::ACK, enumclass);
	PTF_ASSERT_TRUE(doipLayer->hasPreviousMessage());
	const std::vector<uint8_t>& prev{ 0X22, 0Xf1, 0x01 };
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getPreviousMessage(), prev);
	PTF_ASSERT_EQUAL(doipLayer->getSummary(),
	                 "Source Address: 0x4010\nTarget Address: 0xe80\nACK code: ACK (0x0)\nPrevious message: 22f101\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":16,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":32770,"payloadTypeName":"Diagnostic message Ack","payloadLength":8,"sourceAddress":16400,"targetAddress":3712,"ackCode":0,"ackCodeName":"ACK"})");
}  // DoIpDiagMessAckParsing

// DoIpDiagMessAckCreation
PTF_TEST_CASE(DoIpDiagMessAckCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::TcpLayer tcpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char diagnosticAckMessageLayer[] = {
		0x2, 0xfd, 0x80, 0x2, 0x0, 0x0, 0x0, 0x5, 0x40, 0x10, 0xe, 0x80, 0x0
	};
	pcpp::DoIpDiagnosticMessageAck newDiagnosticAckMessage(0x4010, 0xe80, pcpp::DoIpDiagnosticAckCodes::ACK);

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&tcpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newDiagnosticAckMessage));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 67);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (67 - 13), diagnosticAckMessageLayer, 13);
	auto* doipLayer = doIpPacket.getLayerOfType<pcpp::DoIpDiagnosticMessageAck>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_FALSE(doipLayer->hasPreviousMessage());
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getPreviousMessage(), std::vector<uint8_t>{});

	PTF_ASSERT_EQUAL(doipLayer->getSummary(), "Source Address: 0x4010\nTarget Address: 0xe80\nACK code: ACK (0x0)\n");

	doipLayer->setSourceAddress(0x7080);
	doipLayer->setTargetAddress(0x9010);

	const std::vector<uint8_t>& previousMessage = { 0x10, 0x20, 0x30, 0x40, 0x50 };
	const std::vector<uint8_t>& newPreviousMessage = { 0x10, 0x20 };
	doipLayer->setPreviousMessage(previousMessage);

	PTF_ASSERT_TRUE(doipLayer->hasPreviousMessage());
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getPreviousMessage(), previousMessage);

	doipLayer->setPreviousMessage(newPreviousMessage);
	PTF_ASSERT_TRUE(doipLayer->hasPreviousMessage());
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getPreviousMessage(), newPreviousMessage);

	doipLayer->setPreviousMessage(previousMessage);

	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "Source Address: 0x7080\nTarget Address: 0x9010\nACK code: ACK (0x0)\nPrevious message: 1020304050\n");
	unsigned char newDiagnosticAckWPreviousMessage[] = { 0x2,  0xfd, 0x80, 0x2, 0x0,  0x0,  0x0,  0xa,  0x70,
		                                                 0x80, 0x90, 0x10, 0x0, 0x10, 0x20, 0x30, 0x40, 0x50 };
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 72);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (72 - 18), newDiagnosticAckWPreviousMessage, 18);
}  // DoIpDiagMessAckCreation

// DoIpDiagMessNackParsing
PTF_TEST_CASE(DoIpDiagMessNackParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpDiagnosticMessageNackPacket.dat");

	pcpp::Packet diagnosticNackPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(diagnosticNackPacket.isPacketOfType(pcpp::DOIP));

	auto* nackLayer = diagnosticNackPacket.getLayerOfType<pcpp::DoIpDiagnosticMessageNack>();
	PTF_ASSERT_NOT_NULL(nackLayer);

	PTF_ASSERT_EQUAL(nackLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(nackLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(nackLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(nackLayer->getPayloadType(), pcpp::DoIpPayloadTypes::DIAGNOSTIC_MESSAGE_NACK, enumclass);
	PTF_ASSERT_EQUAL(nackLayer->getPayloadTypeAsStr(), "Diagnostic message Nack");
	PTF_ASSERT_EQUAL(nackLayer->getPayloadLength(), 8);
	PTF_ASSERT_EQUAL(nackLayer->toString(), "DoIP Layer, Diagnostic message Nack (0x8003)");
	PTF_ASSERT_EQUAL(nackLayer->getSourceAddress(), 0x4010);
	PTF_ASSERT_EQUAL(nackLayer->getTargetAddress(), 0x0e80);
	PTF_ASSERT_EQUAL(nackLayer->getNackCode(), pcpp::DoIpDiagnosticMessageNackCodes::INVALID_SOURCE_ADDRESS, enumclass);
	PTF_ASSERT_TRUE(nackLayer->hasPreviousMessage());

	const std::vector<uint8_t> expectedPreviousMessage = { 0x22, 0xF1, 0x01 };
	PTF_ASSERT_VECTORS_EQUAL(nackLayer->getPreviousMessage(), expectedPreviousMessage);

	PTF_ASSERT_EQUAL(
	    nackLayer->getSummary(),
	    "Source Address: 0x4010\nTarget Address: 0xe80\nNACK code: Invalid source address (0x2)\nPrevious message: 22f101\n");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*nackLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":16,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":32771,"payloadTypeName":"Diagnostic message Nack","payloadLength":8,"sourceAddress":16400,"targetAddress":3712,"nackCode":2,"nackCodeName":"Invalid source address"})");
}  // DoIpDiagMessNackParsing

// DoIpDiagMessNackCreation
PTF_TEST_CASE(DoIpDiagMessNackCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::TcpLayer tcpLayer(13400, 13400);
	ipLayer.getIPv4Header()->timeToLive = 128;

	// Create NACK message with no previous message
	pcpp::DoIpDiagnosticMessageNack newDiagnosticnackMessage(
	    0x4010, 0x0e80, pcpp::DoIpDiagnosticMessageNackCodes::INVALID_SOURCE_ADDRESS);
	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&tcpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newDiagnosticnackMessage));
	doIpPacket.computeCalculateFields();

	// Validate buffer content (13 bytes with no previous message)
	unsigned char diagnosticnackMessageLayer[] = { 0x2, 0xfd, 0x80, 0x3,  0x0,  0x0, 0x0,
		                                           0x5, 0x40, 0x10, 0x0e, 0x80, 0x02 };
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 67);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (67 - 13), diagnosticnackMessageLayer, 13);

	auto* doipLayer = doIpPacket.getLayerOfType<pcpp::DoIpDiagnosticMessageNack>();

	PTF_ASSERT_FALSE(doipLayer->hasPreviousMessage());
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getPreviousMessage(), std::vector<uint8_t>{});

	// Update fields and add previous message
	doipLayer->setSourceAddress(0xDEAD);
	doipLayer->setTargetAddress(0xBEEF);
	const std::vector<uint8_t> previousMessage = { 0xAA, 0xBB, 0xCC };
	doipLayer->setPreviousMessage(previousMessage);

	PTF_ASSERT_EQUAL(doipLayer->getSourceAddress(), 0xDEAD);
	PTF_ASSERT_EQUAL(doipLayer->getTargetAddress(), 0xBEEF);
	PTF_ASSERT_TRUE(doipLayer->hasPreviousMessage());
	PTF_ASSERT_VECTORS_EQUAL(doipLayer->getPreviousMessage(), previousMessage);

	PTF_ASSERT_EQUAL(
	    doipLayer->getSummary(),
	    "Source Address: 0xdead\nTarget Address: 0xbeef\nNACK code: Invalid source address (0x2)\nPrevious message: aabbcc\n");

	// Validate full buffer again
	unsigned char diagnosticnackMessageLayerWPreviousMessage[] = { 0x2,  0xfd, 0x80, 0x3,  0x0,  0x0,  0x0,  0x8,
		                                                           0xde, 0xad, 0xbe, 0xef, 0x02, 0xaa, 0xbb, 0xcc };
	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 70);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (70 - 16),
	                       diagnosticnackMessageLayerWPreviousMessage, 16);
}  // DoIpDiagMessNackCreation

// DoIpDiagPowerModeReqParsing
PTF_TEST_CASE(DoIpDiagPowerModeReqParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpPowerModeRequestPacket.dat");

	pcpp::Packet diagnosticPowerModeRequestPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(diagnosticPowerModeRequestPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = diagnosticPowerModeRequestPacket.getLayerOfType<pcpp::DoIpDiagnosticPowerModeRequest>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::DIAGNOSTIC_POWER_MODE_REQUEST, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Diagnostic power mode request information");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 0);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Diagnostic power mode request information (0x4003)");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":8,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":16387,"payloadTypeName":"Diagnostic power mode request information","payloadLength":0})");
}  // DoIpDiagPowerModeReqParsing

// DoIpDiagPowerModeReqCreation
PTF_TEST_CASE(DoIpDiagPowerModeReqCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char diagnosticPowerModeLayer[] = { 0x2, 0xfd, 0x40, 0x3, 0x0, 0x0, 0x0, 0x0 };
	pcpp::DoIpDiagnosticPowerModeRequest newDiagnosticPowerModeRequest;

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newDiagnosticPowerModeRequest));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 50);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (50 - 8), diagnosticPowerModeLayer, 8);
}  // DoIpDiagPowerModeReqCreation

// DoIpEntityStatusReqParsing
PTF_TEST_CASE(DoIpEntityStatusReqParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpEntityStatusRequestPacket.dat");

	pcpp::Packet entityStatusRequestPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(entityStatusRequestPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = entityStatusRequestPacket.getLayerOfType<pcpp::DoIpEntityStatusRequest>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::ENTITY_STATUS_REQUEST, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "DOIP entity status request");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 0);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, DOIP entity status request (0x4001)");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":8,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":16385,"payloadTypeName":"DOIP entity status request","payloadLength":0})");
}  // DoIpEntityStatusReqParsing

// DoIpEntityStatusReqCreation
PTF_TEST_CASE(DoIpEntityStatusReqCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char entityStatusRequestLayer[] = { 0x2, 0xfd, 0x40, 0x1, 0x0, 0x0, 0x0, 0x0 };
	pcpp::DoIpEntityStatusRequest newEntityStatusRequest;

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&newEntityStatusRequest));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 50);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (50 - 8), entityStatusRequestLayer, 8);
}  // DoIpEntityStatusReqCreation

// DoIpAliveCheckReqParsing
PTF_TEST_CASE(DoIpAliveCheckReqParsing)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpAliveCheckRequestPacket.dat");

	pcpp::Packet aliveCheckRequestPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(aliveCheckRequestPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = aliveCheckRequestPacket.getLayerOfType<pcpp::DoIpAliveCheckRequest>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::ISO13400_2012, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "DoIP ISO 13400-2:2012");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0xFD);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::ALIVE_CHECK_REQUEST, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Alive check request");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 0);
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Alive check request (0x0007)");
	PTF_ASSERT_EQUAL(
	    serializeToJson(*doipLayer),
	    R"({"protocolName":"DOIP","protocolId":59,"length":8,"protocolVersion":2,"protocolVersionName":"DoIP ISO 13400-2:2012","payloadType":7,"payloadTypeName":"Alive check request","payloadLength":0})");
}  // DoIpAliveCheckReqParsing

// DoIpAliveCheckReqCreation
PTF_TEST_CASE(DoIpAliveCheckReqCreation)
{
	pcpp::EthLayer ethLayer(pcpp::MacAddress("00:13:72:25:fa:cd"), pcpp::MacAddress("00:e0:b1:49:39:02"));
	pcpp::IPv4Layer ipLayer(pcpp::IPv4Address("172.22.178.234"), pcpp::IPv4Address("10.10.8.240"));
	pcpp::UdpLayer udpLayer(13400, 13400);

	ipLayer.getIPv4Header()->timeToLive = 128;

	unsigned char aliveCheckRequestLayer[] = { 0x2, 0xfd, 0x0, 0x7, 0x0, 0x0, 0x0, 0x0 };
	pcpp::DoIpAliveCheckRequest req;

	pcpp::Packet doIpPacket(100);
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ethLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&ipLayer));
	PTF_ASSERT_TRUE(doIpPacket.addLayer(&udpLayer));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_TRUE(doIpPacket.addLayer(&req));
	doIpPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(doIpPacket.getRawPacket()->getRawDataLen(), 50);
	PTF_ASSERT_BUF_COMPARE(doIpPacket.getRawPacket()->getRawData() + (50 - 8), aliveCheckRequestLayer, 8);
}  // DoIpAliveCheckReqCreation

// DoIpVehIdenReqWithDefVersParsing
PTF_TEST_CASE(DoIpVehIdenReqWithDefVersParsing)
{
	auto rawPacket1 =
	    createPacketFromHexResource("PacketExamples/DoIpVehicleIdentificationRequestWithDefaultVersPacket.dat");

	pcpp::Packet vehicleIdentificationRequestPacket(rawPacket1.get());
	PTF_ASSERT_TRUE(vehicleIdentificationRequestPacket.isPacketOfType(pcpp::DOIP));

	auto* doipLayer = vehicleIdentificationRequestPacket.getLayerOfType<pcpp::DoIpVehicleIdentificationRequest>();
	PTF_ASSERT_NOT_NULL(doipLayer);

	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersion(), pcpp::DoIpProtocolVersion::DEFAULT_VALUE, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getProtocolVersionAsStr(), "Default value for vehicle identification request messages");
	PTF_ASSERT_EQUAL(doipLayer->getInvertProtocolVersion(), 0x00);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadType(), pcpp::DoIpPayloadTypes::VEHICLE_IDENTIFICATION_REQUEST, enumclass);
	PTF_ASSERT_EQUAL(doipLayer->getPayloadTypeAsStr(), "Vehicle identification request");
	PTF_ASSERT_EQUAL(doipLayer->toString(), "DoIP Layer, Vehicle identification request (0x0001)");
	PTF_ASSERT_EQUAL(doipLayer->getPayloadLength(), 0x0);
}  // DoIpVehIdenReqWithDefVersParsing

// DoIpInvalidPackets
PTF_TEST_CASE(DoIpInvalidPackets)
{
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/DoIpInvalidPayloadTypePacket.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/DoIpWrongLengthRoutingActivationRequestPacket.dat");
	auto rawPacket3 = createPacketFromHexResource("PacketExamples/DoIpInvalidProtocolVersionPacket.dat");

	pcpp::Packet invalidPayloadTypePacket(rawPacket1.get());
	PTF_ASSERT_FALSE(invalidPayloadTypePacket.isPacketOfType(pcpp::DOIP));

	pcpp::Packet wrongLengthRoutingActivationRequestPacket(rawPacket2.get());
	PTF_ASSERT_FALSE(wrongLengthRoutingActivationRequestPacket.isPacketOfType(pcpp::DOIP));

	pcpp::Packet invalidProtocolVersionPacket(rawPacket3.get());
	PTF_ASSERT_FALSE(invalidProtocolVersionPacket.isPacketOfType(pcpp::DOIP));

}  // DoIpInvalidPackets
