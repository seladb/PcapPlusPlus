#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "EndianPortable.h"
#include "EthLayer.h"
#include "Packet.h"
#include "S7CommLayer.h"
#include "SystemUtils.h"
#include "VlanLayer.h"
#include <sstream>

using pcpp_tests::utils::createPacketFromHexResource;

PTF_TEST_CASE(S7CommLayerParsingTest)
{
	timeval time;
	gettimeofday(&time, nullptr);
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/S7comm.dat");

	pcpp::Packet s7CommLayerTest(rawPacket1.get());
	PTF_ASSERT_TRUE(s7CommLayerTest.isPacketOfType(pcpp::S7COMM));
	auto* S7CommLayer = s7CommLayerTest.getLayerOfType<pcpp::S7CommLayer>();
	PTF_ASSERT_NOT_NULL(S7CommLayer);

	PTF_ASSERT_EQUAL(S7CommLayer->getProtocolId(), 50);
	PTF_ASSERT_EQUAL(S7CommLayer->getMsgType(), 7);
	PTF_ASSERT_EQUAL(S7CommLayer->getPduRef(), 64779);
	PTF_ASSERT_EQUAL(S7CommLayer->getParamLength(), 12);
	PTF_ASSERT_EQUAL(S7CommLayer->getDataLength(), 212);
	PTF_ASSERT_EQUAL(S7CommLayer->getHeaderLen(), 234);
	PTF_ASSERT_EQUAL(S7CommLayer->toString(), "S7Comm Layer, Userdata");

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		S7CommLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(oss.str(), R"({"protocolName":"S7COMM","protocolId":53,"length":234,"msgType":7,)"
		                            R"("msgTypeName":"Userdata","pduRef":64779,"paramLength":12,"dataLength":212})");
	}

	PTF_ASSERT_EQUAL(S7CommLayer->getParameter()->getDataLength(), 12);
	uint8_t expectedParameterData[] = { 0, 1, 18, 8, 18, 132, 1, 1, 0, 0, 0, 0 };
	PTF_ASSERT_BUF_COMPARE(S7CommLayer->getParameter()->getData(), expectedParameterData, 12);

	// the Ack-Data header is only present for message type 0x03
	PTF_ASSERT_RAISES(S7CommLayer->getErrorClass(), std::runtime_error, "Error class field not present!");
	PTF_ASSERT_RAISES(S7CommLayer->getErrorCode(), std::runtime_error, "Error code field not present!");
	{
		SuppressLogs suppressLogs;
		S7CommLayer->setErrorClass(7);
		S7CommLayer->setErrorCode(6);
	}
	PTF_ASSERT_RAISES(S7CommLayer->getErrorClass(), std::runtime_error, "Error class field not present!");
	PTF_ASSERT_RAISES(S7CommLayer->getErrorCode(), std::runtime_error, "Error code field not present!");

	auto rawPacket2 = createPacketFromHexResource("PacketExamples/s7comm_ack_data.dat");

	pcpp::Packet s7CommLayerTest2(rawPacket2.get());
	PTF_ASSERT_TRUE(s7CommLayerTest2.isPacketOfType(pcpp::S7COMM));
	auto* s7commLayer = s7CommLayerTest2.getLayerOfType<pcpp::S7CommLayer>();
	PTF_ASSERT_NOT_NULL(s7commLayer);
	PTF_ASSERT_EQUAL(s7commLayer->getProtocolId(), 50);
	PTF_ASSERT_EQUAL(s7commLayer->getMsgType(), 3);
	PTF_ASSERT_EQUAL(s7commLayer->getPduRef(), 0);
	PTF_ASSERT_EQUAL(s7commLayer->getParamLength(), 2);
	PTF_ASSERT_EQUAL(s7commLayer->getDataLength(), 68);
	PTF_ASSERT_EQUAL(s7commLayer->getErrorClass(), 0);
	PTF_ASSERT_EQUAL(s7commLayer->getErrorCode(), 0);
	PTF_ASSERT_EQUAL(s7commLayer->getHeaderLen(), 82);

	PTF_ASSERT_EQUAL(s7commLayer->toString(), "S7Comm Layer, Ack-Data");

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		s7commLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(oss.str(),
		                 R"({"protocolName":"S7COMM","protocolId":53,"length":82,"msgType":3,)"
		                 R"("msgTypeName":"AckData","pduRef":0,"paramLength":2,"dataLength":68,"errorClass":0,)"
		                 R"("errorCode":0})");
	}

	s7commLayer->setErrorCode(6);
	s7commLayer->setErrorClass(7);
	PTF_ASSERT_EQUAL(s7commLayer->getErrorClass(), 7);
	PTF_ASSERT_EQUAL(s7commLayer->getErrorCode(), 6);
	PTF_ASSERT_EQUAL(s7commLayer->getParameter()->getDataLength(), 2);
	uint8_t expectedErrorParameterData[] = { 4, 1 };
	PTF_ASSERT_BUF_COMPARE(s7commLayer->getParameter()->getData(), expectedErrorParameterData, 2);
}  // S7CommLayerParsingTest

PTF_TEST_CASE(S7CommLayerMalformedTest)
{
	// an Ack-Data message carrying only the 10 byte base header, which is the smallest
	// layer isDataValid() accepts, and a parameter length that runs past the packet
	auto rawPacket = createPacketFromHexResource("PacketExamples/s7comm_ack_data_truncated.dat");

	pcpp::Packet packet(rawPacket.get());
	auto* s7CommLayer = packet.getLayerOfType<pcpp::S7CommLayer>();
	PTF_ASSERT_NOT_NULL(s7CommLayer);
	PTF_ASSERT_EQUAL(s7CommLayer->getMsgType(), 3);
	PTF_ASSERT_EQUAL(s7CommLayer->getHeaderLen(), 10);
	PTF_ASSERT_RAISES(s7CommLayer->getErrorClass(), std::runtime_error, "Error class field not present!");
	PTF_ASSERT_RAISES(s7CommLayer->getErrorCode(), std::runtime_error, "Error code field not present!");

	PTF_ASSERT_EQUAL(s7CommLayer->getParamLength(), 65535);
	PTF_ASSERT_EQUAL(s7CommLayer->getParameter()->getDataLength(), 0);
}  // S7CommLayerMalformedTest

PTF_TEST_CASE(S7CommLayerCreationTest)
{
	pcpp::S7CommLayer newS7commLayer(1, 64780, 12, 212);

	PTF_ASSERT_EQUAL(newS7commLayer.getMsgType(), 1);
	PTF_ASSERT_EQUAL(newS7commLayer.getPduRef(), 64780);
	PTF_ASSERT_EQUAL(newS7commLayer.getParamLength(), 12);
	PTF_ASSERT_EQUAL(newS7commLayer.getDataLength(), 212);
	PTF_ASSERT_EQUAL(newS7commLayer.getHeaderLen(), 234);
	PTF_ASSERT_EQUAL(newS7commLayer.toString(), "S7Comm Layer, Job Request");

	newS7commLayer.setMsgType(6);
	newS7commLayer.setPduRef(64778);

	PTF_ASSERT_EQUAL(newS7commLayer.getMsgType(), 6);
	PTF_ASSERT_EQUAL(newS7commLayer.getPduRef(), 64778);
	PTF_ASSERT_EQUAL(newS7commLayer.toString(), "S7Comm Layer, Unknown message");

	newS7commLayer.setMsgType(2);
	PTF_ASSERT_EQUAL(newS7commLayer.toString(), "S7Comm Layer, Ack");

	pcpp::S7CommLayer newS7commLayer2(3, 0, 2, 68, 0x81, 2);

	PTF_ASSERT_EQUAL(newS7commLayer2.getMsgType(), 3);
	PTF_ASSERT_EQUAL(newS7commLayer2.getErrorClass(), 0x81);
	PTF_ASSERT_EQUAL(newS7commLayer2.getErrorCode(), 2);
	PTF_ASSERT_EQUAL(newS7commLayer2.getHeaderLen(), 82);
	PTF_ASSERT_EQUAL(newS7commLayer2.toString(), "S7Comm Layer, Ack-Data");
}  // S7CommLayerCreationTest

PTF_TEST_CASE(S7CommEditPacketTest)
{
	auto rawPacket = createPacketFromHexResource("PacketExamples/S7comm.dat");
	pcpp::Packet packet(rawPacket.get());

	auto* ethLayer = packet.getLayerOfType<pcpp::EthLayer>();
	PTF_ASSERT_NOT_NULL(ethLayer);
	auto* s7CommLayer = packet.getLayerOfType<pcpp::S7CommLayer>();
	PTF_ASSERT_NOT_NULL(s7CommLayer);

	const auto* parameter = s7CommLayer->getParameter();
	const uint8_t expectedParameterData[] = { 0, 1, 18, 8, 18, 132, 1, 1, 0, 0, 0, 0 };
	PTF_ASSERT_EQUAL(parameter->getDataLength(), 12);
	PTF_ASSERT_BUF_COMPARE(parameter->getData(), expectedParameterData, 12);

	// Reallocates the packet data
	pcpp::VlanLayer vlanLayer(1, false, 1, PCPP_ETHERTYPE_IP);
	PTF_ASSERT_TRUE(packet.insertLayer(ethLayer, &vlanLayer));
	PTF_ASSERT_TRUE(s7CommLayer->getParameter() == parameter);
	PTF_ASSERT_BUF_COMPARE(parameter->getData(), expectedParameterData, 12);

	// Moves the data inside the same buffer
	PTF_ASSERT_TRUE(packet.removeLayer(pcpp::VLAN));
	PTF_ASSERT_BUF_COMPARE(parameter->getData(), expectedParameterData, 12);
}  // S7CommEditPacketTest
