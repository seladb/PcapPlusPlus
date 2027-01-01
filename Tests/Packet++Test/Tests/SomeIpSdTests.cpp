#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include <memory>
#include <sstream>
#include "EndianPortable.h"
#include "Logger.h"
#include "Packet.h"
#include "SomeIpSdLayer.h"
#include "SystemUtils.h"

using pcpp_tests::utils::createPacketFromHexResource;

PTF_TEST_CASE(SomeIpSdParsingTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SomeIpSdOffer.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/SomeIpSdOffer2.dat");
	auto rawPacket3 = createPacketFromHexResource("PacketExamples/SomeIpSdSubscribe.dat");

	pcpp::Packet someIpSdPacket(rawPacket1.get());
	pcpp::Packet someIpSdPacket2(rawPacket2.get());
	pcpp::Packet someIpSdPacket3(rawPacket3.get());

	// OfferService (Entry: OfferService, Option: IPv4Endpoint)
	PTF_ASSERT_TRUE(someIpSdPacket.isPacketOfType(pcpp::SomeIP));
	pcpp::SomeIpSdLayer* someIpSdLayer = someIpSdPacket.getLayerOfType<pcpp::SomeIpSdLayer>();
	PTF_ASSERT_NOT_NULL(someIpSdLayer);
	PTF_ASSERT_EQUAL(someIpSdLayer->getHeaderLen(), 56);
	PTF_ASSERT_EQUAL(someIpSdLayer->getMessageID(), 0xffff8100);
	PTF_ASSERT_EQUAL(someIpSdLayer->getServiceID(), 0xffff);
	PTF_ASSERT_EQUAL(someIpSdLayer->getMethodID(), 0x8100);
	PTF_ASSERT_EQUAL(someIpSdLayer->getLengthField(), 48);
	PTF_ASSERT_EQUAL(someIpSdLayer->getRequestID(), 0x00000002);
	PTF_ASSERT_EQUAL(someIpSdLayer->getClientID(), 0x0);
	PTF_ASSERT_EQUAL(someIpSdLayer->getSessionID(), 0x2);
	PTF_ASSERT_EQUAL(someIpSdLayer->getProtocolVersion(), 1);
	PTF_ASSERT_EQUAL(someIpSdLayer->getInterfaceVersion(), 1);
	PTF_ASSERT_EQUAL((int)someIpSdLayer->getMessageType(), (int)pcpp::SomeIpLayer::MsgType::NOTIFICATION);
	PTF_ASSERT_EQUAL(someIpSdLayer->getMessageTypeAsInt(), (uint8_t)pcpp::SomeIpLayer::MsgType::NOTIFICATION);
	PTF_ASSERT_EQUAL(someIpSdLayer->getReturnCode(), 0);
	PTF_ASSERT_EQUAL(someIpSdLayer->getNumEntries(), 1);
	PTF_ASSERT_EQUAL(someIpSdLayer->getNumOptions(), 1);
	PTF_ASSERT_EQUAL(someIpSdLayer->toString(), "SOME/IP-SD Layer, 1 entries, 1 options");

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		someIpSdLayer->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"SomeIP","protocolId":45,"length":56,"serviceID":"0xffff","methodID":"0x8100",)"
		    R"("clientID":"0x0","sessionID":2,"protocolVersion":1,"interfaceVersion":1,"messageType":2,)"
		    R"("messageTypeName":"Notification","returnCode":0,"flags":192,"entries":[{"type":"OfferService",)"
		    R"("serviceID":"0xd05f","instanceID":"0x2","majorVersion":1,"ttl":3,"firstOptionIndex":0,)"
		    R"("firstOptionCount":1,"secondOptionIndex":0,"secondOptionCount":0,"minorVersion":0}],)"
		    R"("options":[{"type":"IPv4Endpoint","ipAddress":"160.48.199.28","port":30502,"protocol":"UDP"}]})");
	}

	pcpp::SomeIpSdLayer::EntriesVec entries1 = someIpSdLayer->getEntries();
	PTF_ASSERT_EQUAL(entries1.size(), 1);
	pcpp::SomeIpSdEntry* entry = *(entries1.begin());

	PTF_ASSERT_EQUAL(entry->getLength(), 16);
	PTF_ASSERT_EQUAL(entry->getNumOptions(), 1);
	PTF_ASSERT_EQUAL((uint8_t)entry->getType(), (uint8_t)pcpp::SomeIpSdEntry::EntryType::OfferService);
	PTF_ASSERT_EQUAL(entry->getServiceId(), 0xd05f);
	PTF_ASSERT_EQUAL(entry->getInstanceId(), 0x0002);
	PTF_ASSERT_EQUAL(entry->getMajorVersion(), 1);
	PTF_ASSERT_EQUAL(entry->getTtl(), 3);
	PTF_ASSERT_EQUAL(entry->getMinorVersion(), 0);
	PTF_ASSERT_EQUAL(entry->getDataPtr()[0], 0x01);

	pcpp::SomeIpSdLayer::OptionsVec options = someIpSdLayer->getOptions();
	PTF_ASSERT_EQUAL(options.size(), 1);
	pcpp::SomeIpSdOption* option = *(options.begin());
	PTF_ASSERT_EQUAL(option->getLength(), 12);
	PTF_ASSERT_EQUAL((uint8_t)option->getType(), (uint8_t)pcpp::SomeIpSdOption::OptionType::IPv4Endpoint);
	PTF_ASSERT_EQUAL(option->getDataPtr()[1], 0x09);

	pcpp::SomeIpSdIPv4Option* ipv4Option = dynamic_cast<pcpp::SomeIpSdIPv4Option*>(option);
	PTF_ASSERT_NOT_NULL(ipv4Option);
	PTF_ASSERT_EQUAL(ipv4Option->getIpAddress(), pcpp::IPv4Address("160.48.199.28"));
	PTF_ASSERT_EQUAL(ipv4Option->getProtocol(), pcpp::SomeIpSdProtocolType::SD_UDP);
	PTF_ASSERT_EQUAL(ipv4Option->getPort(), 30502);

	// OfferService (Entry: OfferService, Option: IPv6Endpoint, ConfigurationString)
	PTF_ASSERT_TRUE(someIpSdPacket2.isPacketOfType(pcpp::SomeIP));
	pcpp::SomeIpSdLayer* someIpSdLayer2 = someIpSdPacket2.getLayerOfType<pcpp::SomeIpSdLayer>();
	PTF_ASSERT_NOT_NULL(someIpSdLayer2);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getHeaderLen(), 161);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getMessageID(), 0xffff8100);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getServiceID(), 0xffff);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getMethodID(), 0x8100);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getLengthField(), 153);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getRequestID(), 0x00000002);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getClientID(), 0x0);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getSessionID(), 0x2);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getProtocolVersion(), 1);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getInterfaceVersion(), 1);
	PTF_ASSERT_EQUAL((int)someIpSdLayer2->getMessageType(), (int)pcpp::SomeIpLayer::MsgType::NOTIFICATION);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getMessageTypeAsInt(), (uint8_t)pcpp::SomeIpLayer::MsgType::NOTIFICATION);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getReturnCode(), 0);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getNumEntries(), 1);
	PTF_ASSERT_EQUAL(someIpSdLayer2->getNumOptions(), 2);
	PTF_ASSERT_EQUAL(someIpSdLayer2->toString(), "SOME/IP-SD Layer, 1 entries, 2 options");

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		someIpSdLayer2->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"SomeIP","protocolId":45,"length":161,"serviceID":"0xffff","methodID":"0x8100",)"
		    R"("clientID":"0x0","sessionID":2,"protocolVersion":1,"interfaceVersion":1,"messageType":2,)"
		    R"("messageTypeName":"Notification","returnCode":0,"flags":224,"entries":[{"type":"OfferService",)"
		    R"("serviceID":"0xfffe","instanceID":"0x1","majorVersion":5,"ttl":120,"firstOptionIndex":0,)"
		    R"("firstOptionCount":2,"secondOptionIndex":0,"secondOptionCount":0,"minorVersion":0}],)"
		    R"("options":[{"type":"IPv6Endpoint","ipAddress":"fd53:7cb8:383:4::1:1e5","port":29769,)"
		    R"("protocol":"TCP"},{"type":"ConfigurationString","configurationItems":["category=bridged",)"
		    R"("l6proto=viwi","otherserv=AdaptiveCruiseAssistHMI","txtvers=1","version=5.0.0"]}]})");
	}

	pcpp::SomeIpSdLayer::EntriesVec entries2 = someIpSdLayer2->getEntries();
	PTF_ASSERT_EQUAL(entries2.size(), 1);

	pcpp::SomeIpSdEntry* entry2 = *(entries2.begin());
	PTF_ASSERT_EQUAL(entry2->getLength(), 16);
	PTF_ASSERT_EQUAL(entry2->getNumOptions(), 2);
	PTF_ASSERT_EQUAL((uint8_t)entry2->getType(), (uint8_t)pcpp::SomeIpSdEntry::EntryType::OfferService);
	PTF_ASSERT_EQUAL(entry2->getServiceId(), 0xfffe);
	PTF_ASSERT_EQUAL(entry2->getInstanceId(), 0x0001);
	PTF_ASSERT_EQUAL(entry2->getMajorVersion(), 5);
	PTF_ASSERT_EQUAL(entry2->getTtl(), 120);
	PTF_ASSERT_EQUAL(entry2->getMinorVersion(), 0);
	PTF_ASSERT_EQUAL(entry2->getDataPtr()[0], 0x01);

	pcpp::SomeIpSdLayer::OptionsVec options2 = someIpSdLayer2->getOptions();
	PTF_ASSERT_EQUAL(options2.size(), 2);

	pcpp::SomeIpSdOption* option2_1 = *(options2.begin());
	PTF_ASSERT_EQUAL(option2_1->getLength(), 24);
	PTF_ASSERT_EQUAL((uint8_t)option2_1->getType(), (uint8_t)pcpp::SomeIpSdOption::OptionType::IPv6Endpoint);
	PTF_ASSERT_EQUAL(option2_1->getDataPtr()[1], 0x15);

	pcpp::SomeIpSdIPv6Option* ipv6Option2_1 = dynamic_cast<pcpp::SomeIpSdIPv6Option*>(option2_1);
	PTF_ASSERT_NOT_NULL(ipv6Option2_1);
	PTF_ASSERT_EQUAL(ipv6Option2_1->getIpAddress(), pcpp::IPv6Address("fd53:7cb8:383:4::1:1e5"));
	PTF_ASSERT_EQUAL(ipv6Option2_1->getProtocol(), pcpp::SomeIpSdProtocolType::SD_TCP);
	PTF_ASSERT_EQUAL(ipv6Option2_1->getPort(), 29769);

	pcpp::SomeIpSdOption* option2_2 = *(options2.begin() + 1);
	PTF_ASSERT_EQUAL(option2_2->getLength(), 93);
	PTF_ASSERT_EQUAL((uint8_t)option2_2->getType(), (uint8_t)pcpp::SomeIpSdOption::OptionType::ConfigurationString);
	PTF_ASSERT_EQUAL(option2_2->getDataPtr()[5], 0x63);

	pcpp::SomeIpSdConfigurationOption* configurationOption =
	    dynamic_cast<pcpp::SomeIpSdConfigurationOption*>(option2_2);
	PTF_ASSERT_NOT_NULL(configurationOption);
	for (int i = 0; i < 89; i++)
	{
		PTF_ASSERT_EQUAL(configurationOption->getConfigurationString()[i],
		                 someIpSdPacket2.getRawPacket()->getRawData()[138 + i]);
	}

	pcpp::SomeIpSdLayer::OptionsVec options2Entry0 = someIpSdLayer2->getOptionsFromEntry(0);
	PTF_ASSERT_EQUAL(options2Entry0.size(), 2);

	pcpp::SomeIpSdOption* options2Entry0_1 = *(options2Entry0.begin());
	PTF_ASSERT_EQUAL(options2Entry0_1->getLength(), 24);
	PTF_ASSERT_EQUAL((uint8_t)options2Entry0_1->getType(), (uint8_t)pcpp::SomeIpSdOption::OptionType::IPv6Endpoint);
	PTF_ASSERT_EQUAL(options2Entry0_1->getDataPtr()[1], 0x15);

	pcpp::SomeIpSdOption* options2Entry0_2 = *(options2Entry0.begin() + 1);
	PTF_ASSERT_EQUAL(options2Entry0_2->getLength(), 93);
	PTF_ASSERT_EQUAL((uint8_t)options2Entry0_2->getType(),
	                 (uint8_t)pcpp::SomeIpSdOption::OptionType::ConfigurationString);
	PTF_ASSERT_EQUAL(options2Entry0_2->getDataPtr()[5], 0x63);

	pcpp::SomeIpSdLayer::OptionsVec options2Entry1 = someIpSdLayer2->getOptionsFromEntry(1);
	PTF_ASSERT_EQUAL(options2Entry1.size(), 0);

	// Subscribe (Entry: 2xSubscribeEventgroup, Option: IPv4Endpoint)
	PTF_ASSERT_TRUE(someIpSdPacket3.isPacketOfType(pcpp::SomeIP));
	pcpp::SomeIpSdLayer* someIpSdLayer3 = someIpSdPacket3.getLayerOfType<pcpp::SomeIpSdLayer>();
	PTF_ASSERT_NOT_NULL(someIpSdLayer3);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getHeaderLen(), 72);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getMessageID(), 0xffff8100);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getServiceID(), 0xffff);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getMethodID(), 0x8100);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getLengthField(), 64);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getRequestID(), 0x00000003);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getClientID(), 0x0);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getSessionID(), 0x3);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getProtocolVersion(), 1);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getInterfaceVersion(), 1);
	PTF_ASSERT_EQUAL((int)someIpSdLayer3->getMessageType(), (int)pcpp::SomeIpLayer::MsgType::NOTIFICATION);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getMessageTypeAsInt(), (uint8_t)pcpp::SomeIpLayer::MsgType::NOTIFICATION);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getReturnCode(), 0);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getNumEntries(), 2);
	PTF_ASSERT_EQUAL(someIpSdLayer3->getNumOptions(), 1);
	PTF_ASSERT_EQUAL(someIpSdLayer3->toString(), "SOME/IP-SD Layer, 2 entries, 1 options");

	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		someIpSdLayer3->serialize(serializer);
		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"({"protocolName":"SomeIP","protocolId":45,"length":72,"serviceID":"0xffff","methodID":"0x8100",)"
		    R"("clientID":"0x0","sessionID":3,"protocolVersion":1,"interfaceVersion":1,"messageType":2,)"
		    R"("messageTypeName":"Notification","returnCode":0,"flags":192,)"
		    R"("entries":[{"type":"SubscribeEventgroup","serviceID":"0xd063","instanceID":"0x1",)"
		    R"("majorVersion":1,"ttl":3,"firstOptionIndex":0,"firstOptionCount":1,"secondOptionIndex":0,)"
		    R"("secondOptionCount":0,"counter":0,"eventgroupID":"0x1"},{"type":"SubscribeEventgroup",)"
		    R"("serviceID":"0xd066","instanceID":"0x1","majorVersion":1,"ttl":3,"firstOptionIndex":0,)"
		    R"("firstOptionCount":1,"secondOptionIndex":0,"secondOptionCount":0,"counter":0,)"
		    R"("eventgroupID":"0x1"}],"options":[{"type":"IPv4Endpoint","ipAddress":"160.48.199.101",)"
		    R"("port":58358,"protocol":"UDP"}]})");
	}

	pcpp::SomeIpSdLayer::EntriesVec entries3 = someIpSdLayer3->getEntries();
	PTF_ASSERT_EQUAL(entries3.size(), 2);

	pcpp::SomeIpSdEntry* entry3_1 = *(entries3.begin());
	PTF_ASSERT_EQUAL(entry3_1->getLength(), 16);
	PTF_ASSERT_EQUAL(entry3_1->getNumOptions(), 1);
	PTF_ASSERT_EQUAL((uint8_t)entry3_1->getType(), (uint8_t)pcpp::SomeIpSdEntry::EntryType::SubscribeEventgroup);
	PTF_ASSERT_EQUAL(entry3_1->getServiceId(), 0xd063);
	PTF_ASSERT_EQUAL(entry3_1->getInstanceId(), 0x0001);
	PTF_ASSERT_EQUAL(entry3_1->getMajorVersion(), 1);
	PTF_ASSERT_EQUAL(entry3_1->getTtl(), 3);
	PTF_ASSERT_EQUAL(entry3_1->getCounter(), 0);
	PTF_ASSERT_EQUAL(entry3_1->getEventgroupId(), 1);
	PTF_ASSERT_EQUAL(entry3_1->getDataPtr()[0], 0x06);

	pcpp::SomeIpSdEntry* entry3_2 = *(entries3.begin() + 1);
	PTF_ASSERT_EQUAL(entry3_2->getLength(), 16);
	PTF_ASSERT_EQUAL(entry3_2->getNumOptions(), 1);
	PTF_ASSERT_EQUAL((uint8_t)entry3_2->getType(), (uint8_t)pcpp::SomeIpSdEntry::EntryType::SubscribeEventgroup);
	PTF_ASSERT_EQUAL(entry3_2->getServiceId(), 0xd066);
	PTF_ASSERT_EQUAL(entry3_2->getInstanceId(), 0x0001);
	PTF_ASSERT_EQUAL(entry3_2->getMajorVersion(), 1);
	PTF_ASSERT_EQUAL(entry3_2->getTtl(), 3);
	PTF_ASSERT_EQUAL(entry3_2->getCounter(), 0);
	PTF_ASSERT_EQUAL(entry3_2->getEventgroupId(), 1);
	PTF_ASSERT_EQUAL(entry3_2->getDataPtr()[0], 0x06);

	pcpp::SomeIpSdLayer::OptionsVec options3 = someIpSdLayer3->getOptions();
	PTF_ASSERT_EQUAL(options3.size(), 1);

	pcpp::SomeIpSdOption* option3 = *(options3.begin());
	PTF_ASSERT_EQUAL(option3->getLength(), 12);
	PTF_ASSERT_EQUAL((uint8_t)option3->getType(), (uint8_t)pcpp::SomeIpSdOption::OptionType::IPv4Endpoint);
	PTF_ASSERT_EQUAL(option3->getDataPtr()[1], 0x09);

	delete entry;
	delete option;
	entries1.clear();
	options.clear();

	delete entry2;
	delete option2_1;
	delete option2_2;
	delete options2Entry0_1;
	delete options2Entry0_2;
	entries2.clear();
	options2.clear();
	options2Entry0.clear();

	delete entry3_1;
	delete entry3_2;
	delete option3;
	entries3.clear();
	options3.clear();

	// ConfigurationString option with a zero length field, followed by a 9-byte unknown option
	auto rawPacket4 = createPacketFromHexResource("PacketExamples/SomeIpSdOffer.dat");
	pcpp::Packet someIpSdPacket4(rawPacket4.get());
	pcpp::SomeIpSdLayer* someIpSdLayer4 = someIpSdPacket4.getLayerOfType<pcpp::SomeIpSdLayer>();
	PTF_ASSERT_NOT_NULL(someIpSdLayer4);
	const uint8_t zeroLenOptions[] = { 0x00, 0x00, 0x01, 0x00, 0x06, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	memcpy(someIpSdLayer4->getData() + 44, zeroLenOptions, sizeof(zeroLenOptions));

	pcpp::SomeIpSdLayer::OptionsVec options4 = someIpSdLayer4->getOptions();
	// length 0 must not be parsed as ConfigurationString (isDataValid rejects it)
	PTF_ASSERT_EQUAL(options4.size(), 0);
}

PTF_TEST_CASE(SomeIpSdCreationTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto resource1 = pcpp_tests::loadHexResourceToVector("PacketExamples/SomeIpSdOffer.dat");
	auto resource2 = pcpp_tests::loadHexResourceToVector("PacketExamples/SomeIpSdSubscribe.dat");

	// OfferService (Entry: OfferService, Option: IPv4Endpoint)
	pcpp::SomeIpSdLayer someIpSdLayer(0xffff, 0x8100, 0, 0x2, 0x1, pcpp::SomeIpLayer::MsgType::NOTIFICATION, 0, 0xc0);
	auto pEntry =
	    std::make_unique<pcpp::SomeIpSdEntry>(pcpp::SomeIpSdEntry::EntryType::OfferService, 0xd05f, 2, 1, 3, 0);
	auto pOption = std::make_unique<pcpp::SomeIpSdIPv4Option>(pcpp::SomeIpSdIPv4Option::IPv4OptionType::IPv4Endpoint,
	                                                          pcpp::IPv4Address("160.48.199.28"), 30502,
	                                                          pcpp::SomeIpSdProtocolType::SD_UDP);
	auto offsetEntry = someIpSdLayer.addEntry(*pEntry);
	someIpSdLayer.addOptionTo(offsetEntry, *pOption);

	pcpp::Packet someIpSdPacket(100);
	PTF_ASSERT_TRUE(someIpSdPacket.addLayer(&someIpSdLayer));
	someIpSdPacket.computeCalculateFields();

	PTF_ASSERT_EQUAL(someIpSdPacket.getRawPacket()->getRawDataLen(), resource1.size() - 46);
	PTF_ASSERT_BUF_COMPARE(someIpSdPacket.getRawPacket()->getRawData(), resource1.data() + 46, resource1.size() - 46);

	// Subscribe (Entry: 2xSubscribeEventgroup, Option: IPv4Endpoint)
	pcpp::SomeIpSdLayer someIpSdLayer2(0xffff, 0x8100, 0, 0x3, 0x1, pcpp::SomeIpLayer::MsgType::NOTIFICATION, 0, 0xc0);
	auto pEntry2_1 = std::make_unique<pcpp::SomeIpSdEntry>(pcpp::SomeIpSdEntry::EntryType::SubscribeEventgroup, 0xd063,
	                                                       1, 1, 3, 0, 1);
	auto pEntry2_2 = std::make_unique<pcpp::SomeIpSdEntry>(pcpp::SomeIpSdEntry::EntryType::SubscribeEventgroup, 0xd066,
	                                                       1, 1, 3, 0, 1);
	auto pOption2 = std::make_unique<pcpp::SomeIpSdIPv4Option>(pcpp::SomeIpSdIPv4Option::IPv4OptionType::IPv4Endpoint,
	                                                           pcpp::IPv4Address("160.48.199.101"), 58358,
	                                                           pcpp::SomeIpSdProtocolType::SD_UDP);
	auto offsetEntry2_1 = someIpSdLayer2.addEntry(*pEntry2_1);
	someIpSdLayer2.addOptionTo(offsetEntry2_1, *pOption2);
	auto offsetEntry2_2 = someIpSdLayer2.addEntry(*pEntry2_2);
	someIpSdLayer2.addOptionTo(offsetEntry2_2, *pOption2);

	pcpp::Packet someIpSdPacket2(100);
	PTF_ASSERT_TRUE(someIpSdPacket2.addLayer(&someIpSdLayer2));
	someIpSdPacket2.computeCalculateFields();

	PTF_ASSERT_EQUAL(someIpSdPacket2.getRawPacket()->getRawDataLen(), resource2.size() - 46);
	PTF_ASSERT_BUF_COMPARE(someIpSdPacket2.getRawPacket()->getRawData(), resource2.data() + 46, resource2.size() - 46);

	// addEntry() and addOption() throw if the layer can't be extended, e.g.
	// when the packet buffer is pre-allocated and full
	{
		pcpp::SomeIpSdLayer probe(0xffff, 0x8100, 0, 0x2, 0x1, pcpp::SomeIpLayer::MsgType::NOTIFICATION, 0, 0xc0);
		std::vector<uint8_t> buffer(probe.getDataLen());
		pcpp::SomeIpSdLayer preallocatedLayer(0xffff, 0x8100, 0, 0x2, 0x1, pcpp::SomeIpLayer::MsgType::NOTIFICATION, 0,
		                                      0xc0);
		pcpp::Packet preallocatedPacket(buffer.data(), buffer.size());
		PTF_ASSERT_TRUE(preallocatedPacket.addLayer(&preallocatedLayer));
		SuppressLogs suppressLogs;
		PTF_ASSERT_RAISES(preallocatedLayer.addEntry(*pEntry), std::runtime_error,
		                  "Could not extend the SOME/IP-SD layer to fit the new entry");
		PTF_ASSERT_EQUAL(preallocatedLayer.getNumEntries(), 0);

		// same for an option, in a buffer that fits the entry but not the option
		pcpp::SomeIpSdLayer probeWithEntry(0xffff, 0x8100, 0, 0x2, 0x1, pcpp::SomeIpLayer::MsgType::NOTIFICATION, 0,
		                                   0xc0);
		probeWithEntry.addEntry(*pEntry);
		std::vector<uint8_t> buffer2(probeWithEntry.getDataLen());
		pcpp::SomeIpSdLayer preallocatedLayer2(0xffff, 0x8100, 0, 0x2, 0x1, pcpp::SomeIpLayer::MsgType::NOTIFICATION, 0,
		                                       0xc0);
		pcpp::Packet preallocatedPacket2(buffer2.data(), buffer2.size());
		PTF_ASSERT_TRUE(preallocatedPacket2.addLayer(&preallocatedLayer2));
		uint32_t entryIndex = preallocatedLayer2.addEntry(*pEntry);
		PTF_ASSERT_RAISES(preallocatedLayer2.addOptionTo(entryIndex, *pOption), std::runtime_error,
		                  "Could not extend the SOME/IP-SD layer to fit the new option");
		PTF_ASSERT_EQUAL(preallocatedLayer2.getNumOptions(), 0);
	}
}
