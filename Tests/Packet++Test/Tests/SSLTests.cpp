#include "../TestDefinition.h"
#include "../Utils/TestUtils.h"
#include "EndianPortable.h"
#include "GeneralUtils.h"
#include "Packet.h"
#include "SSLLayer.h"
#include "Serializers.h"
#include "SystemUtils.h"
#include "TcpLayer.h"
#include "Logger.h"
#include <algorithm>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

using pcpp_tests::utils::createPacketFromHexResource;

namespace
{
	std::string serializeToJson(const pcpp::Layer* layer)
	{
		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		layer->serialize(serializer);
		return oss.str();
	}
}  // namespace

PTF_TEST_CASE(SSLClientHelloParsingTest)
{
	timeval time;
	gettimeofday(&time, nullptr);
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-ClientHello1.dat");

	pcpp::Packet clientHelloPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(clientHelloPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLHandshakeLayer* handshakeLayer = clientHelloPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLClientHelloMessage* clientHelloMessage =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>();
	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessageAt(0), clientHelloMessage, ptr);
	PTF_ASSERT_NOT_NULL(clientHelloMessage);
	PTF_ASSERT_EQUAL(handshakeLayer->getRecordType(), pcpp::SSL_HANDSHAKE, enum);
	PTF_ASSERT_EQUAL(handshakeLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_0, enum);
	PTF_ASSERT_EQUAL(clientHelloMessage->getHandshakeType(), pcpp::SSL_CLIENT_HELLO, enum);
	PTF_ASSERT_EQUAL(clientHelloMessage->getHandshakeVersion().asEnum(), pcpp::SSLVersion::TLS1_2, enum);
	uint8_t* random = clientHelloMessage->getClientHelloHeader()->random;
	PTF_ASSERT_EQUAL(random[0], 0x3e, hex);
	PTF_ASSERT_EQUAL(random[8], 0x78, hex);
	PTF_ASSERT_EQUAL(random[27], 0xe5, hex);
	PTF_ASSERT_EQUAL(clientHelloMessage->getSessionIDLength(), 0);
	PTF_ASSERT_NULL(clientHelloMessage->getSessionID());
	PTF_ASSERT_EQUAL(clientHelloMessage->getCipherSuiteCount(), 11);

	uint16_t cipherSuiteIDs[11] = { 0xc02b, 0xc02f, 0xc00a, 0xc009, 0xc013, 0xc014,
		                            0x0033, 0x0039, 0x002f, 0x0035, 0x000a };
	std::string cipherSuiteNames[11] = { "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		                                 "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		                                 "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
		                                 "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		                                 "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		                                 "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
		                                 "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
		                                 "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
		                                 "TLS_RSA_WITH_AES_128_CBC_SHA",
		                                 "TLS_RSA_WITH_AES_256_CBC_SHA",
		                                 "TLS_RSA_WITH_3DES_EDE_CBC_SHA" };
	pcpp::SSLKeyExchangeAlgorithm cipherSuiteKey[11] = {
		pcpp::SSL_KEYX_ECDHE, pcpp::SSL_KEYX_ECDHE, pcpp::SSL_KEYX_ECDHE, pcpp::SSL_KEYX_ECDHE,
		pcpp::SSL_KEYX_ECDHE, pcpp::SSL_KEYX_ECDHE, pcpp::SSL_KEYX_DHE,   pcpp::SSL_KEYX_DHE,
		pcpp::SSL_KEYX_RSA,   pcpp::SSL_KEYX_RSA,   pcpp::SSL_KEYX_RSA
	};

	pcpp::SSLAuthenticationAlgorithm cipherSuiteAuth[11] = {
		pcpp::SSL_AUTH_ECDSA, pcpp::SSL_AUTH_RSA, pcpp::SSL_AUTH_ECDSA, pcpp::SSL_AUTH_ECDSA,
		pcpp::SSL_AUTH_RSA,   pcpp::SSL_AUTH_RSA, pcpp::SSL_AUTH_RSA,   pcpp::SSL_AUTH_RSA,
		pcpp::SSL_AUTH_RSA,   pcpp::SSL_AUTH_RSA, pcpp::SSL_AUTH_RSA
	};

	pcpp::SSLSymmetricEncryptionAlgorithm cipherSuiteSym[11] = {
		pcpp::SSL_SYM_AES_128_GCM, pcpp::SSL_SYM_AES_128_GCM, pcpp::SSL_SYM_AES_256_CBC, pcpp::SSL_SYM_AES_128_CBC,
		pcpp::SSL_SYM_AES_128_CBC, pcpp::SSL_SYM_AES_256_CBC, pcpp::SSL_SYM_AES_128_CBC, pcpp::SSL_SYM_AES_256_CBC,
		pcpp::SSL_SYM_AES_128_CBC, pcpp::SSL_SYM_AES_256_CBC, pcpp::SSL_SYM_3DES_EDE_CBC
	};

	pcpp::SSLHashingAlgorithm cipherSuiteHash[11] = { pcpp::SSL_HASH_SHA256, pcpp::SSL_HASH_SHA256, pcpp::SSL_HASH_SHA,
		                                              pcpp::SSL_HASH_SHA,    pcpp::SSL_HASH_SHA,    pcpp::SSL_HASH_SHA,
		                                              pcpp::SSL_HASH_SHA,    pcpp::SSL_HASH_SHA,    pcpp::SSL_HASH_SHA,
		                                              pcpp::SSL_HASH_SHA,    pcpp::SSL_HASH_SHA };

	PTF_PRINT_VERBOSE("Iterating over cipher suites");
	for (int i = 0; i < clientHelloMessage->getCipherSuiteCount(); i++)
	{
		PTF_PRINT_VERBOSE("Iteration #" << i);
		pcpp::SSLCipherSuite* curCipherSuite = clientHelloMessage->getCipherSuite(i);
		PTF_ASSERT_NOT_NULL(curCipherSuite);
		PTF_ASSERT_EQUAL(curCipherSuite->asString(), cipherSuiteNames[i]);
		PTF_ASSERT_EQUAL(curCipherSuite->getID(), cipherSuiteIDs[i]);
		PTF_ASSERT_EQUAL(curCipherSuite->getKeyExchangeAlg(), cipherSuiteKey[i], enum);
		PTF_ASSERT_EQUAL(curCipherSuite->getAuthAlg(), cipherSuiteAuth[i], enum);
		PTF_ASSERT_EQUAL(curCipherSuite->getSymKeyAlg(), cipherSuiteSym[i], enum);
		PTF_ASSERT_EQUAL(curCipherSuite->getMACAlg(), cipherSuiteHash[i], enum);
	}

	PTF_ASSERT_EQUAL(clientHelloMessage->getCompressionMethodsValue(), 0);
	PTF_ASSERT_EQUAL(handshakeLayer->getHeaderLen(), 188);

	int extCount = clientHelloMessage->getExtensionCount();
	PTF_ASSERT_EQUAL(extCount, 9);
	PTF_ASSERT_EQUAL(clientHelloMessage->getExtensionsLength(), 116);

	pcpp::SSLExtension* ext = clientHelloMessage->getExtension(0);
	PTF_ASSERT_EQUAL(ext->getType(), pcpp::SSL_EXT_SERVER_NAME, enum);
	pcpp::SSLServerNameIndicationExtension* serverNameExt =
	    clientHelloMessage->getExtensionOfType<pcpp::SSLServerNameIndicationExtension>();
	PTF_ASSERT_NOT_NULL(serverNameExt);
	PTF_ASSERT_EQUAL(serverNameExt->getHostName(), "www.google.com");

	pcpp::TLSECPointFormatExtension* ecPointFormatExt =
	    clientHelloMessage->getExtensionOfType<pcpp::TLSECPointFormatExtension>();
	PTF_ASSERT_NOT_NULL(ecPointFormatExt);
	std::vector<uint8_t> ecPointFormatList = ecPointFormatExt->getECPointFormatList();
	PTF_ASSERT_EQUAL(ecPointFormatList.size(), 1);
	PTF_ASSERT_EQUAL(ecPointFormatList.at(0), 0);

	pcpp::TLSSupportedGroupsExtension* supportedGroupsExt =
	    clientHelloMessage->getExtensionOfType<pcpp::TLSSupportedGroupsExtension>();
	PTF_ASSERT_NOT_NULL(supportedGroupsExt);
	std::vector<uint16_t> supportedGroups = supportedGroupsExt->getSupportedGroups();
	PTF_ASSERT_EQUAL(supportedGroups.size(), 3);
	PTF_ASSERT_EQUAL(supportedGroups.at(0), 23);
	PTF_ASSERT_EQUAL(supportedGroups.at(1), 24);
	PTF_ASSERT_EQUAL(supportedGroups.at(2), 25);

	pcpp::SSLExtensionType extTypes[9] = { pcpp::SSL_EXT_SERVER_NAME,
		                                   pcpp::SSL_EXT_RENEGOTIATION_INFO,
		                                   pcpp::SSL_EXT_SUPPORTED_GROUPS,
		                                   pcpp::SSL_EXT_EC_POINT_FORMATS,
		                                   pcpp::SSL_EXT_SESSIONTICKET_TLS,
		                                   pcpp::SSL_EXT_Unknown,
		                                   pcpp::SSL_EXT_APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
		                                   pcpp::SSL_EXT_STATUS_REQUEST,
		                                   pcpp::SSL_EXT_SIGNATURE_ALGORITHMS };

	uint16_t extLength[9] = { 19, 1, 8, 2, 0, 0, 23, 5, 22 };

	PTF_PRINT_VERBOSE("Iterating over extensions");
	for (int i = 0; i < extCount; i++)
	{
		PTF_PRINT_VERBOSE("Iteration #" << i);
		pcpp::SSLExtension* curExt = clientHelloMessage->getExtension(i);
		PTF_ASSERT_EQUAL(curExt->getType(), extTypes[i], enum);
		PTF_ASSERT_EQUAL(curExt->getLength(), extLength[i]);
		PTF_ASSERT_EQUAL(clientHelloMessage->getExtensionOfType(extTypes[i]), curExt, ptr);
	}

	auto baseFieldCount = pcpp::Layer::SerializedFields::all().size();
	PTF_ASSERT_EQUAL(pcpp::SSLLayer::SerializedFields::all().size(), baseFieldCount + 2);
	PTF_ASSERT_EQUAL(pcpp::SSLHandshakeLayer::SerializedFields::all().size(), baseFieldCount + 3);
	PTF_ASSERT_TRUE(pcpp::SSLHandshakeLayer::SerializedFields::ClientHelloMessage.hasChildren());
	PTF_ASSERT_EQUAL(pcpp::SSLHandshakeLayer::SerializedFields::ClientHelloMessage.getChildren().size(), 8);
	PTF_ASSERT_EQUAL(pcpp::SSLHandshakeLayer::SerializedFields::ServerHelloMessage.getChildren().size(), 8);
	PTF_ASSERT_EQUAL(pcpp::SSLHandshakeLayer::SerializedFields::Message.getChildren().size(), 3);
	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":188,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.0","messages":[{"type":"ClientHello","messageLength":183,)json"
	                 R"json("isComplete":true,"handshakeVersion":"TLS 1.2","sessionId":"","cipherSuites":[)json"
	                 R"json("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",)json"
	                 R"json("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",)json"
	                 R"json("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA","TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",)json"
	                 R"json("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA","TLS_DHE_RSA_WITH_AES_128_CBC_SHA",)json"
	                 R"json("TLS_DHE_RSA_WITH_AES_256_CBC_SHA","TLS_RSA_WITH_AES_128_CBC_SHA",)json"
	                 R"json("TLS_RSA_WITH_AES_256_CBC_SHA","TLS_RSA_WITH_3DES_EDE_CBC_SHA"],)json"
	                 R"json("compressionMethod":0,"extensions":[)json"
	                 R"json({"type":"ServerName","length":19,"hostName":"www.google.com"},)json"
	                 R"json({"type":"RenegotiationInfo","length":1},{"type":"SupportedGroups","length":8,)json"
	                 R"json("supportedGroups":[23,24,25]},{"type":"EcPointFormats","length":2,)json"
	                 R"json("ecPointFormats":[0]},{"type":"SessionTicket","length":0},)json"
	                 R"json({"type":"Unknown (0x3374)","length":0},)json"
	                 R"json({"type":"ApplicationLayerProtocolNegotiation","length":23},)json"
	                 R"json({"type":"StatusRequest","length":5},)json"
	                 R"json({"type":"SignatureAlgorithms","length":22}]}]})json");
}  // SSLClientHelloParsingTest

PTF_TEST_CASE(SSLHelloTruncatedVersionTest)
{
	uint8_t clientHelloData[sizeof(pcpp::ssl_tls_handshake_layer)] = {};
	clientHelloData[0] = pcpp::SSL_CLIENT_HELLO;
	pcpp::SSLClientHelloMessage clientHelloMessage(clientHelloData, sizeof(clientHelloData), nullptr);

	PTF_ASSERT_EQUAL(clientHelloMessage.getHandshakeVersion().asUInt(), 0);
	auto clientFingerprint = clientHelloMessage.generateTLSFingerprint();
	PTF_ASSERT_EQUAL(clientFingerprint.tlsVersion, 0);

	uint8_t serverHelloData[sizeof(pcpp::ssl_tls_handshake_layer)] = {};
	serverHelloData[0] = pcpp::SSL_SERVER_HELLO;
	pcpp::SSLServerHelloMessage serverHelloMessage(serverHelloData, sizeof(serverHelloData), nullptr);

	PTF_ASSERT_EQUAL(serverHelloMessage.getHandshakeVersion().asUInt(), 0);
	auto serverFingerprint = serverHelloMessage.generateTLSFingerprint();
	PTF_ASSERT_EQUAL(serverFingerprint.tlsVersion, 0);
}  // SSLHelloTruncatedVersionTest

PTF_TEST_CASE(SSLExtensionWithZeroSizeTest)
{
	timeval time;
	gettimeofday(&time, nullptr);
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/tls_zero_size_ext.dat");

	pcpp::Packet clientHelloPacket(rawPacket1.get());

	pcpp::SSLHandshakeLayer* handshakeLayer = clientHelloPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	pcpp::SSLClientHelloMessage* clientHelloMessage =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>();
	PTF_ASSERT_NOT_NULL(clientHelloMessage);

	PTF_ASSERT_EQUAL(clientHelloMessage->getExtensionCount(), 7);
	pcpp::SSLExtension* zeroSizeExt = clientHelloMessage->getExtension(6);
	PTF_ASSERT_NOT_NULL(zeroSizeExt);
	PTF_ASSERT_EQUAL(zeroSizeExt->getType(), pcpp::SSL_EXT_SIGNED_CERTIFICATE_TIMESTAMP, enum);
	PTF_ASSERT_EQUAL(zeroSizeExt->getLength(), 0);
	PTF_ASSERT_EQUAL(zeroSizeExt->getTotalLength(), 4);
	PTF_ASSERT_NULL(zeroSizeExt->getData());

}  // SSLExtensionWithZeroSizeTest

PTF_TEST_CASE(SSLAppDataParsingTest)
{
	timeval time;
	gettimeofday(&time, nullptr);
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-MultipleAppData.dat");

	pcpp::Packet appDataPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(appDataPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLApplicationDataLayer* appDataLayer = appDataPacket.getLayerOfType<pcpp::SSLApplicationDataLayer>();
	PTF_ASSERT_NOT_NULL(appDataLayer);
	PTF_ASSERT_EQUAL(serializeToJson(appDataLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":885,)json"
	                 R"json("recordType":"ApplicationData","recordVersion":"TLS 1.2"})json");

	PTF_ASSERT_EQUAL(appDataLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_2, enum);
	PTF_ASSERT_EQUAL(appDataLayer->getRecordType(), pcpp::SSL_APPLICATION_DATA, enum);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedDataLen(), 880);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[0], 0, hex);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[16], 0xd9, hex);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[77], 0x19, hex);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[869], 0xbc, hex);

	PTF_ASSERT_NOT_NULL(appDataLayer->getNextLayer());
	PTF_ASSERT_EQUAL(appDataLayer->getNextLayer()->getProtocol(), pcpp::SSL, enum);
	appDataLayer = dynamic_cast<pcpp::SSLApplicationDataLayer*>(appDataLayer->getNextLayer());
	PTF_ASSERT_NOT_NULL(appDataLayer);

	PTF_ASSERT_EQUAL(appDataLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_2, enum);
	PTF_ASSERT_EQUAL(appDataLayer->getRecordType(), pcpp::SSL_APPLICATION_DATA, enum);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedDataLen(), 41);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[0], 0, hex);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[19], 0x7d, hex);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[40], 0xec, hex);

	PTF_ASSERT_NULL(appDataLayer->getNextLayer());
}  // SSLAppDataParsingTest

PTF_TEST_CASE(SSLAlertParsingTest)
{
	timeval time;
	gettimeofday(&time, nullptr);
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-AlertClear.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/SSL-AlertEnc.dat");

	pcpp::Packet clearAlertPacket(rawPacket1.get());
	pcpp::Packet encAlertPacket(rawPacket2.get());

	PTF_ASSERT_TRUE(clearAlertPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLAlertLayer* clearAlertLayer = clearAlertPacket.getLayerOfType<pcpp::SSLAlertLayer>();
	PTF_ASSERT_NOT_NULL(clearAlertLayer);
	PTF_ASSERT_EQUAL(clearAlertLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_0, enum);
	PTF_ASSERT_EQUAL(clearAlertLayer->getRecordType(), pcpp::SSL_ALERT, enum);
	PTF_ASSERT_EQUAL(clearAlertLayer->getAlertLevel(), pcpp::SSL_ALERT_LEVEL_FATAL, enum);
	PTF_ASSERT_EQUAL(clearAlertLayer->getAlertDescription(), pcpp::SSL_ALERT_PROTOCOL_VERSION, enum);
	PTF_ASSERT_EQUAL(clearAlertLayer->getRecordLayer()->length, be16toh(2));
	PTF_ASSERT_NULL(clearAlertLayer->getNextLayer());

	PTF_ASSERT_TRUE(encAlertPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLAlertLayer* encAlertLayer = encAlertPacket.getLayerOfType<pcpp::SSLAlertLayer>();
	PTF_ASSERT_NOT_NULL(encAlertLayer);
	PTF_ASSERT_EQUAL(encAlertLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_2, enum);
	PTF_ASSERT_EQUAL(encAlertLayer->getRecordType(), pcpp::SSL_ALERT, enum);
	PTF_ASSERT_EQUAL(encAlertLayer->getAlertLevel(), pcpp::SSL_ALERT_LEVEL_ENCRYPTED, enum);
	PTF_ASSERT_EQUAL(encAlertLayer->getAlertDescription(), pcpp::SSL_ALERT_ENCRYPTED, enum);
	PTF_ASSERT_EQUAL(encAlertLayer->getRecordLayer()->length, be16toh(26));
	PTF_ASSERT_EQUAL(encAlertLayer->getHeaderLen(), 31);

	PTF_ASSERT_EQUAL(pcpp::SSLAlertLayer::SerializedFields::all().size(),
	                 pcpp::SSLLayer::SerializedFields::all().size() + 2);
	PTF_ASSERT_EQUAL(serializeToJson(clearAlertLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":7,"recordType":"Alert",)json"
	                 R"json("recordVersion":"TLS 1.0","alertLevel":"Fatal",)json"
	                 R"json("alertDescription":"ProtocolVersion"})json");
	PTF_ASSERT_EQUAL(serializeToJson(encAlertLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":31,"recordType":"Alert",)json"
	                 R"json("recordVersion":"TLS 1.2","alertLevel":"Encrypted",)json"
	                 R"json("alertDescription":"Encrypted"})json");
}  // SSLAlertParsingTest

/**
 * Testing: server-hello, change-cipher-spec, encrypted handshake message
 */
PTF_TEST_CASE(SSLMultipleRecordParsingTest)
{
	timeval time;
	gettimeofday(&time, nullptr);
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-MultipleRecords1.dat");

	pcpp::Packet multipleRecordsPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(multipleRecordsPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLHandshakeLayer* handshakeLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLServerHelloMessage* serverHelloMessage =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLServerHelloMessage>();
	PTF_ASSERT_NOT_NULL(serverHelloMessage);
	PTF_ASSERT_EQUAL(serverHelloMessage->getSessionIDLength(), 32);
	PTF_ASSERT_EQUAL(serverHelloMessage->getSessionID()[0], 0xbf, hex);
	PTF_ASSERT_EQUAL(serverHelloMessage->getSessionID()[31], 0x44, hex);
	PTF_ASSERT_EQUAL(serverHelloMessage->getCipherSuite()->asString(), "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256");
	PTF_ASSERT_EQUAL(serverHelloMessage->getCipherSuite()->getSymKeyAlg(), pcpp::SSL_SYM_AES_128_GCM, enum);
	PTF_ASSERT_EQUAL(serverHelloMessage->getExtensionsLength(), 20);
	PTF_ASSERT_EQUAL(serverHelloMessage->getExtensionCount(), 3);
	uint16_t extensionsLength[3] = { 1, 5, 2 };
	uint16_t totalExtensionsLength[3] = { 5, 9, 6 };
	pcpp::SSLExtensionType extensionTypes[3] = { pcpp::SSL_EXT_RENEGOTIATION_INFO,
		                                         pcpp::SSL_EXT_APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
		                                         pcpp::SSL_EXT_EC_POINT_FORMATS };
	uint8_t extensionDataFirstByte[3] = { 0, 0, 1 };
	PTF_PRINT_VERBOSE("iterating over SSL extensions");
	for (int i = 0; i < 3; i++)
	{
		PTF_PRINT_VERBOSE("Iteration #" << i);
		pcpp::SSLExtension* curExt = serverHelloMessage->getExtension(i);
		PTF_ASSERT_EQUAL(curExt->getLength(), extensionsLength[i]);
		PTF_ASSERT_EQUAL(curExt->getTotalLength(), totalExtensionsLength[i]);
		PTF_ASSERT_EQUAL(curExt->getType(), extensionTypes[i], enum);
		PTF_ASSERT_EQUAL(curExt->getData()[0], extensionDataFirstByte[i]);
	}
	pcpp::TLSECPointFormatExtension* ecPointFormatExt =
	    serverHelloMessage->getExtensionOfType<pcpp::TLSECPointFormatExtension>();
	PTF_ASSERT_NOT_NULL(ecPointFormatExt);
	std::vector<uint8_t> ecPointFormatList = ecPointFormatExt->getECPointFormatList();
	PTF_ASSERT_EQUAL(ecPointFormatList.size(), 1);
	PTF_ASSERT_EQUAL(ecPointFormatList.at(0), 0);

	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":101,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.2","messages":[{"type":"ServerHello","messageLength":96,)json"
	                 R"json("isComplete":true,"handshakeVersion":"TLS 1.2",)json"
	                 R"json("sessionId":"bf9067ff8551c1c425ec44edc36a67c6c4e65c6a3d538a8ab3cec7f2e971b344",)json"
	                 R"json("cipherSuite":"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256","compressionMethod":0,)json"
	                 R"json("extensions":[{"type":"RenegotiationInfo","length":1},)json"
	                 R"json({"type":"ApplicationLayerProtocolNegotiation","length":5},)json"
	                 R"json({"type":"EcPointFormats","length":2,"ecPointFormats":[0]}]}]})json");

	pcpp::SSLChangeCipherSpecLayer* ccsLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLChangeCipherSpecLayer>();
	PTF_ASSERT_NOT_NULL(ccsLayer);
	PTF_ASSERT_EQUAL(ccsLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_2, enum);
	PTF_ASSERT_EQUAL(ccsLayer->getRecordType(), pcpp::SSL_CHANGE_CIPHER_SPEC, enum);
	PTF_ASSERT_EQUAL(ccsLayer->getHeaderLen(), 6);
	PTF_ASSERT_EQUAL(serializeToJson(ccsLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":6,)json"
	                 R"json("recordType":"ChangeCipherSpec","recordVersion":"TLS 1.2"})json");

	handshakeLayer = multipleRecordsPacket.getNextLayerOfType<pcpp::SSLHandshakeLayer>(handshakeLayer);
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLUnknownMessage* unknownMessage = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLUnknownMessage>();
	PTF_ASSERT_NOT_NULL(unknownMessage);
	PTF_ASSERT_EQUAL(unknownMessage->getHandshakeType(), pcpp::SSL_HANDSHAKE_UNKNOWN, enum);
	PTF_ASSERT_EQUAL(unknownMessage->getMessageLength(), 40);
	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":45,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.2","messages":[)json"
	                 R"json({"type":"Unknown","messageLength":40,"isComplete":true}]})json");

	// Truncated server hello: the cipher-suite can't be parsed and is serialized as null
	auto* sslLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLLayer>();
	size_t sslOffset = sslLayer->getData() - rawPacket1->getRawData();
	pcpp::RawPacket truncatedRawPacket(rawPacket1->getRawData(), static_cast<int>(sslOffset + 77),
	                                   rawPacket1->getPacketTimeStamp(), false);
	pcpp::Packet truncatedPacket(&truncatedRawPacket);
	handshakeLayer = truncatedPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":77,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.2","messages":[{"type":"ServerHello","messageLength":72,)json"
	                 R"json("isComplete":false,"handshakeVersion":"TLS 1.2",)json"
	                 R"json("sessionId":"bf9067ff8551c1c425ec44edc36a67c6c4e65c6a3d538a8ab3cec7f2e971b344",)json"
	                 R"json("cipherSuite":null,"compressionMethod":255,"extensions":[]}]})json");
}  // SSLMultipleRecordParsingTest

/**
 * Testing: client-key-exchange
 */
PTF_TEST_CASE(SSLMultipleRecordParsing2Test)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-MultipleRecords2.dat");

	pcpp::Packet multipleRecordsPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(multipleRecordsPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLHandshakeLayer* handshakeLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);

	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLClientKeyExchangeMessage* clientKeyExMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientKeyExchangeMessage>();
	PTF_ASSERT_NOT_NULL(clientKeyExMsg);
	PTF_ASSERT_EQUAL(clientKeyExMsg->getHandshakeType(), pcpp::SSL_CLIENT_KEY_EXCHANGE, enum);
	PTF_ASSERT_EQUAL(clientKeyExMsg->getMessageLength(), 70);
	PTF_ASSERT_EQUAL(clientKeyExMsg->getClientKeyExchangeParamsLength(), 66);
	PTF_ASSERT_EQUAL(clientKeyExMsg->getClientKeyExchangeParams()[0], 0x41, hex);
	PTF_ASSERT_EQUAL(clientKeyExMsg->getClientKeyExchangeParams()[10], 0xf2, hex);
	PTF_ASSERT_EQUAL(clientKeyExMsg->getClientKeyExchangeParams()[65], 0xdc, hex);

	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":75,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.2","messages":[)json"
	                 R"json({"type":"ClientKeyExchange","messageLength":70,"isComplete":true}]})json");
}  // SSLMultipleRecordParsing2Test

/**
 * Testing - certificate, certificate-request
 */
PTF_TEST_CASE(SSLMultipleRecordParsing3Test)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-MultipleRecords3.dat");

	pcpp::Packet multipleRecordsPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(multipleRecordsPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLHandshakeLayer* handshakeLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);

	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 5);

	pcpp::SSLCertificateMessage* certMsg = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLCertificateMessage>();
	PTF_ASSERT_NOT_NULL(certMsg);
	PTF_ASSERT_EQUAL(certMsg->getHandshakeType(), pcpp::SSL_CERTIFICATE, enum);
	PTF_ASSERT_EQUAL(certMsg->getMessageLength(), 4966);
	PTF_ASSERT_EQUAL(certMsg->getNumOfCertificates(), 3);
	PTF_ASSERT_NULL(certMsg->getCertificate(1000));

	{
		auto cert = certMsg->getCertificate(0);
		PTF_ASSERT_NOT_NULL(cert);
		PTF_ASSERT_TRUE(cert->allDataExists());
		PTF_ASSERT_EQUAL(cert->getDataLength(), 1509);
		auto asn1Record = cert->getRootAsn1Record();
		PTF_ASSERT_NOT_NULL(asn1Record);
		PTF_ASSERT_EQUAL(asn1Record->getSubRecords().size(), 3);
		auto x509Cert = cert->getX509Certificate();
		PTF_ASSERT_EQUAL(
		    x509Cert->getIssuer().toString(),
		    "C=US, ST=Washington, L=Seattle, O=Hubspan, Inc., OU=Development, CN=LDAP Intermediate CA, E=dev.ca@hubspan.com");
	}

	{
		auto cert = certMsg->getCertificate(1);
		PTF_ASSERT_NOT_NULL(cert);
		PTF_ASSERT_TRUE(cert->allDataExists());
		PTF_ASSERT_EQUAL(cert->getDataLength(), 1728);
		auto x509Cert = cert->getX509Certificate();
		PTF_ASSERT_EQUAL(
		    x509Cert->getSubject().toString(),
		    "C=US, ST=Washington, L=Seattle, O=Hubspan, Inc., OU=Development, CN=LDAP Intermediate CA, E=dev.ca@hubspan.com");
	}

	{
		auto cert = certMsg->getCertificate(2);
		PTF_ASSERT_NOT_NULL(cert);
		PTF_ASSERT_TRUE(cert->allDataExists());
		PTF_ASSERT_EQUAL(cert->getDataLength(), 1713);
		auto x509Cert = cert->getX509Certificate();
		PTF_ASSERT_EQUAL(
		    x509Cert->getSubject().toString(),
		    "C=US, ST=Washington, O=Hubspan, Inc., OU=Development, CN=Internal Development CA, E=dev.ca@hubspan.com");
	}

	pcpp::SSLCertificateRequestMessage* certReqMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLCertificateRequestMessage>();
	PTF_ASSERT_TRUE(certReqMsg->isMessageComplete());
	PTF_ASSERT_EQUAL(certReqMsg->getHandshakeType(), pcpp::SSL_CERTIFICATE_REQUEST, enum);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateTypes().size(), 2);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateTypes().at(0), pcpp::SSL_CCT_RSA_SIGN, enum);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateTypes().at(1), pcpp::SSL_CCT_DSS_SIGN, enum);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateAuthorityLength(), 110);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateAuthorityData()[0], 0x0, hex);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateAuthorityData()[1], 0x6c, hex);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateAuthorityData()[14], 0x2, hex);
	PTF_ASSERT_EQUAL(certReqMsg->getCertificateAuthorityData()[47], 0x13, hex);

	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":5521,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.0","messages":[{"type":"ServerHello","messageLength":81,)json"
	                 R"json("isComplete":true,"handshakeVersion":"TLS 1.0",)json"
	                 R"json("sessionId":"50a54f222919ee82879d9f98ffd855ce3ea2c0ada45087e5f76fac63143a280d",)json"
	                 R"json("cipherSuite":"TLS_DHE_DSS_WITH_AES_256_CBC_SHA","compressionMethod":0,)json"
	                 R"json("extensions":[{"type":"RenegotiationInfo","length":1}]},{"type":"Certificate",)json"
	                 R"json("messageLength":4966,"isComplete":true,"numOfCertificates":3},)json"
	                 R"json({"type":"ServerKeyExchange","messageLength":346,"isComplete":true},)json"
	                 R"json({"type":"CertificateRequest","messageLength":119,"isComplete":true,)json"
	                 R"json("certificateTypes":["RsaSign","DssSign"]},)json"
	                 R"json({"type":"ServerHelloDone","messageLength":4,"isComplete":true}]})json");
}  // SSLMultipleRecordParsing3Test

/**
 * Testing: server-key-exchange, server-hello-done
 */
PTF_TEST_CASE(SSLMultipleRecordParsing4Test)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-MultipleRecords4.dat");

	pcpp::Packet multipleRecordsPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(multipleRecordsPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLHandshakeLayer* handshakeLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);

	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLServerKeyExchangeMessage* serverKeyExMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLServerKeyExchangeMessage>();
	PTF_ASSERT_NOT_NULL(serverKeyExMsg);
	PTF_ASSERT_EQUAL(serverKeyExMsg->getHandshakeType(), pcpp::SSL_SERVER_KEY_EXCHANGE, enum);
	PTF_ASSERT_EQUAL(serverKeyExMsg->getMessageLength(), 333);
	PTF_ASSERT_EQUAL(serverKeyExMsg->getServerKeyExchangeParamsLength(), 329);
	PTF_ASSERT_EQUAL(serverKeyExMsg->getServerKeyExchangeParams()[0], 0x03, hex);
	PTF_ASSERT_EQUAL(serverKeyExMsg->getServerKeyExchangeParams()[10], 0x7a, hex);
	PTF_ASSERT_EQUAL(serverKeyExMsg->getServerKeyExchangeParams()[328], 0x33, hex);

	handshakeLayer = multipleRecordsPacket.getNextLayerOfType<pcpp::SSLHandshakeLayer>(handshakeLayer);
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLServerHelloDoneMessage* serverHelloDoneMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLServerHelloDoneMessage>();
	PTF_ASSERT_NOT_NULL(serverHelloDoneMsg);
	PTF_ASSERT_EQUAL(serverHelloDoneMsg->getHandshakeType(), pcpp::SSL_SERVER_DONE, enum);
	PTF_ASSERT_EQUAL(serverHelloDoneMsg->getMessageLength(), 4);
	PTF_ASSERT_EQUAL(serverHelloDoneMsg, handshakeLayer->getHandshakeMessageAt(0), ptr);
}  // SSLMultipleRecordParsing4Test

/**
 * Testing: change-cipher-spec, encrypted-handshake-message, application-data
 */
PTF_TEST_CASE(SSLMultipleRecordParsing5Test)
{
	timeval time;
	gettimeofday(&time, nullptr);
	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-MultipleRecords5.dat");

	pcpp::Packet multipleRecordsPacket(rawPacket1.get());

	pcpp::SSLChangeCipherSpecLayer* ccsLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLChangeCipherSpecLayer>();
	PTF_ASSERT_NOT_NULL(ccsLayer);
	PTF_ASSERT_EQUAL(ccsLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_2, enum);
	PTF_ASSERT_EQUAL(ccsLayer->getRecordType(), pcpp::SSL_CHANGE_CIPHER_SPEC, enum);
	PTF_ASSERT_EQUAL(ccsLayer->getHeaderLen(), 6);

	pcpp::SSLHandshakeLayer* handshakeLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLUnknownMessage* unknownMessage = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLUnknownMessage>();
	PTF_ASSERT_NOT_NULL(unknownMessage);
	PTF_ASSERT_EQUAL(unknownMessage->getHandshakeType(), pcpp::SSL_HANDSHAKE_UNKNOWN, enum);
	PTF_ASSERT_EQUAL(unknownMessage->getMessageLength(), 40);

	pcpp::SSLApplicationDataLayer* appDataLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLApplicationDataLayer>();
	PTF_ASSERT_NOT_NULL(appDataLayer);
	PTF_ASSERT_EQUAL(appDataLayer->getRecordVersion().asEnum(), pcpp::SSLVersion::TLS1_2, enum);
	PTF_ASSERT_EQUAL(appDataLayer->getRecordType(), pcpp::SSL_APPLICATION_DATA, enum);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedDataLen(), 64);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[0], 0, hex);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[16], 0x07, hex);
	PTF_ASSERT_EQUAL(appDataLayer->getEncryptedData()[61], 0x92, hex);
	PTF_ASSERT_NULL(appDataLayer->getNextLayer());
}  // SSLMultipleRecordParsing5Test

PTF_TEST_CASE(SSLPartialCertificateParseTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-PartialCertificate1.dat");

	pcpp::Packet partialCertPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(partialCertPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLHandshakeLayer* handshakeLayer = partialCertPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	handshakeLayer = partialCertPacket.getNextLayerOfType<pcpp::SSLHandshakeLayer>(handshakeLayer);
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	pcpp::SSLCertificateMessage* certMsg = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLCertificateMessage>();
	PTF_ASSERT_NOT_NULL(certMsg);
	PTF_ASSERT_FALSE(certMsg->isMessageComplete());
	PTF_ASSERT_EQUAL(certMsg->getNumOfCertificates(), 1);
	pcpp::SSLx509Certificate* cert = certMsg->getCertificate(0);
	PTF_ASSERT_FALSE(cert->allDataExists());
	PTF_ASSERT_EQUAL(cert->getDataLength(), 1266);
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_NULL(cert->getX509Certificate());
		PTF_ASSERT_NULL(cert->getRootAsn1Record());
	}

	auto rawPacket2 = createPacketFromHexResource("PacketExamples/SSL-PartialCertificate2.dat");

	pcpp::Packet partialCertPacket2(rawPacket2.get());

	PTF_ASSERT_TRUE(partialCertPacket2.isPacketOfType(pcpp::SSL));
	handshakeLayer = partialCertPacket2.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	handshakeLayer = partialCertPacket2.getNextLayerOfType<pcpp::SSLHandshakeLayer>(handshakeLayer);
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	certMsg = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLCertificateMessage>();
	PTF_ASSERT_NOT_NULL(certMsg);
	PTF_ASSERT_FALSE(certMsg->isMessageComplete());
	PTF_ASSERT_EQUAL(certMsg->getNumOfCertificates(), 1);
	cert = certMsg->getCertificate(0);
	PTF_ASSERT_FALSE(cert->allDataExists());
	PTF_ASSERT_EQUAL(cert->getDataLength(), 1268);
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_NULL(cert->getX509Certificate());
		PTF_ASSERT_NULL(cert->getRootAsn1Record());
	}
}  // SSLPartialCertificateParseTest

PTF_TEST_CASE(SSLNewSessionTicketParseTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-NewSessionTicket.dat");

	pcpp::Packet sslPacket(rawPacket1.get());

	PTF_ASSERT_TRUE(sslPacket.isPacketOfType(pcpp::SSL));
	pcpp::SSLHandshakeLayer* handshakeLayer = sslPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);

	PTF_ASSERT_EQUAL(handshakeLayer->getHandshakeMessagesCount(), 1);
	pcpp::SSLNewSessionTicketMessage* newSessionTicketMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLNewSessionTicketMessage>();
	PTF_ASSERT_NOT_NULL(newSessionTicketMsg);
	PTF_ASSERT_TRUE(newSessionTicketMsg->isMessageComplete());
	PTF_ASSERT_EQUAL(newSessionTicketMsg->getHandshakeType(), pcpp::SSL_NEW_SESSION_TICKET, enum);
	PTF_ASSERT_EQUAL(newSessionTicketMsg->getSessionTicketDataLength(), 214);
	PTF_ASSERT_EQUAL(newSessionTicketMsg->getSessionTicketData()[0], 0, hex);
	PTF_ASSERT_EQUAL(newSessionTicketMsg->getSessionTicketData()[16], 0xf9, hex);
	PTF_ASSERT_EQUAL(newSessionTicketMsg->getSessionTicketData()[213], 0x75, hex);

	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":223,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.2","messages":[)json"
	                 R"json({"type":"NewSessionTicket","messageLength":218,"isComplete":true}]})json");
}  // SSLNewSessionTicketParseTest

PTF_TEST_CASE(SSLMalformedPacketParsing)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/ssl-malformed1.dat");

	pcpp::Packet badSSLPacket(rawPacket1.get());

	pcpp::SSLHandshakeLayer* handshakeLayer = badSSLPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	pcpp::SSLClientHelloMessage* clientHelloMessage =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>();
	PTF_ASSERT_NOT_NULL(clientHelloMessage);
	PTF_ASSERT_EQUAL(clientHelloMessage->getExtensionCount(), 1);
}  // SSLMalformedPacketParsing

PTF_TEST_CASE(SSLECPointFormatExtensionZeroLengthTest)
{
	// Malformed EC Point Formats extension data payload:
	// Bytes 0-1: { 0x00, 0x0b } -> Extension Type = 11 (EC Point Formats)
	// Bytes 2-3: { 0x00, 0x00 } -> Extension Length = 0
	// (This is malformed because it lacks the mandatory 1-byte list length field.
	// It intentionally triggers the integer underflow vulnerability.)
	uint8_t malformedExtData[] = { 0x00, 0x0b, 0x00, 0x00 };

	pcpp::TLSECPointFormatExtension ecPointExt(malformedExtData, sizeof(malformedExtData));
	std::vector<uint8_t> ecPointFormatList = ecPointExt.getECPointFormatList();

	PTF_ASSERT_TRUE(ecPointFormatList.empty());
}  // SSLECPointFormatExtensionZeroLengthTest

PTF_TEST_CASE(SSLSupportedVersionsExtensionZeroLengthTest)
{
	// Malformed Supported Versions extension:
	// Bytes 0-1: { 0x00, 0x2b } -> Extension Type = 43 (Supported Versions)
	// Bytes 2-3: { 0x00, 0x00 } -> Extension Length = 0
	// (This is malformed because it lacks both the version of a server hello and the list length of a client hello.)
	uint8_t malformedExtData[] = { 0x00, 0x2b, 0x00, 0x00 };

	pcpp::SSLSupportedVersionsExtension supportedVersionsExt(malformedExtData, sizeof(malformedExtData));
	PTF_ASSERT_TRUE(supportedVersionsExt.getSupportedVersions().empty());
}  // SSLSupportedVersionsExtensionZeroLengthTest

PTF_TEST_CASE(SSLServerNameIndicationExtensionTruncatedTest)
{
	// A Server Name Indication extension needs at least 5 bytes of data: the server name list length (2 bytes),
	// the name type (1 byte) and the host name length (2 bytes). The bytes after the extension must not be read.
	uint8_t extData[] = { 0x00, 0x00,                    // Extension Type = 0 (Server Name)
		                  0x00, 0x00,                    // Extension Length, set below
		                  0x00, 0x05, 0x00, 0x00, 0x03,  // list length, name type, host name length
		                  'f',  'o',  'o' };

	for (uint8_t extLength = 0; extLength < 5; extLength++)
	{
		extData[3] = extLength;
		pcpp::SSLServerNameIndicationExtension serverNameExt(extData, sizeof(extData));
		PTF_ASSERT_EQUAL(serverNameExt.getHostName(), "");
	}

	// the complete extension is parsed as before
	extData[3] = 8;
	pcpp::SSLServerNameIndicationExtension serverNameExt(extData, sizeof(extData));
	PTF_ASSERT_EQUAL(serverNameExt.getHostName(), "foo");
}  // SSLServerNameIndicationExtensionTruncatedTest

PTF_TEST_CASE(SSLAlertLayerTruncatedTest)
{
	// The layer takes ownership of the data, so it has to be allocated on the heap.
	// Only the first dataLen bytes are given to the layer, the others must not be read.
	auto createAlertLayer = [](const std::vector<uint8_t>& bytes, size_t dataLen) {
		auto* data = new uint8_t[bytes.size()];
		std::copy(bytes.begin(), bytes.end(), data);
		return std::make_unique<pcpp::SSLAlertLayer>(data, dataLen, nullptr, nullptr);
	};

	// A fatal protocol_version alert record followed by a byte that belongs to the next record
	const std::vector<uint8_t> alertBytes = { 0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46, 0x16 };

	// the complete alert
	auto alertLayer = createAlertLayer(alertBytes, 7);
	PTF_ASSERT_EQUAL(alertLayer->getAlertLevel(), pcpp::SSL_ALERT_LEVEL_FATAL, enum);
	PTF_ASSERT_EQUAL(alertLayer->getAlertDescription(), pcpp::SSL_ALERT_PROTOCOL_VERSION, enum);

	// the record header only
	alertLayer = createAlertLayer(alertBytes, 5);
	PTF_ASSERT_EQUAL(alertLayer->getAlertLevel(), pcpp::SSL_ALERT_LEVEL_ENCRYPTED, enum);
	PTF_ASSERT_EQUAL(alertLayer->getAlertDescription(), pcpp::SSL_ALERT_ENCRYPTED, enum);

	// the record header and the alert level only
	alertLayer = createAlertLayer(alertBytes, 6);
	PTF_ASSERT_EQUAL(alertLayer->getAlertLevel(), pcpp::SSL_ALERT_LEVEL_FATAL, enum);
	PTF_ASSERT_EQUAL(alertLayer->getAlertDescription(), pcpp::SSL_ALERT_ENCRYPTED, enum);

	// the record length field doesn't cover the alert description
	const std::vector<uint8_t> shortRecordBytes = { 0x15, 0x03, 0x01, 0x00, 0x01, 0x02, 0x46 };
	alertLayer = createAlertLayer(shortRecordBytes, shortRecordBytes.size());
	PTF_ASSERT_EQUAL(alertLayer->getAlertLevel(), pcpp::SSL_ALERT_LEVEL_FATAL, enum);
	PTF_ASSERT_EQUAL(alertLayer->getAlertDescription(), pcpp::SSL_ALERT_ENCRYPTED, enum);
}  // SSLAlertLayerTruncatedTest

PTF_TEST_CASE(TLS1_3ParsingTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/tls1_3_client_hello1.dat");
	auto rawPacket2 = createPacketFromHexResource("PacketExamples/tls1_3_client_hello2.dat");

	pcpp::Packet tls13ClientHello1(rawPacket1.get());
	pcpp::Packet tls13ClientHello2(rawPacket2.get());

	uint16_t cipherSuiteIDs[3] = { 0x1302, 0x1303, 0x1301 };
	std::string cipherSuiteNames[3] = { "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
		                                "TLS_AES_128_GCM_SHA256" };
	pcpp::SSLSymmetricEncryptionAlgorithm cipherSuiteSym[3] = { pcpp::SSL_SYM_AES_256_GCM,
		                                                        pcpp::SSL_SYM_CHACHA20_POLY1305,
		                                                        pcpp::SSL_SYM_AES_128_GCM };

	pcpp::SSLHashingAlgorithm cipherSuiteHash[3] = { pcpp::SSL_HASH_SHA384, pcpp::SSL_HASH_SHA256,
		                                             pcpp::SSL_HASH_SHA256 };

	pcpp::SSLHandshakeLayer* handshakeLayer = tls13ClientHello1.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	pcpp::SSLClientHelloMessage* clientHelloMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>();
	PTF_ASSERT_NOT_NULL(clientHelloMsg);
	PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuiteCount(), 4);
	for (int i = 0; i < 3; i++)
	{
		PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(i)->asString(), cipherSuiteNames[i]);
		PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(i)->getID(), cipherSuiteIDs[i]);
		PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(i)->getSymKeyAlg(), cipherSuiteSym[i], enum);
		PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(i)->getMACAlg(), cipherSuiteHash[i], enum);
		PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(i)->getKeyExchangeAlg(), pcpp::SSL_KEYX_NULL, enum);
		PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(i)->getAuthAlg(), pcpp::SSL_AUTH_NULL, enum);
	}

	pcpp::SSLSupportedVersionsExtension* supportedVersionsExt =
	    clientHelloMsg->getExtensionOfType<pcpp::SSLSupportedVersionsExtension>();
	PTF_ASSERT_NOT_NULL(supportedVersionsExt);
	std::vector<pcpp::SSLVersion> versionVec = supportedVersionsExt->getSupportedVersions();
	PTF_ASSERT_EQUAL(versionVec.size(), 3);
	PTF_ASSERT_EQUAL(versionVec[0].asEnum(), pcpp::SSLVersion::TLS1_3_D28, enum);
	PTF_ASSERT_EQUAL(versionVec[1].asEnum(), pcpp::SSLVersion::TLS1_3_D27, enum);
	PTF_ASSERT_EQUAL(versionVec[2].asEnum(), pcpp::SSLVersion::TLS1_3_D26, enum);
	PTF_ASSERT_EQUAL(versionVec[0].asEnum(true), pcpp::SSLVersion::TLS1_3, enum);

	pcpp::TLSECPointFormatExtension* ecPointFormatExt =
	    clientHelloMsg->getExtensionOfType<pcpp::TLSECPointFormatExtension>();
	PTF_ASSERT_NOT_NULL(ecPointFormatExt);
	std::vector<uint8_t> ecPointFormatList = ecPointFormatExt->getECPointFormatList();
	PTF_ASSERT_EQUAL(ecPointFormatList.size(), 3);
	PTF_ASSERT_EQUAL(ecPointFormatList.at(0), 0);
	PTF_ASSERT_EQUAL(ecPointFormatList.at(1), 1);
	PTF_ASSERT_EQUAL(ecPointFormatList.at(2), 2);

	pcpp::TLSSupportedGroupsExtension* supportedGroupsExt =
	    clientHelloMsg->getExtensionOfType<pcpp::TLSSupportedGroupsExtension>();
	PTF_ASSERT_NOT_NULL(supportedGroupsExt);
	std::vector<uint16_t> supportedGroups = supportedGroupsExt->getSupportedGroups();
	PTF_ASSERT_EQUAL(supportedGroups.size(), 5);
	PTF_ASSERT_EQUAL(supportedGroups.at(0), 29);
	PTF_ASSERT_EQUAL(supportedGroups.at(1), 23);
	PTF_ASSERT_EQUAL(supportedGroups.at(2), 30);
	PTF_ASSERT_EQUAL(supportedGroups.at(3), 25);
	PTF_ASSERT_EQUAL(supportedGroups.at(4), 24);

	handshakeLayer = tls13ClientHello2.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	clientHelloMsg = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>();
	PTF_ASSERT_NOT_NULL(clientHelloMsg);
	PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuiteCount(), 18);
	PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(0)->asString(), cipherSuiteNames[2]);
	PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(1)->asString(), cipherSuiteNames[1]);
	PTF_ASSERT_EQUAL(clientHelloMsg->getCipherSuite(2)->asString(), cipherSuiteNames[0]);

	supportedVersionsExt = clientHelloMsg->getExtensionOfType<pcpp::SSLSupportedVersionsExtension>();
	PTF_ASSERT_NOT_NULL(supportedVersionsExt);
	versionVec.clear();
	versionVec = supportedVersionsExt->getSupportedVersions();
	PTF_ASSERT_EQUAL(versionVec.size(), 2);
	PTF_ASSERT_EQUAL(versionVec[0].asEnum(), pcpp::SSLVersion::TLS1_3, enum);
	PTF_ASSERT_EQUAL(versionVec[1].asEnum(), pcpp::SSLVersion::TLS1_2, enum);

	auto rawPacket3 = createPacketFromHexResource("PacketExamples/tls1_3_server_hello1.dat");
	auto rawPacket4 = createPacketFromHexResource("PacketExamples/tls1_3_server_hello2.dat");

	pcpp::Packet tls13ServerHello1(rawPacket3.get());
	pcpp::Packet tls13ServerHello2(rawPacket4.get());

	handshakeLayer = tls13ServerHello1.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	pcpp::SSLServerHelloMessage* serverHelloMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLServerHelloMessage>();
	PTF_ASSERT_NOT_NULL(serverHelloMsg);
	PTF_ASSERT_EQUAL(serverHelloMsg->getCipherSuite()->asString(), cipherSuiteNames[0]);

	supportedVersionsExt = serverHelloMsg->getExtensionOfType<pcpp::SSLSupportedVersionsExtension>();
	PTF_ASSERT_NOT_NULL(supportedVersionsExt);
	versionVec.clear();
	versionVec = supportedVersionsExt->getSupportedVersions();
	PTF_ASSERT_EQUAL(versionVec.size(), 1);
	PTF_ASSERT_EQUAL(versionVec[0].asEnum(), pcpp::SSLVersion::TLS1_3_D28, enum);
	PTF_ASSERT_EQUAL(serverHelloMsg->getHandshakeVersion().asEnum(true), pcpp::SSLVersion::TLS1_3, enum);
	PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer),
	                 R"json({"protocolName":"SSL","protocolId":18,"length":127,"recordType":"Handshake",)json"
	                 R"json("recordVersion":"TLS 1.2","messages":[{"type":"ServerHello","messageLength":122,)json"
	                 R"json("isComplete":true,"handshakeVersion":"TLS 1.3 (draft 28)",)json"
	                 R"json("sessionId":"6f9d07f1953e99d8f36d97ee190b061bf4840bb68fccdee2d02d6b0c1f525313",)json"
	                 R"json("cipherSuite":"TLS_AES_256_GCM_SHA384","compressionMethod":0,"extensions":[)json"
	                 R"json({"type":"SupportedVersions","length":2,"supportedVersions":[)json"
	                 R"json("TLS 1.3 (draft 28)"]},{"type":"KeyShare","length":36}]}]})json");

	handshakeLayer = tls13ServerHello2.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	serverHelloMsg = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLServerHelloMessage>();
	PTF_ASSERT_NOT_NULL(serverHelloMsg);
	PTF_ASSERT_EQUAL(serverHelloMsg->getCipherSuite()->asString(), cipherSuiteNames[2]);

	supportedVersionsExt = serverHelloMsg->getExtensionOfType<pcpp::SSLSupportedVersionsExtension>();
	PTF_ASSERT_NOT_NULL(supportedVersionsExt);
	versionVec.clear();
	versionVec = supportedVersionsExt->getSupportedVersions();
	PTF_ASSERT_EQUAL(versionVec.size(), 1);
	PTF_ASSERT_EQUAL(versionVec[0].asEnum(), pcpp::SSLVersion::TLS1_3, enum);
	PTF_ASSERT_EQUAL(serverHelloMsg->getHandshakeVersion().asEnum(true), pcpp::SSLVersion::TLS1_3, enum);
}  // TLS1_3ParsingTest

PTF_TEST_CASE(TLSCipherSuiteTest)
{
	std::ifstream cipherNamesFile("PacketExamples/CipherSuiteNames.txt");
	std::ifstream cipherIDsFile("PacketExamples/CipherSuiteIDs.txt");
	std::string cipherSuiteName;
	std::string cipherSuiteIDStr;
	while (std::getline(cipherNamesFile, cipherSuiteName))
	{
		std::getline(cipherIDsFile, cipherSuiteIDStr);
		std::stringstream iss;
		iss << std::hex << cipherSuiteIDStr;
		uint16_t cipherSuiteID;
		iss >> cipherSuiteID;
		pcpp::SSLCipherSuite* cipherSuiteByName = pcpp::SSLCipherSuite::getCipherSuiteByName(cipherSuiteName);
		pcpp::SSLCipherSuite* cipherSuiteByID = pcpp::SSLCipherSuite::getCipherSuiteByID(cipherSuiteID);
		PTF_ASSERT_NOT_NULL(cipherSuiteByName);
		PTF_ASSERT_NOT_NULL(cipherSuiteByID);
		PTF_ASSERT_EQUAL(cipherSuiteByName->asString(), cipherSuiteName);
		PTF_ASSERT_EQUAL(cipherSuiteByID->getID(), cipherSuiteID);
		PTF_ASSERT_EQUAL(cipherSuiteByName, cipherSuiteByID, ptr);
	}
}  // TLSCipherSuiteTest

PTF_TEST_CASE(ClientHelloTLSFingerprintTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/tls1_3_client_hello1.dat");
	pcpp::Packet tls13ClientHello1(rawPacket1.get());

	pcpp::SSLHandshakeLayer* handshakeLayer = tls13ClientHello1.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	pcpp::SSLClientHelloMessage* clientHelloMsg =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>();
	PTF_ASSERT_NOT_NULL(clientHelloMsg);

	pcpp::SSLClientHelloMessage::ClientHelloTLSFingerprint tlsFingerprint = clientHelloMsg->generateTLSFingerprint();
	PTF_ASSERT_EQUAL(tlsFingerprint.toString(),
	                 "771,4866-4867-4865-255,0-11-10-35-22-23-13-43-45-51,29-23-30-25-24,0-1-2");
	PTF_ASSERT_EQUAL(tlsFingerprint.toMD5(), "a66e498c488aa0523759691248cdfb01");

	auto rawPacket2 = createPacketFromHexResource("PacketExamples/tls_grease.dat");
	pcpp::Packet tlsGreaseClientHello(rawPacket2.get());

	handshakeLayer = tlsGreaseClientHello.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	clientHelloMsg = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>();
	PTF_ASSERT_NOT_NULL(clientHelloMsg);

	tlsFingerprint = clientHelloMsg->generateTLSFingerprint();
	PTF_ASSERT_EQUAL(tlsFingerprint.toString(),
	                 "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-"
	                 "11-35-16-5-13-18-51-45-43-27-21,29-23-24,0");
	PTF_ASSERT_EQUAL(tlsFingerprint.toMD5(), "b32309a26951912be7dba376398abc3b");
}  // ClientHelloTLSFingerprintTest

PTF_TEST_CASE(ServerHelloTLSFingerprintTest)
{
	timeval time;
	gettimeofday(&time, nullptr);

	auto rawPacket1 = createPacketFromHexResource("PacketExamples/SSL-MultipleRecords1.dat");

	pcpp::Packet multipleRecordsPacket(rawPacket1.get());

	pcpp::SSLHandshakeLayer* handshakeLayer = multipleRecordsPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	pcpp::SSLServerHelloMessage* serverHelloMessage =
	    handshakeLayer->getHandshakeMessageOfType<pcpp::SSLServerHelloMessage>();
	PTF_ASSERT_NOT_NULL(serverHelloMessage);

	pcpp::SSLServerHelloMessage::ServerHelloTLSFingerprint tlsFingerprint =
	    serverHelloMessage->generateTLSFingerprint();
	PTF_ASSERT_EQUAL(tlsFingerprint.toString(), "771,49195,65281-16-11");
	PTF_ASSERT_EQUAL(tlsFingerprint.toMD5(), "554786d4c84f8a7953b7e453c6371067");

	auto rawPacket2 = createPacketFromHexResource("PacketExamples/tls_server_hello.dat");

	pcpp::Packet serverHelloPacket(rawPacket2.get());

	handshakeLayer = serverHelloPacket.getLayerOfType<pcpp::SSLHandshakeLayer>();
	PTF_ASSERT_NOT_NULL(handshakeLayer);
	serverHelloMessage = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLServerHelloMessage>();
	PTF_ASSERT_NOT_NULL(serverHelloMessage);

	tlsFingerprint = serverHelloMessage->generateTLSFingerprint();
	PTF_ASSERT_EQUAL(tlsFingerprint.toString(), "771,49195,23-65281-11-35-16");
	PTF_ASSERT_EQUAL(tlsFingerprint.toMD5(), "eca9b8f0f3eae50309eaf901cb822d9b");
}  // ServerHelloTLSFingerprintTest

PTF_TEST_CASE(SSLHandshakeEditPacketTest)
{
	const std::vector<std::string> resources = { "PacketExamples/SSL-ClientHello1.dat",
		                                         "PacketExamples/SSL-MultipleRecords3.dat" };
	for (const auto& resource : resources)
	{
		auto rawPacket = createPacketFromHexResource(resource);
		auto packet = std::make_unique<pcpp::Packet>(rawPacket.get());

		auto* tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
		PTF_ASSERT_NOT_NULL(tcpLayer);
		auto* handshakeLayer = packet->getLayerOfType<pcpp::SSLHandshakeLayer>();
		PTF_ASSERT_NOT_NULL(handshakeLayer);
		auto* message = handshakeLayer->getHandshakeMessageAt(0);
		PTF_ASSERT_NOT_NULL(message);
		const std::string expectedJson = serializeToJson(handshakeLayer);

		auto* certificateMessage = handshakeLayer->getHandshakeMessageOfType<pcpp::SSLCertificateMessage>();
		auto* certificate = certificateMessage == nullptr ? nullptr : certificateMessage->getCertificate(0);
		std::string expectedCertificate;
		if (certificate != nullptr)
		{
			expectedCertificate = pcpp::byteArrayToHexString(certificate->getData(), certificate->getDataLength());
			PTF_ASSERT_NOT_NULL(certificate->getRootAsn1Record());
		}

		auto verifyMessages = [&]() {
			PTF_ASSERT_TRUE(handshakeLayer->getHandshakeMessageAt(0) == message);
			PTF_ASSERT_EQUAL(serializeToJson(handshakeLayer), expectedJson);
			if (certificate != nullptr)
			{
				PTF_ASSERT_EQUAL(pcpp::byteArrayToHexString(certificate->getData(), certificate->getDataLength()),
				                 expectedCertificate);
				PTF_ASSERT_EQUAL(certificate->getRootAsn1Record()->getSubRecords().size(), 3);
			}
		};

		// Reallocates the packet data
		PTF_ASSERT_TRUE(
		    tcpLayer->addTcpOption(pcpp::TcpOptionBuilder(pcpp::TcpOptionEnumType::Mss, static_cast<uint16_t>(1460)))
		        .isNotNull());
		verifyMessages();

		// Moves the data inside the same buffer
		PTF_ASSERT_TRUE(tcpLayer->removeAllTcpOptions());
		verifyMessages();

		// Moves the data to a buffer that belongs to the layer
		PTF_ASSERT_TRUE(packet->detachLayer(handshakeLayer));
		std::unique_ptr<pcpp::SSLHandshakeLayer> detachedLayer(handshakeLayer);
		packet.reset();
		rawPacket.reset();
		verifyMessages();
	}
}  // SSLHandshakeEditPacketTest
