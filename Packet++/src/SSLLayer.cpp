#define LOG_MODULE PacketLogModuleSSLLayer

#include "SSLLayer.h"
#include "EndianPortable.h"
#include <sstream>

namespace pcpp
{
	// -----------------
	// Serialized fields
	// -----------------

	const FieldDescriptor SSLLayer::SerializedFields::RecordType{ Layer::SerializedFields::MaxID + 1, "recordType" };
	const FieldDescriptor SSLLayer::SerializedFields::RecordVersion{ Layer::SerializedFields::MaxID + 2,
		                                                             "recordVersion" };

	const FieldDescriptor SSLHandshakeLayer::SerializedFields::Messages{ SSLLayer::SerializedFields::MaxID + 1,
		                                                                 "messages" };

	// Preserve the XML element name across all message variants
	const SSLHandshakeLayer::SerializedFields::MessageObject SSLHandshakeLayer::SerializedFields::Message{ 0,
		                                                                                                   "message" };
	const SSLHandshakeLayer::SerializedFields::ClientHelloMessageObject
	    SSLHandshakeLayer::SerializedFields::ClientHelloMessage{ 1, "message" };
	const SSLHandshakeLayer::SerializedFields::ServerHelloMessageObject
	    SSLHandshakeLayer::SerializedFields::ServerHelloMessage{ 2, "message" };
	const SSLHandshakeLayer::SerializedFields::CertificateMessageObject
	    SSLHandshakeLayer::SerializedFields::CertificateMessage{ 3, "message" };
	const SSLHandshakeLayer::SerializedFields::CertificateRequestMessageObject
	    SSLHandshakeLayer::SerializedFields::CertificateRequestMessage{ 4, "message" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::CipherSuite{ 0, "cipherSuite" };
	// Preserve the XML element name across all extension variants
	const SSLHandshakeLayer::SerializedFields::ExtensionObject SSLHandshakeLayer::SerializedFields::Extension{
		0, "extension"
	};
	const SSLHandshakeLayer::SerializedFields::ServerNameIndicationExtensionObject
	    SSLHandshakeLayer::SerializedFields::ServerNameIndicationExtension{ 1, "extension" };
	const SSLHandshakeLayer::SerializedFields::SupportedVersionsExtensionObject
	    SSLHandshakeLayer::SerializedFields::SupportedVersionsExtension{ 2, "extension" };
	const SSLHandshakeLayer::SerializedFields::SupportedGroupsExtensionObject
	    SSLHandshakeLayer::SerializedFields::SupportedGroupsExtension{ 3, "extension" };
	const SSLHandshakeLayer::SerializedFields::ECPointFormatExtensionObject
	    SSLHandshakeLayer::SerializedFields::ECPointFormatExtension{ 4, "extension" };

	const FieldDescriptor SSLHandshakeLayer::SerializedFields::MessageFields::Type{ 0, "type" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::MessageFields::MessageLength{ 1, "messageLength" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::MessageFields::IsComplete{ 2, "isComplete" };

	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ExtensionFields::Type{ 0, "type" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ExtensionFields::Length{ 1, "length" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ServerNameIndicationExtensionObject::HostName{
		2, "hostName"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::SupportedVersionsExtensionObject::SupportedVersions{
		2, "supportedVersions"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::SupportedVersionsExtensionObject::SupportedVersion{
		0, "supportedVersion"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::SupportedGroupsExtensionObject::SupportedGroups{
		2, "supportedGroups"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::SupportedGroupsExtensionObject::SupportedGroup{
		0, "supportedGroup"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ECPointFormatExtensionObject::ECPointFormats{
		2, "ecPointFormats"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ECPointFormatExtensionObject::ECPointFormat{
		0, "ecPointFormat"
	};

	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ClientHelloMessageObject::HandshakeVersion{
		3, "handshakeVersion"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ClientHelloMessageObject::SessionId{ 4, "sessionId" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ClientHelloMessageObject::CipherSuites{ 5,
		                                                                                               "cipherSuites" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ClientHelloMessageObject::CompressionMethod{
		6, "compressionMethod"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ClientHelloMessageObject::Extensions{ 7, "extensions" };

	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ServerHelloMessageObject::HandshakeVersion{
		3, "handshakeVersion"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ServerHelloMessageObject::SessionId{ 4, "sessionId" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ServerHelloMessageObject::CipherSuite{ 5,
		                                                                                              "cipherSuite" };
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ServerHelloMessageObject::CompressionMethod{
		6, "compressionMethod"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::ServerHelloMessageObject::Extensions{ 7, "extensions" };

	const FieldDescriptor SSLHandshakeLayer::SerializedFields::CertificateMessageObject::NumOfCertificates{
		3, "numOfCertificates"
	};

	const FieldDescriptor SSLHandshakeLayer::SerializedFields::CertificateRequestMessageObject::CertificateTypes{
		3, "certificateTypes"
	};
	const FieldDescriptor SSLHandshakeLayer::SerializedFields::CertificateRequestMessageObject::CertificateType{
		0, "certificateType"
	};
	const FieldDescriptor SSLAlertLayer::SerializedFields::AlertLevel{ SSLLayer::SerializedFields::MaxID + 1,
		                                                               "alertLevel" };
	const FieldDescriptor SSLAlertLayer::SerializedFields::AlertDescription{ SSLLayer::SerializedFields::MaxID + 2,
		                                                                     "alertDescription" };

	namespace
	{
		constexpr const char* recordTypeToString(SSLRecordType recordType)
		{
			switch (recordType)
			{
			case SSL_CHANGE_CIPHER_SPEC:
				return "ChangeCipherSpec";
			case SSL_ALERT:
				return "Alert";
			case SSL_HANDSHAKE:
				return "Handshake";
			case SSL_APPLICATION_DATA:
				return "ApplicationData";
			default:
				return "Unknown";
			}
		}

		constexpr const char* alertLevelToString(SSLAlertLevel alertLevel)
		{
			switch (alertLevel)
			{
			case SSL_ALERT_LEVEL_WARNING:
				return "Warning";
			case SSL_ALERT_LEVEL_FATAL:
				return "Fatal";
			default:
				return "Encrypted";
			}
		}

		// Alert description names, in PascalCase, as registered by IANA:
		// https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-6
		constexpr const char* alertDescriptionToString(SSLAlertDescription alertDescription)
		{
			switch (alertDescription)
			{
			case SSL_ALERT_CLOSE_NOTIFY:
				return "CloseNotify";
			case SSL_ALERT_UNEXPECTED_MESSAGE:
				return "UnexpectedMessage";
			case SSL_ALERT_BAD_RECORD_MAC:
				return "BadRecordMac";
			case SSL_ALERT_DECRYPTION_FAILED:
				return "DecryptionFailed";
			case SSL_ALERT_RECORD_OVERFLOW:
				return "RecordOverflow";
			case SSL_ALERT_DECOMPRESSION_FAILURE:
				return "DecompressionFailure";
			case SSL_ALERT_HANDSHAKE_FAILURE:
				return "HandshakeFailure";
			case SSL_ALERT_NO_CERTIFICATE:
				return "NoCertificate";
			case SSL_ALERT_BAD_CERTIFICATE:
				return "BadCertificate";
			case SSL_ALERT_UNSUPPORTED_CERTIFICATE:
				return "UnsupportedCertificate";
			case SSL_ALERT_CERTIFICATE_REVOKED:
				return "CertificateRevoked";
			case SSL_ALERT_CERTIFICATE_EXPIRED:
				return "CertificateExpired";
			case SSL_ALERT_CERTIFICATE_UNKNOWN:
				return "CertificateUnknown";
			case SSL_ALERT_ILLEGAL_PARAMETER:
				return "IllegalParameter";
			case SSL_ALERT_UNKNOWN_CA:
				return "UnknownCa";
			case SSL_ALERT_ACCESS_DENIED:
				return "AccessDenied";
			case SSL_ALERT_DECODE_ERROR:
				return "DecodeError";
			case SSL_ALERT_DECRYPT_ERROR:
				return "DecryptError";
			case SSL_ALERT_EXPORT_RESTRICTION:
				return "ExportRestriction";
			case SSL_ALERT_PROTOCOL_VERSION:
				return "ProtocolVersion";
			case SSL_ALERT_INSUFFICIENT_SECURITY:
				return "InsufficientSecurity";
			case SSL_ALERT_INTERNAL_ERROR:
				return "InternalError";
			case SSL_ALERT_USER_CANCELLED:
				return "UserCanceled";
			case SSL_ALERT_NO_RENEGOTIATION:
				return "NoRenegotiation";
			case SSL_ALERT_UNSUPPORTED_EXTENSION:
				return "UnsupportedExtension";
			default:
				return "Encrypted";
			}
		}
	}  // namespace

	// ----------------
	// SSLLayer methods
	// ----------------

	bool SSLLayer::IsSSLMessage(uint16_t srcPort, uint16_t dstPort, uint8_t* data, size_t dataLen, bool ignorePorts)
	{
		// check the port map first
		if (!ignorePorts && !isSSLPort(srcPort) && !isSSLPort(dstPort))
			return false;

		if (dataLen < sizeof(ssl_tls_record_layer))
			return false;

		ssl_tls_record_layer* recordLayer = reinterpret_cast<ssl_tls_record_layer*>(data);

		// there is no SSL message with length 0
		if (recordLayer->length == 0)
			return false;

		if (recordLayer->recordType < 20 || recordLayer->recordType > 23)
			return false;

		SSLVersion::SSLVersionEnum recordVersion = SSLVersion(be16toh(recordLayer->recordVersion)).asEnum(true);

		if (recordVersion == SSLVersion::TLS1_3 || recordVersion == SSLVersion::TLS1_2 ||
		    recordVersion == SSLVersion::TLS1_1 || recordVersion == SSLVersion::TLS1_0 ||
		    recordVersion == SSLVersion::SSL3)
			return true;
		else
			return false;
	}

	SSLLayer* SSLLayer::createSSLMessage(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
	{
		if (!canReinterpretAs<ssl_tls_record_layer>(data, dataLen))
		{
			return nullptr;
		}

		ssl_tls_record_layer* recordLayer = reinterpret_cast<ssl_tls_record_layer*>(data);
		switch (recordLayer->recordType)
		{
		case SSL_HANDSHAKE:
		{
			return new SSLHandshakeLayer(data, dataLen, prevLayer, packet);
		}

		case SSL_ALERT:
		{
			return new SSLAlertLayer(data, dataLen, prevLayer, packet);
		}

		case SSL_CHANGE_CIPHER_SPEC:
		{
			return new SSLChangeCipherSpecLayer(data, dataLen, prevLayer, packet);
		}

		case SSL_APPLICATION_DATA:
		{
			return new SSLApplicationDataLayer(data, dataLen, prevLayer, packet);
		}

		default:
			return nullptr;
		}
	}

	SSLVersion SSLLayer::getRecordVersion() const
	{
		uint16_t recordVersion = be16toh(getRecordLayer()->recordVersion);
		return SSLVersion(recordVersion);
	}

	SSLRecordType SSLLayer::getRecordType() const
	{
		return (SSLRecordType)(getRecordLayer()->recordType);
	}

	size_t SSLLayer::getHeaderLen() const
	{
		size_t len = sizeof(ssl_tls_record_layer) + be16toh(getRecordLayer()->length);
		if (len > m_DataLen)
			return m_DataLen;
		return len;
	}

	void SSLLayer::parseNextLayer()
	{
		size_t headerLen = getHeaderLen();
		if (m_DataLen <= headerLen)
			return;

		if (SSLLayer::IsSSLMessage(0, 0, m_Data + headerLen, m_DataLen - headerLen, true))
		{
			constructNextLayerFromFactory(SSLLayer::createSSLMessage, m_Data + headerLen, m_DataLen - headerLen);
		}
	}

	void SSLLayer::serializeLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::RecordType, recordTypeToString(getRecordType()));
		serializer.writeField(SerializedFields::RecordVersion, getRecordVersion().toString());
	}

	// -------------------------
	// SSLHandshakeLayer methods
	// -------------------------

	std::string SSLHandshakeLayer::toString() const
	{
		std::stringstream result;
		result << getRecordVersion().toString(true) << " Layer, Handshake:";
		for (size_t i = 0; i < m_MessageList.size(); i++)
		{
			if (i == 0)
				result << " " << m_MessageList.at(i)->toString();
			else
				result << ", " << m_MessageList.at(i)->toString();
		}
		return result.str();
	}

	SSLHandshakeLayer::SSLHandshakeLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
	    : SSLLayer(data, dataLen, prevLayer, packet)
	{
		constexpr size_t baseTLSRecordSize = sizeof(ssl_tls_record_layer);
		uint8_t* curPos = m_Data + baseTLSRecordSize;
		size_t recordDataLen = be16toh(getRecordLayer()->length);

		if (m_DataLen < recordDataLen + baseTLSRecordSize)
		{
			recordDataLen = m_DataLen >= baseTLSRecordSize ? m_DataLen - baseTLSRecordSize : 0;
		}

		size_t curPosIndex = 0;
		while (true)
		{
			SSLHandshakeMessage* message =
			    SSLHandshakeMessage::createHandshakeMessage(curPos, recordDataLen - curPosIndex, this);
			if (message == nullptr)
				break;

			m_MessageList.pushBack(message);
			curPos += message->getMessageLength();
			curPosIndex += message->getMessageLength();
		}
	}

	void SSLHandshakeLayer::onDataMoved(const uint8_t* oldData, uint8_t* newData)
	{
		for (auto* message : m_MessageList)
		{
			message->onDataMoved(oldData, newData);
		}
	}

	SSLHandshakeMessage* SSLHandshakeLayer::getHandshakeMessageAt(int index) const
	{
		if (index < 0 || index >= (int)(m_MessageList.size()))
			return nullptr;

		return const_cast<SSLHandshakeMessage*>(m_MessageList.at(index));
	}

	void SSLHandshakeLayer::serializeLayer(ObjectScope& serializer) const
	{
		SSLLayer::serializeLayer(serializer);

		auto messages = serializer.writeArray(SerializedFields::Messages);
		for (size_t i = 0; i < m_MessageList.size(); i++)
		{
			const SSLHandshakeMessage* message = m_MessageList.at(i);
			if (message == nullptr)
				continue;

			auto object = messages.writeObject(message->getSerializedObjectDescriptor());
			message->serializeMessage(object);
		}
	}

	// --------------------------------
	// SSLChangeCipherSpecLayer methods
	// --------------------------------

	std::string SSLChangeCipherSpecLayer::toString() const
	{
		std::stringstream result;
		result << getRecordVersion().toString(true) << " Layer, Change Cipher Spec";
		return result.str();
	}

	// ---------------------
	// SSLAlertLayer methods
	// ---------------------

	SSLAlertLevel SSLAlertLayer::getAlertLevel() const
	{
		// the record is too short to hold the alert level
		if (getHeaderLen() < sizeof(ssl_tls_record_layer) + sizeof(uint8_t))
			return SSL_ALERT_LEVEL_ENCRYPTED;

		uint8_t* pos = m_Data + sizeof(ssl_tls_record_layer);
		uint8_t alertLevel = *pos;
		if (alertLevel == SSL_ALERT_LEVEL_WARNING || alertLevel == SSL_ALERT_LEVEL_FATAL)
			return (SSLAlertLevel)alertLevel;
		else
			return SSL_ALERT_LEVEL_ENCRYPTED;
	}

	SSLAlertDescription SSLAlertLayer::getAlertDescription() const
	{
		if (getAlertLevel() == SSL_ALERT_LEVEL_ENCRYPTED)
			return SSL_ALERT_ENCRYPTED;

		// the record is too short to hold the alert description
		if (getHeaderLen() < sizeof(ssl_tls_record_layer) + 2 * sizeof(uint8_t))
			return SSL_ALERT_ENCRYPTED;

		uint8_t* pos = m_Data + sizeof(ssl_tls_record_layer) + sizeof(uint8_t);
		uint8_t alertDesc = *pos;

		switch (alertDesc)
		{
		case SSL_ALERT_CLOSE_NOTIFY:
		case SSL_ALERT_UNEXPECTED_MESSAGE:
		case SSL_ALERT_BAD_RECORD_MAC:
		case SSL_ALERT_DECRYPTION_FAILED:
		case SSL_ALERT_RECORD_OVERFLOW:
		case SSL_ALERT_DECOMPRESSION_FAILURE:
		case SSL_ALERT_HANDSHAKE_FAILURE:
		case SSL_ALERT_NO_CERTIFICATE:
		case SSL_ALERT_BAD_CERTIFICATE:
		case SSL_ALERT_UNSUPPORTED_CERTIFICATE:
		case SSL_ALERT_CERTIFICATE_REVOKED:
		case SSL_ALERT_CERTIFICATE_EXPIRED:
		case SSL_ALERT_CERTIFICATE_UNKNOWN:
		case SSL_ALERT_ILLEGAL_PARAMETER:
		case SSL_ALERT_UNKNOWN_CA:
		case SSL_ALERT_ACCESS_DENIED:
		case SSL_ALERT_DECODE_ERROR:
		case SSL_ALERT_DECRYPT_ERROR:
		case SSL_ALERT_EXPORT_RESTRICTION:
		case SSL_ALERT_PROTOCOL_VERSION:
		case SSL_ALERT_INSUFFICIENT_SECURITY:
		case SSL_ALERT_INTERNAL_ERROR:
		case SSL_ALERT_USER_CANCELLED:
		case SSL_ALERT_NO_RENEGOTIATION:
			return (SSLAlertDescription)alertDesc;
			break;
		default:
			return SSL_ALERT_ENCRYPTED;
		}
	}

	std::string SSLAlertLayer::toString() const
	{
		std::stringstream result;
		result << getRecordVersion().toString(true) << " Layer, ";
		if (getAlertLevel() == SSL_ALERT_LEVEL_ENCRYPTED)
			result << "Encrypted Alert";
		else
			// TODO: add alert level and description here
			result << "Alert";
		return result.str();
	}

	void SSLAlertLayer::serializeLayer(ObjectScope& serializer) const
	{
		SSLLayer::serializeLayer(serializer);
		serializer.writeField(SerializedFields::AlertLevel, alertLevelToString(getAlertLevel()));
		serializer.writeField(SerializedFields::AlertDescription, alertDescriptionToString(getAlertDescription()));
	}

	// -------------------------------
	// SSLApplicationDataLayer methods
	// -------------------------------

	uint8_t* SSLApplicationDataLayer::getEncryptedData() const
	{
		if (getHeaderLen() <= sizeof(ssl_tls_record_layer))
			return nullptr;

		return m_Data + sizeof(ssl_tls_record_layer);
	}

	size_t SSLApplicationDataLayer::getEncryptedDataLen() const
	{
		int result = (int)getHeaderLen() - (int)sizeof(ssl_tls_record_layer);
		if (result < 0)
			return 0;

		return (size_t)result;
	}

	std::string SSLApplicationDataLayer::toString() const
	{
		return getRecordVersion().toString(true) + " Layer, Application Data";
	}

}  // namespace pcpp
