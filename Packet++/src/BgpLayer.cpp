#define LOG_MODULE PacketLogModuleBgpLayer

#include "Logger.h"
#include "BgpLayer.h"
#include "Packet.h"
#include "EndianPortable.h"
#include "GeneralUtils.h"
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>

namespace pcpp
{
	namespace
	{
		// The length of the optional parameters is stored in a single byte of the OPEN message.
		// Parentheses around std::numeric_limits<>::max avoid a clash with the Windows max macro
		constexpr size_t maxOptionalParamsDataLen = (std::numeric_limits<uint8_t>::max)();

		// PCPP patch: validates that a write of writeLen bytes at layerData + offset stays inside
		// the attached packet's allocation. The mutation methods compute write positions from
		// length fields of the parsed message, which are attacker-controlled; when the parsed
		// state is inconsistent those positions can land outside the packet even when no resize
		// happens and the resize-time validation never runs.
		bool isWriteInPacketBounds(const Packet* packet, const uint8_t* layerData, size_t layerDataLen, size_t offset,
		                           size_t writeLen)
		{
			if (layerData == nullptr)
				return false;
			if (packet != nullptr)
			{
				const uint8_t* rawData = packet->getRawPacket()->getRawData();
				const uint8_t* rawEnd = rawData + packet->getRawPacket()->getRawDataLen();
				if (layerData < rawData || layerData > rawEnd)
					return false;
				size_t avail = (size_t)(rawEnd - layerData);
				return offset <= avail && writeLen <= avail - offset;
			}
			// A layer not attached to a packet owns exactly layerDataLen bytes at layerData.
			return offset <= layerDataLen && writeLen <= layerDataLen - offset;
		}
	}  // namespace

	// ~~~~~~~~
	// BgpLayer
	// ~~~~~~~~

	size_t BgpLayer::getHeaderLen() const
	{
		if (m_DataLen < sizeof(bgp_common_header))
		{
			return m_DataLen;
		}

		uint16_t messageLen = be16toh(getBasicHeader()->length);
		if (m_DataLen < messageLen)
		{
			return m_DataLen;
		}

		return (size_t)messageLen;
	}

	BgpLayer* BgpLayer::parseBgpLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
	{
		if (data == nullptr || dataLen < sizeof(bgp_common_header))
			return nullptr;

		auto* bgpHeader = reinterpret_cast<bgp_common_header*>(data);

		// illegal header data - length is too small
		uint16_t messageLen = be16toh(bgpHeader->length);
		if (dataLen < messageLen || messageLen < static_cast<uint16_t>(sizeof(bgp_common_header)))
			return nullptr;

		switch (bgpHeader->messageType)
		{
		case 1:  // OPEN
			return BgpOpenMessageLayer::isDataValid(data, dataLen)
			           ? new BgpOpenMessageLayer(data, dataLen, prevLayer, packet)
			           : nullptr;
		case 2:  // UPDATE
			return BgpUpdateMessageLayer::isDataValid(data, dataLen)
			           ? new BgpUpdateMessageLayer(data, dataLen, prevLayer, packet)
			           : nullptr;
		case 3:  // NOTIFICATION
			return messageLen >= sizeof(BgpNotificationMessageLayer::bgp_notification_message)
			           ? new BgpNotificationMessageLayer(data, dataLen, prevLayer, packet)
			           : nullptr;
		case 4:  // KEEPALIVE
			return new BgpKeepaliveMessageLayer(data, dataLen, prevLayer, packet);
		case 5:  // ROUTE-REFRESH
			return messageLen >= sizeof(BgpRouteRefreshMessageLayer::bgp_route_refresh_message)
			           ? new BgpRouteRefreshMessageLayer(data, dataLen, prevLayer, packet)
			           : nullptr;
		default:
			return nullptr;
		}
	}

	std::string BgpLayer::getMessageTypeAsString() const
	{
		switch (getBgpMessageType())
		{
		case BgpLayer::Open:
			return "OPEN";
		case BgpLayer::Update:
			return "UPDATE";
		case BgpLayer::Notification:
			return "NOTIFICATION";
		case BgpLayer::Keepalive:
			return "KEEPALIVE";
		case BgpLayer::RouteRefresh:
			return "ROUTE-REFRESH";
		default:
			return "Unknown";
		}
	}

	void BgpLayer::parseNextLayer()
	{
		size_t headerLen = getHeaderLen();
		if (m_DataLen <= headerLen || headerLen == 0)
			return;

		uint8_t* payload = m_Data + headerLen;
		size_t payloadLen = m_DataLen - headerLen;

		constructNextLayerFromFactory(BgpLayer::parseBgpLayer, payload, payloadLen);
	}

	std::string BgpLayer::toString() const
	{
		return "BGP Layer, " + getMessageTypeAsString() + " message";
	}

	void BgpLayer::computeCalculateFields()
	{
		bgp_common_header* bgpHeader = getBasicHeader();
		memset(bgpHeader->marker, 0xff, 16 * sizeof(uint8_t));
		bgpHeader->messageType = (uint8_t)getBgpMessageType();
		bgpHeader->length = htobe16(getHeaderLen());
	}

	void BgpLayer::setBgpFields(size_t messageLen)
	{
		bgp_common_header* bgpHdr = getBasicHeader();
		memset(bgpHdr->marker, 0xff, 16 * sizeof(uint8_t));
		bgpHdr->messageType = (uint8_t)getBgpMessageType();
		if (messageLen != 0)
		{
			bgpHdr->length = htobe16((uint16_t)messageLen);
		}
		else
		{
			bgpHdr->length = m_DataLen;
		}
	}

	bool BgpLayer::extendLayer(int offsetInLayer, size_t numOfBytesToExtend)
	{
		if (getAttachedPacket() != nullptr)
		{
			int rawPacketLen = getAttachedPacket()->getRawPacket()->getRawDataLen();
			const uint8_t* rawPacketPtr = getAttachedPacket()->getRawPacket()->getRawData();

			if (m_Data - rawPacketPtr + static_cast<ptrdiff_t>(offsetInLayer) > static_cast<ptrdiff_t>(rawPacketLen))
			{
				PCPP_LOG_ERROR("Requested offset is larger than total packet length");
				return false;
			}

			if (m_NextLayer != nullptr && static_cast<ptrdiff_t>(offsetInLayer) > m_NextLayer->getData() - m_Data)
			{
				PCPP_LOG_ERROR("Requested offset exceeds current layer's boundary");
				return false;
			}
		}

		return Layer::extendLayer(offsetInLayer, numOfBytesToExtend);
	}

	bool BgpLayer::shortenLayer(int offsetInLayer, size_t numOfBytesToShorten)
	{
		if (getAttachedPacket() != nullptr)
		{
			int rawPacketLen = getAttachedPacket()->getRawPacket()->getRawDataLen();
			const uint8_t* rawPacketPtr = getAttachedPacket()->getRawPacket()->getRawData();

			if (m_Data - rawPacketPtr + static_cast<ptrdiff_t>(offsetInLayer) +
			        static_cast<ptrdiff_t>(numOfBytesToShorten) >
			    static_cast<ptrdiff_t>(rawPacketLen))
			{
				PCPP_LOG_ERROR("Requested number of bytes to shorten is larger than total packet length");
				return false;
			}

			if (m_NextLayer != nullptr &&
			    static_cast<ptrdiff_t>(offsetInLayer) + static_cast<ptrdiff_t>(numOfBytesToShorten) >
			        m_NextLayer->getData() - m_Data)
			{
				PCPP_LOG_ERROR("Requested number of bytes to shorten exceeds current layer's boundary");
				return false;
			}
		}

		return Layer::shortenLayer(offsetInLayer, numOfBytesToShorten);
	}

	const FieldDescriptor BgpLayer::SerializedFields::MessageType{ Layer::SerializedFields::MaxID + 1, "messageType" };

	void BgpLayer::serializeLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::MessageType, getMessageTypeAsString());
	}

	// ~~~~~~~~~~~~~~~~~~~~
	// BgpOpenMessageLayer
	// ~~~~~~~~~~~~~~~~~~~~

	BgpOpenMessageLayer::optional_parameter::optional_parameter(uint8_t typeVal, const std::string& valueAsHexString)
	{
		type = typeVal;
		length = hexStringToByteArray(valueAsHexString, value, 32);
	}

	bool BgpOpenMessageLayer::isDataValid(const uint8_t* data, size_t dataSize)
	{
		if (data == nullptr || dataSize < sizeof(bgp_common_header))
		{
			return false;
		}

		const auto* bgpHeader = reinterpret_cast<const bgp_common_header*>(data);
		uint16_t messageLen = be16toh(bgpHeader->length);
		return messageLen >= sizeof(bgp_open_message) && dataSize >= messageLen;
	}

	BgpOpenMessageLayer::BgpOpenMessageLayer(uint16_t myAutonomousSystem, uint16_t holdTime, const IPv4Address& bgpId,
	                                         const std::vector<optional_parameter>& optionalParams)
	{
		uint8_t optionalParamsData[maxOptionalParamsDataLen];
		size_t optionalParamsDataLen =
		    optionalParamsToByteArray(optionalParams, optionalParamsData, sizeof(optionalParamsData));

		const size_t headerLen = sizeof(bgp_open_message) + optionalParamsDataLen;
		allocData(headerLen);
		setBgpFields(headerLen);

		bgp_open_message* msgHdr = getOpenMsgHeader();
		msgHdr->version = 4;
		msgHdr->myAutonomousSystem = htobe16(myAutonomousSystem);
		msgHdr->holdTime = htobe16(holdTime);
		msgHdr->bgpId = bgpId.toInt();
		msgHdr->optionalParameterLength = optionalParamsDataLen;
		if (optionalParamsDataLen > 0)
		{
			memcpy(m_Data + sizeof(bgp_open_message), optionalParamsData, optionalParamsDataLen);
		}

		m_Protocol = BGP;
	}

	size_t BgpOpenMessageLayer::optionalParamsToByteArray(const std::vector<optional_parameter>& optionalParams,
	                                                      uint8_t* resultByteArr, size_t maxByteArrSize)
	{
		if (resultByteArr == nullptr || maxByteArrSize == 0)
		{
			return 0;
		}

		size_t dataLen = 0;

		for (const auto& param : optionalParams)
		{
			if (param.length > sizeof(param.value))
			{
				throw std::invalid_argument("Illegal BGP OPEN optional parameter length " +
				                            std::to_string(param.length) + ", must be " +
				                            std::to_string(sizeof(param.value)) + " bytes or less");
			}

			size_t curDataSize = 2 * sizeof(uint8_t) + (size_t)param.length;

			if (dataLen + curDataSize > maxByteArrSize)
			{
				throw std::invalid_argument("The BGP OPEN optional parameters exceed the maximum length of " +
				                            std::to_string(maxByteArrSize) + " bytes");
			}

			resultByteArr[0] = param.type;
			resultByteArr[1] = param.length;
			if (param.length > 0)
			{
				memcpy(resultByteArr + 2 * sizeof(uint8_t), param.value, param.length);
			}

			dataLen += curDataSize;
			resultByteArr += curDataSize;
		}

		return dataLen;
	}

	void BgpOpenMessageLayer::setBgpId(const IPv4Address& newBgpId)
	{
		bgp_open_message* msgHdr = getOpenMsgHeader();
		if (msgHdr == nullptr)
		{
			return;
		}

		msgHdr->bgpId = newBgpId.toInt();
	}

	void BgpOpenMessageLayer::getOptionalParameters(std::vector<optional_parameter>& optionalParameters) const
	{
		size_t headerLen = getHeaderLen();
		bgp_open_message* msgHdr = getOpenMsgHeader();

		// Parentheses around std::min avoid clashes with platform min macros (for example on Windows)
		size_t optionalParamsLen =
		    (std::min)(static_cast<size_t>(msgHdr->optionalParameterLength), headerLen - sizeof(bgp_open_message));

		uint8_t* dataPtr = m_Data + sizeof(bgp_open_message);
		size_t byteCount = 0;
		while (byteCount < optionalParamsLen)
		{
			size_t remaining = optionalParamsLen - byteCount;
			constexpr size_t optParamHdrSize = sizeof(optional_parameter::type) + sizeof(optional_parameter::length);
			if (remaining < optParamHdrSize)
			{
				PCPP_LOG_ERROR("Truncated optional parameter header");
				break;
			}

			optional_parameter op;
			op.type = dataPtr[0];
			op.length = dataPtr[1];

			size_t totalLen = optParamHdrSize + static_cast<size_t>(op.length);
			if (totalLen > remaining)
			{
				PCPP_LOG_ERROR("Optional parameter length is out of bounds: " << static_cast<int>(op.length));
				break;
			}

			if (op.length > 0)
			{
				memcpy(op.value, dataPtr + optParamHdrSize,
				       (std::min)(static_cast<size_t>(op.length), sizeof(op.value)));
			}

			optionalParameters.push_back(op);

			byteCount += totalLen;
			dataPtr += totalLen;
		}
	}

	size_t BgpOpenMessageLayer::getOptionalParametersLength()
	{
		size_t headerLen = getHeaderLen();
		bgp_open_message* msgHdr = getOpenMsgHeader();
		auto optParamLen = static_cast<size_t>(msgHdr->optionalParameterLength);

		constexpr size_t bgpOpenMsgHeaderSize = sizeof(bgp_open_message);
		if (headerLen < optParamLen + bgpOpenMsgHeaderSize)
		{
			PCPP_LOG_WARN("BGP Layer optional param length exceeds total BGP message. "
			              "This packet might be malformed! Trimming to maximum allowed by BGP message length.");
			optParamLen = headerLen >= bgpOpenMsgHeaderSize ? headerLen - bgpOpenMsgHeaderSize : 0;
		}

		return optParamLen;
	}

	bool BgpOpenMessageLayer::setOptionalParameters(const std::vector<optional_parameter>& optionalParameters)
	{
		uint8_t newOptionalParamsData[maxOptionalParamsDataLen];
		size_t newOptionalParamsDataLen = 0;
		try
		{
			newOptionalParamsDataLen =
			    optionalParamsToByteArray(optionalParameters, newOptionalParamsData, sizeof(newOptionalParamsData));
		}
		catch (const std::invalid_argument& e)
		{
			PCPP_LOG_ERROR("Couldn't set the BGP OPEN optional parameters: " << e.what());
			return false;
		}

		size_t curOptionalParamsDataLen = getOptionalParametersLength();
		constexpr int offsetInLayer = sizeof(bgp_open_message);

		if (newOptionalParamsDataLen > curOptionalParamsDataLen)
		{
			size_t numOfBytesToExtend = newOptionalParamsDataLen - curOptionalParamsDataLen;

			if (!extendLayer(offsetInLayer, numOfBytesToExtend))
			{
				PCPP_LOG_ERROR("Couldn't extend BGP open layer to include the additional optional parameters");
				return false;
			}
		}
		else if (newOptionalParamsDataLen < curOptionalParamsDataLen)
		{
			size_t numOfBytesToShorten = curOptionalParamsDataLen - newOptionalParamsDataLen;

			if (!shortenLayer(offsetInLayer, numOfBytesToShorten))
			{
				PCPP_LOG_ERROR("Couldn't shorten BGP open layer to set the right size of the optional parameters data");
				return false;
			}
		}

		// PCPP patch: validate the write against the packet bounds. When the parsed
		// state is inconsistent and no resize happens, the resize-time validation never
		// runs, so this position is not otherwise guaranteed to be writable.
		if (newOptionalParamsDataLen > 0)
		{
			if (!isWriteInPacketBounds(getAttachedPacket(), m_Data, m_DataLen, (size_t)offsetInLayer,
			                           newOptionalParamsDataLen))
			{
				PCPP_LOG_ERROR("Optional parameters write position is out of packet bounds");
				return false;
			}
			memcpy(m_Data + offsetInLayer, newOptionalParamsData, newOptionalParamsDataLen);
		}

		getOpenMsgHeader()->optionalParameterLength = static_cast<uint8_t>(newOptionalParamsDataLen);
		getOpenMsgHeader()->length = htobe16(sizeof(bgp_open_message) + newOptionalParamsDataLen);

		return true;
	}

	bool BgpOpenMessageLayer::clearOptionalParameters()
	{
		return setOptionalParameters(std::vector<optional_parameter>());
	}

	const FieldDescriptor BgpOpenMessageLayer::SerializedFields::Version{ BgpLayer::SerializedFields::MaxID + 1,
		                                                                  "version" };
	const FieldDescriptor BgpOpenMessageLayer::SerializedFields::MyAutonomousSystem{
		BgpLayer::SerializedFields::MaxID + 2, "myAutonomousSystem"
	};
	const FieldDescriptor BgpOpenMessageLayer::SerializedFields::HoldTime{ BgpLayer::SerializedFields::MaxID + 3,
		                                                                   "holdTime" };
	const FieldDescriptor BgpOpenMessageLayer::SerializedFields::BgpId{ BgpLayer::SerializedFields::MaxID + 4,
		                                                                "bgpId" };
	const FieldDescriptor BgpOpenMessageLayer::SerializedFields::OptionalParameters{
		BgpLayer::SerializedFields::MaxID + 5, "optionalParameters"
	};
	const BgpOpenMessageLayer::SerializedFields::OptionalParameterObject
	    BgpOpenMessageLayer::SerializedFields::OptionalParameter{ 0, "optionalParameter" };

	const FieldDescriptor BgpOpenMessageLayer::SerializedFields::OptionalParameterObject::Type{ 0, "type" };
	const FieldDescriptor BgpOpenMessageLayer::SerializedFields::OptionalParameterObject::Length{ 1, "length" };

	void BgpOpenMessageLayer::serializeLayer(ObjectScope& serializer) const
	{
		BgpLayer::serializeLayer(serializer);

		auto* header = getOpenMsgHeader();
		serializer.writeField(SerializedFields::Version, header->version);
		serializer.writeField(SerializedFields::MyAutonomousSystem, be16toh(header->myAutonomousSystem));
		serializer.writeField(SerializedFields::HoldTime, be16toh(header->holdTime));
		serializer.writeField(SerializedFields::BgpId, getBgpId().toString());

		std::vector<optional_parameter> optionalParameters;
		getOptionalParameters(optionalParameters);
		auto optionalParametersArray = serializer.writeArray(SerializedFields::OptionalParameters);
		for (const auto& optionalParameter : optionalParameters)
		{
			auto optionalParameterObject = optionalParametersArray.writeObject(SerializedFields::OptionalParameter);
			optionalParameterObject.writeField(BgpOpenMessageLayer::SerializedFields::OptionalParameterObject::Type,
			                                   optionalParameter.type);
			optionalParameterObject.writeField(BgpOpenMessageLayer::SerializedFields::OptionalParameterObject::Length,
			                                   optionalParameter.length);
		}
	}

	// ~~~~~~~~~~~~~~~~~~~~~
	// BgpUpdateMessageLayer
	// ~~~~~~~~~~~~~~~~~~~~~

	BgpUpdateMessageLayer::path_attribute::path_attribute(uint8_t flagsVal, uint8_t typeVal,
	                                                      const std::string& dataAsHexString)
	{
		flags = flagsVal;
		type = typeVal;
		length = hexStringToByteArray(dataAsHexString, data, 32);
	}

	BgpUpdateMessageLayer::BgpUpdateMessageLayer(const std::vector<prefix_and_ip>& withdrawnRoutes,
	                                             const std::vector<path_attribute>& pathAttributes,
	                                             const std::vector<prefix_and_ip>& nlri)
	{
		uint8_t withdrawnRoutesData[1500];
		uint8_t pathAttributesData[1500];
		uint8_t nlriData[1500];
		size_t withdrawnRoutesDataLen = prefixAndIPDataToByteArray(withdrawnRoutes, withdrawnRoutesData, 1500);
		size_t pathAttributesDataLen = pathAttributesToByteArray(pathAttributes, pathAttributesData, 1500);
		size_t nlriDataLen = prefixAndIPDataToByteArray(nlri, nlriData, 1500);

		size_t headerLen = sizeof(bgp_common_header) + 2 * sizeof(uint16_t) + withdrawnRoutesDataLen +
		                   pathAttributesDataLen + nlriDataLen;
		allocData(headerLen);
		setBgpFields(headerLen);

		uint8_t* dataPtr = m_Data + sizeof(bgp_common_header);

		// copy withdrawn routes data
		uint16_t withdrawnRoutesDataLenBE = htobe16(withdrawnRoutesDataLen);
		memcpy(dataPtr, &withdrawnRoutesDataLenBE, sizeof(uint16_t));
		dataPtr += sizeof(uint16_t);
		if (withdrawnRoutesDataLen > 0)
		{
			memcpy(dataPtr, withdrawnRoutesData, withdrawnRoutesDataLen);
			dataPtr += withdrawnRoutesDataLen;
		}

		// copy path attributes data
		uint16_t pathAttributesDataLenBE = htobe16(pathAttributesDataLen);
		memcpy(dataPtr, &pathAttributesDataLenBE, sizeof(uint16_t));
		dataPtr += sizeof(uint16_t);
		if (pathAttributesDataLen > 0)
		{
			memcpy(dataPtr, pathAttributesData, pathAttributesDataLen);
			dataPtr += pathAttributesDataLen;
		}

		// copy nlri data
		if (nlriDataLen > 0)
		{
			memcpy(dataPtr, nlriData, nlriDataLen);
		}

		m_Protocol = BGP;
	}

	void BgpUpdateMessageLayer::parsePrefixAndIPData(uint8_t* dataPtr, size_t dataLen,
	                                                 std::vector<prefix_and_ip>& result) const
	{
		size_t byteCount = 0;
		while (byteCount < dataLen)
		{
			prefix_and_ip wr;
			wr.prefix = dataPtr[0];
			size_t curByteCount = 1;
			size_t octetCount = 0;
			if (wr.prefix == 32)
				octetCount = 4;
			else if (wr.prefix == 24)
				octetCount = 3;
			else if (wr.prefix == 16)
				octetCount = 2;
			else if (wr.prefix == 8)
				octetCount = 1;
			else
			{
				PCPP_LOG_DEBUG("Illegal prefix value " << (int)wr.prefix);
				break;  // illegal value
			}

			// PCPP patch: the prefix byte is attacker-controlled and decides how many
			// octets are read. Refuse to read past the end of the region — the final
			// entry in a malformed message may be truncated.
			if (byteCount + 1 + octetCount > dataLen)
			{
				PCPP_LOG_DEBUG("Prefix data is truncated");
				break;
			}

			uint8_t octets[4] = { 0, 0, 0, 0 };
			for (size_t i = 0; i < octetCount; i++)
				octets[i] = dataPtr[1 + i];
			wr.ipAddr = IPv4Address(octets);
			curByteCount += octetCount;

			result.push_back(wr);
			dataPtr += curByteCount;
			byteCount += curByteCount;
		}
	}

	size_t BgpUpdateMessageLayer::prefixAndIPDataToByteArray(const std::vector<prefix_and_ip>& prefixAndIpData,
	                                                         uint8_t* resultByteArr, size_t maxByteArrSize)
	{
		if (resultByteArr == nullptr || maxByteArrSize == 0)
		{
			return 0;
		}

		size_t dataLen = 0;

		for (const auto& prefixAndIp : prefixAndIpData)
		{
			uint8_t curData[5];
			curData[0] = prefixAndIp.prefix;
			size_t curDataSize = 1;
			const uint8_t* octets = prefixAndIp.ipAddr.toBytes();
			if (prefixAndIp.prefix == 32)
			{
				curDataSize += 4;
				curData[1] = octets[0];
				curData[2] = octets[1];
				curData[3] = octets[2];
				curData[4] = octets[3];
			}
			else if (prefixAndIp.prefix == 24)
			{
				curDataSize += 3;
				curData[1] = octets[0];
				curData[2] = octets[1];
				curData[3] = octets[2];
			}
			else if (prefixAndIp.prefix == 16)
			{
				curDataSize += 2;
				curData[1] = octets[0];
				curData[2] = octets[1];
			}
			else if (prefixAndIp.prefix == 8)
			{
				curDataSize += 1;
				curData[1] = octets[0];
			}
			else
			{
				PCPP_LOG_ERROR("Illegal prefix value " << (int)prefixAndIp.prefix);
				break;  // illegal value
			}

			if (dataLen + curDataSize > maxByteArrSize)
			{
				break;
			}

			dataLen += curDataSize;

			memcpy(resultByteArr, curData, curDataSize);
			resultByteArr += curDataSize;
		}

		return dataLen;
	}

	size_t BgpUpdateMessageLayer::pathAttributesToByteArray(const std::vector<path_attribute>& pathAttributes,
	                                                        uint8_t* resultByteArr, size_t maxByteArrSize)
	{
		if (resultByteArr == nullptr || maxByteArrSize == 0)
		{
			return 0;
		}

		size_t dataLen = 0;

		for (const auto& attribute : pathAttributes)
		{
			if (attribute.length > 32)
			{
				PCPP_LOG_ERROR("Illegal path attribute length " << (int)attribute.length);
				break;  // illegal value
			}

			size_t curDataSize = 3 * sizeof(uint8_t) + (size_t)attribute.length;

			if (dataLen + curDataSize > maxByteArrSize)
			{
				break;
			}

			resultByteArr[0] = attribute.flags;
			resultByteArr[1] = attribute.type;
			resultByteArr[2] = attribute.length;
			if (attribute.length > 0)
			{
				memcpy(resultByteArr + 3 * sizeof(uint8_t), attribute.data, attribute.length);
			}

			dataLen += curDataSize;
			resultByteArr += curDataSize;
		}

		return dataLen;
	}

	size_t BgpUpdateMessageLayer::getWithdrawnRoutesLength() const
	{
		size_t headerLen = getHeaderLen();
		size_t minLen = sizeof(bgp_common_header) + sizeof(uint16_t);
		if (headerLen >= minLen)
		{
			uint16_t res = be16toh(*(uint16_t*)(m_Data + sizeof(bgp_common_header)));
			if ((size_t)res > headerLen - minLen)
			{
				return headerLen - minLen;
			}

			return (size_t)res;
		}

		return 0;
	}

	void BgpUpdateMessageLayer::getWithdrawnRoutes(std::vector<prefix_and_ip>& withdrawnRoutes) const
	{
		size_t withdrawnRouteLen = getWithdrawnRoutesLength();
		if (withdrawnRouteLen == 0)
		{
			return;
		}

		uint8_t* dataPtr = m_Data + sizeof(bgp_common_header) + sizeof(uint16_t);
		parsePrefixAndIPData(dataPtr, withdrawnRouteLen, withdrawnRoutes);
	}

	size_t BgpUpdateMessageLayer::getPathAttributesLength() const
	{
		size_t headerLen = getHeaderLen();
		size_t minLen = sizeof(bgp_common_header) + 2 * sizeof(uint16_t);
		if (headerLen >= minLen)
		{
			size_t withdrawnRouteLen = getWithdrawnRoutesLength();
			// Ensure the memory access is within bounds
			if (sizeof(bgp_common_header) + sizeof(uint16_t) + withdrawnRouteLen + sizeof(uint16_t) > headerLen)
			{
				return 0;  // Invalid access, return 0
			}
			uint16_t res =
			    be16toh(*(uint16_t*)(m_Data + sizeof(bgp_common_header) + sizeof(uint16_t) + withdrawnRouteLen));
			if ((size_t)res > headerLen - minLen - withdrawnRouteLen)
			{
				return headerLen - minLen - withdrawnRouteLen;
			}

			return (size_t)res;
		}

		return 0;
	}

	bool BgpUpdateMessageLayer::setWithdrawnRoutes(const std::vector<prefix_and_ip>& withdrawnRoutes)
	{
		uint8_t newWithdrawnRoutesData[1500];
		size_t newWithdrawnRoutesDataLen = prefixAndIPDataToByteArray(withdrawnRoutes, newWithdrawnRoutesData, 1500);
		size_t curWithdrawnRoutesDataLen = getWithdrawnRoutesLength();
		int offsetInLayer = sizeof(bgp_common_header) + sizeof(uint16_t);

		if (newWithdrawnRoutesDataLen > curWithdrawnRoutesDataLen)
		{
			size_t numOfBytesToExtend = newWithdrawnRoutesDataLen - curWithdrawnRoutesDataLen;

			if (!extendLayer(offsetInLayer, numOfBytesToExtend))
			{
				PCPP_LOG_ERROR("Couldn't extend BGP update layer to include the additional withdrawn routes");
				return false;
			}
		}
		else if (newWithdrawnRoutesDataLen < curWithdrawnRoutesDataLen)
		{
			size_t numOfBytesToShorten = curWithdrawnRoutesDataLen - newWithdrawnRoutesDataLen;

			if (!shortenLayer(offsetInLayer, numOfBytesToShorten))
			{
				PCPP_LOG_ERROR("Couldn't shorten BGP update layer to set the right size of the withdrawn routes data");
				return false;
			}
		}

		// PCPP patch: validate every write against the packet bounds and compute the
		// message length update in signed arithmetic that cannot wrap — the positions
		// and sizes derive from attacker-controlled length fields of the parsed message.
		if (newWithdrawnRoutesDataLen > 0)
		{
			if (!isWriteInPacketBounds(getAttachedPacket(), m_Data, m_DataLen, (size_t)offsetInLayer,
			                           newWithdrawnRoutesDataLen))
			{
				PCPP_LOG_ERROR("Withdrawn routes write position is out of packet bounds");
				return false;
			}
			memcpy(m_Data + offsetInLayer, newWithdrawnRoutesData, newWithdrawnRoutesDataLen);
		}

		int32_t newMessageLen = (int32_t)be16toh(getBasicHeader()->length) + (int32_t)newWithdrawnRoutesDataLen -
		                        (int32_t)curWithdrawnRoutesDataLen;
		if (newMessageLen < 0 || newMessageLen > 0xFFFF)
		{
			PCPP_LOG_ERROR("BGP message length update is out of range");
			return false;
		}
		getBasicHeader()->length = htobe16((uint16_t)newMessageLen);

		if (!isWriteInPacketBounds(getAttachedPacket(), m_Data, m_DataLen, sizeof(bgp_common_header), sizeof(uint16_t)))
		{
			PCPP_LOG_ERROR("Withdrawn routes length field position is out of packet bounds");
			return false;
		}
		uint16_t newWithdrawnRoutesDataLenBE = htobe16(newWithdrawnRoutesDataLen);
		memcpy(m_Data + sizeof(bgp_common_header), &newWithdrawnRoutesDataLenBE, sizeof(uint16_t));

		return true;
	}

	bool BgpUpdateMessageLayer::clearWithdrawnRoutes()
	{
		return setWithdrawnRoutes(std::vector<prefix_and_ip>());
	}

	void BgpUpdateMessageLayer::getPathAttributes(std::vector<path_attribute>& pathAttributes) const
	{
		size_t pathAttrLen = getPathAttributesLength();
		if (pathAttrLen == 0)
		{
			return;
		}

		uint8_t* dataPtr = m_Data + sizeof(bgp_common_header) + 2 * sizeof(uint16_t) + getWithdrawnRoutesLength();
		size_t byteCount = 0;
		while (byteCount < pathAttrLen)
		{
			// PCPP patch: attribute headers and bodies are attacker-controlled. Validate
			// against the attributes region before every read instead of trusting the
			// chained length bytes to stay inside it.
			if (pathAttrLen - byteCount < 3)
				break;

			path_attribute pa;
			pa.flags = dataPtr[0];
			pa.type = dataPtr[1];
			pa.length = dataPtr[2];
			size_t curByteCount = 3 + pa.length;
			if (byteCount + curByteCount > pathAttrLen)
			{
				PCPP_LOG_DEBUG("Path attribute data is truncated");
				break;
			}
			if (pa.length > 0)
			{
				size_t dataLenToCopy = (pa.length <= 32 ? pa.length : 32);
				memcpy(pa.data, dataPtr + 3, dataLenToCopy);
			}

			pathAttributes.push_back(pa);
			dataPtr += curByteCount;
			byteCount += curByteCount;
		}
	}

	bool BgpUpdateMessageLayer::setPathAttributes(const std::vector<path_attribute>& pathAttributes)
	{
		uint8_t newPathAttributesData[1500];
		size_t newPathAttributesDataLen = pathAttributesToByteArray(pathAttributes, newPathAttributesData, 1500);
		size_t curPathAttributesDataLen = getPathAttributesLength();
		size_t curWithdrawnRoutesDataLen = getWithdrawnRoutesLength();
		int offsetInLayer = sizeof(bgp_common_header) + 2 * sizeof(uint16_t) + curWithdrawnRoutesDataLen;

		if (newPathAttributesDataLen > curPathAttributesDataLen)
		{
			size_t numOfBytesToExtend = newPathAttributesDataLen - curPathAttributesDataLen;

			if (!extendLayer(offsetInLayer, numOfBytesToExtend))
			{
				PCPP_LOG_ERROR("Couldn't extend BGP update layer to include the additional path attributes");
				return false;
			}
		}
		else if (newPathAttributesDataLen < curPathAttributesDataLen)
		{
			size_t numOfBytesToShorten = curPathAttributesDataLen - newPathAttributesDataLen;

			if (!shortenLayer(offsetInLayer, numOfBytesToShorten))
			{
				PCPP_LOG_ERROR("Couldn't shorten BGP update layer to set the right size of the path attributes data");
				return false;
			}
		}

		// PCPP patch: the positions and sizes below derive from length fields of the parsed
		// message, which are attacker-controlled and may be inconsistent. Validate every
		// write against the packet bounds, and compute the message length update in signed
		// arithmetic that cannot wrap.
		if (newPathAttributesDataLen > 0)
		{
			if (!isWriteInPacketBounds(getAttachedPacket(), m_Data, m_DataLen, (size_t)offsetInLayer,
			                           newPathAttributesDataLen))
			{
				PCPP_LOG_ERROR("Path attributes write position is out of packet bounds");
				return false;
			}
			memcpy(m_Data + offsetInLayer, newPathAttributesData, newPathAttributesDataLen);
		}

		int32_t newMessageLen = (int32_t)be16toh(getBasicHeader()->length) + (int32_t)newPathAttributesDataLen -
		                        (int32_t)curPathAttributesDataLen;
		if (newMessageLen < 0 || newMessageLen > 0xFFFF)
		{
			PCPP_LOG_ERROR("BGP message length update is out of range");
			return false;
		}
		getBasicHeader()->length = htobe16((uint16_t)newMessageLen);

		size_t lengthFieldOffset = sizeof(bgp_common_header) + sizeof(uint16_t) + curWithdrawnRoutesDataLen;
		if (!isWriteInPacketBounds(getAttachedPacket(), m_Data, m_DataLen, lengthFieldOffset, sizeof(uint16_t)))
		{
			PCPP_LOG_ERROR("Path attributes length field position is out of packet bounds");
			return false;
		}
		uint16_t newPathAttributesDataLenBE = htobe16(newPathAttributesDataLen);
		memcpy(m_Data + lengthFieldOffset, &newPathAttributesDataLenBE, sizeof(uint16_t));

		return true;
	}

	bool BgpUpdateMessageLayer::clearPathAttributes()
	{
		return setPathAttributes(std::vector<path_attribute>());
	}

	size_t BgpUpdateMessageLayer::getNetworkLayerReachabilityInfoLength() const
	{
		size_t headerLen = getHeaderLen();
		size_t minLen = sizeof(bgp_common_header) + 2 * sizeof(uint16_t);
		if (headerLen >= minLen)
		{
			size_t withdrawnRouteLen = getWithdrawnRoutesLength();
			size_t pathAttrLen = getPathAttributesLength();
			int nlriSize = headerLen - minLen - withdrawnRouteLen - pathAttrLen;
			if (nlriSize >= 0)
			{
				return (size_t)nlriSize;
			}

			return 0;
		}

		return 0;
	}

	void BgpUpdateMessageLayer::getNetworkLayerReachabilityInfo(std::vector<prefix_and_ip>& nlri) const
	{
		size_t nlriSize = getNetworkLayerReachabilityInfoLength();
		if (nlriSize == 0)
		{
			return;
		}

		uint8_t* dataPtr = m_Data + sizeof(bgp_common_header) + 2 * sizeof(uint16_t) + getWithdrawnRoutesLength() +
		                   getPathAttributesLength();
		parsePrefixAndIPData(dataPtr, nlriSize, nlri);
	}

	bool BgpUpdateMessageLayer::isDataValid(const uint8_t* data, size_t dataSize)
	{
		if (dataSize < sizeof(bgp_common_header) + 2 * sizeof(uint16_t))
			return false;

		uint16_t withdrLen = be16toh(*(uint16_t*)(data + sizeof(bgp_common_header)));
		if (dataSize < sizeof(bgp_common_header) + 2 * sizeof(uint16_t) + withdrLen)
			return false;

		uint16_t attrLen = be16toh(*(uint16_t*)(data + sizeof(bgp_common_header) + sizeof(uint16_t) + withdrLen));
		if (dataSize < sizeof(bgp_common_header) + 2 * sizeof(uint16_t) + withdrLen + attrLen)
			return false;

		return true;
	}

	bool BgpUpdateMessageLayer::setNetworkLayerReachabilityInfo(const std::vector<prefix_and_ip>& nlri)
	{
		uint8_t newNlriData[1500];
		size_t newNlriDataLen = prefixAndIPDataToByteArray(nlri, newNlriData, 1500);
		size_t curNlriDataLen = getNetworkLayerReachabilityInfoLength();
		size_t curPathAttributesDataLen = getPathAttributesLength();
		size_t curWithdrawnRoutesDataLen = getWithdrawnRoutesLength();
		int offsetInLayer =
		    sizeof(bgp_common_header) + 2 * sizeof(uint16_t) + curWithdrawnRoutesDataLen + curPathAttributesDataLen;

		if (newNlriDataLen > curNlriDataLen)
		{
			size_t numOfBytesToExtend = newNlriDataLen - curNlriDataLen;

			if (!extendLayer(offsetInLayer, numOfBytesToExtend))
			{
				PCPP_LOG_ERROR("Couldn't extend BGP update layer to include the additional NLRI data");
				return false;
			}
		}
		else if (newNlriDataLen < curNlriDataLen)
		{
			size_t numOfBytesToShorten = curNlriDataLen - newNlriDataLen;

			if (!shortenLayer(offsetInLayer, numOfBytesToShorten))
			{
				PCPP_LOG_ERROR("Couldn't shorten BGP update layer to set the right size of the NLRI data");
				return false;
			}
		}

		// PCPP patch: validate the write against the packet bounds and compute the
		// message length update in signed arithmetic that cannot wrap — the positions
		// and sizes derive from attacker-controlled length fields of the parsed message.
		if (newNlriDataLen > 0)
		{
			if (!isWriteInPacketBounds(getAttachedPacket(), m_Data, m_DataLen, (size_t)offsetInLayer, newNlriDataLen))
			{
				PCPP_LOG_ERROR("NLRI write position is out of packet bounds");
				return false;
			}
			memcpy(m_Data + offsetInLayer, newNlriData, newNlriDataLen);
		}

		int32_t newMessageLen =
		    (int32_t)be16toh(getBasicHeader()->length) + (int32_t)newNlriDataLen - (int32_t)curNlriDataLen;
		if (newMessageLen < 0 || newMessageLen > 0xFFFF)
		{
			PCPP_LOG_ERROR("BGP message length update is out of range");
			return false;
		}
		getBasicHeader()->length = htobe16((uint16_t)newMessageLen);

		return true;
	}

	bool BgpUpdateMessageLayer::clearNetworkLayerReachabilityInfo()
	{
		return setNetworkLayerReachabilityInfo(std::vector<prefix_and_ip>());
	}

	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::WithdrawnRoutes{
		BgpLayer::SerializedFields::MaxID + 1, "withdrawnRoutes"
	};
	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::PathAttributes{
		BgpLayer::SerializedFields::MaxID + 2, "pathAttributes"
	};
	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::NetworkLayerReachabilityInfo{
		BgpLayer::SerializedFields::MaxID + 3, "networkLayerReachabilityInfo"
	};

	const BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject
	    BgpUpdateMessageLayer::SerializedFields::WithdrawnRoute{ 0, "withdrawnRoute" };
	const BgpUpdateMessageLayer::SerializedFields::PathAttributeObject
	    BgpUpdateMessageLayer::SerializedFields::PathAttribute{ 0, "pathAttribute" };
	const BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject BgpUpdateMessageLayer::SerializedFields::Nlri{
		0, "nlri"
	};

	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject::Prefix{ 0, "prefix" };
	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject::IpAddr{ 1, "ipAddr" };

	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::PathAttributeObject::Flags{ 0, "flags" };
	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::PathAttributeObject::Type{ 1, "type" };
	const FieldDescriptor BgpUpdateMessageLayer::SerializedFields::PathAttributeObject::Length{ 2, "length" };

	void BgpUpdateMessageLayer::serializeLayer(ObjectScope& serializer) const
	{
		BgpLayer::serializeLayer(serializer);

		{
			std::vector<prefix_and_ip> withdrawnRoutes;
			getWithdrawnRoutes(withdrawnRoutes);
			auto withdrawnRoutesArray = serializer.writeArray(SerializedFields::WithdrawnRoutes);
			for (const auto& withdrawnRoute : withdrawnRoutes)
			{
				auto withdrawnRouteObject = withdrawnRoutesArray.writeObject(SerializedFields::WithdrawnRoute);
				withdrawnRouteObject.writeField(BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject::Prefix,
				                                withdrawnRoute.prefix);
				withdrawnRouteObject.writeField(BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject::IpAddr,
				                                withdrawnRoute.ipAddr.toString());
			}
		}

		{
			std::vector<path_attribute> pathAttributes;
			getPathAttributes(pathAttributes);
			auto pathAttributesArray = serializer.writeArray(SerializedFields::PathAttributes);
			for (const auto& pathAttribute : pathAttributes)
			{
				auto pathAttributeObject = pathAttributesArray.writeObject(SerializedFields::PathAttribute);
				pathAttributeObject.writeField(BgpUpdateMessageLayer::SerializedFields::PathAttributeObject::Flags,
				                               pathAttribute.flags);
				pathAttributeObject.writeField(BgpUpdateMessageLayer::SerializedFields::PathAttributeObject::Type,
				                               pathAttribute.type);
				pathAttributeObject.writeField(BgpUpdateMessageLayer::SerializedFields::PathAttributeObject::Length,
				                               pathAttribute.length);
			}
		}

		{
			std::vector<prefix_and_ip> nlri;
			getNetworkLayerReachabilityInfo(nlri);
			auto nlriArray = serializer.writeArray(SerializedFields::NetworkLayerReachabilityInfo);
			for (const auto& nlriItem : nlri)
			{
				auto nlriObject = nlriArray.writeObject(SerializedFields::Nlri);
				nlriObject.writeField(BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject::Prefix,
				                      nlriItem.prefix);
				nlriObject.writeField(BgpUpdateMessageLayer::SerializedFields::PrefixAndIpObject::IpAddr,
				                      nlriItem.ipAddr.toString());
			}
		}
	}

	// ~~~~~~~~~~~~~~~~~~~~~~~~~~~
	// BgpNotificationMessageLayer
	// ~~~~~~~~~~~~~~~~~~~~~~~~~~~

	BgpNotificationMessageLayer::BgpNotificationMessageLayer(uint8_t errorCode, uint8_t errorSubCode)
	{
		initMessageData(errorCode, errorSubCode, nullptr, 0);
	}

	BgpNotificationMessageLayer::BgpNotificationMessageLayer(uint8_t errorCode, uint8_t errorSubCode,
	                                                         const uint8_t* notificationData,
	                                                         size_t notificationDataLen)
	{
		initMessageData(errorCode, errorSubCode, notificationData, notificationDataLen);
	}

	BgpNotificationMessageLayer::BgpNotificationMessageLayer(uint8_t errorCode, uint8_t errorSubCode,
	                                                         const std::string& notificationData)
	{
		uint8_t notificationDataByteArr[1500];
		size_t notificationDataLen = hexStringToByteArray(notificationData, notificationDataByteArr, 1500);
		initMessageData(errorCode, errorSubCode, notificationDataByteArr, notificationDataLen);
	}

	void BgpNotificationMessageLayer::initMessageData(uint8_t errorCode, uint8_t errorSubCode,
	                                                  const uint8_t* notificationData, size_t notificationDataLen)
	{
		if (notificationData == nullptr)
		{
			notificationDataLen = 0;
		}

		size_t headerLen = sizeof(bgp_notification_message) + notificationDataLen;
		allocData(headerLen);
		setBgpFields(headerLen);
		bgp_notification_message* msgHdr = getNotificationMsgHeader();
		msgHdr->errorCode = errorCode;
		msgHdr->errorSubCode = errorSubCode;
		if (notificationDataLen > 0)
		{
			memcpy(m_Data + sizeof(bgp_notification_message), notificationData, notificationDataLen);
		}
		m_Protocol = BGP;
	}

	size_t BgpNotificationMessageLayer::getNotificationDataLen() const
	{
		size_t headerLen = getHeaderLen();
		if (headerLen > sizeof(bgp_notification_message))
		{
			return headerLen - sizeof(bgp_notification_message);
		}

		return 0;
	}

	uint8_t* BgpNotificationMessageLayer::getNotificationData() const
	{
		if (getNotificationDataLen() > 0)
		{
			return m_Data + sizeof(bgp_notification_message);
		}

		return nullptr;
	}

	std::string BgpNotificationMessageLayer::getNotificationDataAsHexString() const
	{
		const uint8_t* notificationData = getNotificationData();
		if (notificationData == nullptr)
		{
			return "";
		}

		return byteArrayToHexString(notificationData, getNotificationDataLen());
	}

	bool BgpNotificationMessageLayer::setNotificationData(const uint8_t* newNotificationData,
	                                                      size_t newNotificationDataLen)
	{
		if (newNotificationData == nullptr)
		{
			newNotificationDataLen = 0;
		}

		size_t curNotificationDataLen = getNotificationDataLen();
		int offsetInLayer = sizeof(bgp_notification_message);

		if (newNotificationDataLen > curNotificationDataLen)
		{
			size_t numOfBytesToExtend = newNotificationDataLen - curNotificationDataLen;

			if (!extendLayer(offsetInLayer, numOfBytesToExtend))
			{
				PCPP_LOG_ERROR("Couldn't extend BGP notification layer to include the additional notification data");
				return false;
			}
		}
		else if (newNotificationDataLen < curNotificationDataLen)
		{
			size_t numOfBytesToShorten = curNotificationDataLen - newNotificationDataLen;

			if (!shortenLayer(offsetInLayer, numOfBytesToShorten))
			{
				PCPP_LOG_ERROR(
				    "Couldn't shorten BGP notification layer to set the right size of the notification data");
				return false;
			}
		}

		if (newNotificationDataLen > 0)
		{
			memcpy(m_Data + offsetInLayer, newNotificationData, newNotificationDataLen);
		}

		getNotificationMsgHeader()->length = htobe16(sizeof(bgp_notification_message) + newNotificationDataLen);

		return true;
	}

	bool BgpNotificationMessageLayer::setNotificationData(const std::string& newNotificationDataAsHexString)
	{
		if (newNotificationDataAsHexString.empty())
		{
			return setNotificationData(nullptr, 0);
		}

		uint8_t newNotificationData[1500];
		size_t newNotificationDataLen = hexStringToByteArray(newNotificationDataAsHexString, newNotificationData, 1500);

		if (newNotificationDataLen == 0)
		{
			PCPP_LOG_ERROR("newNotificationDataAsHexString is not a valid hex string");
			return false;
		}

		return setNotificationData(newNotificationData, newNotificationDataLen);
	}

	const FieldDescriptor BgpNotificationMessageLayer::SerializedFields::ErrorCode{
		BgpLayer::SerializedFields::MaxID + 1, "errorCode"
	};
	const FieldDescriptor BgpNotificationMessageLayer::SerializedFields::ErrorSubCode{
		BgpLayer::SerializedFields::MaxID + 2, "errorSubCode"
	};

	void BgpNotificationMessageLayer::serializeLayer(ObjectScope& serializer) const
	{
		BgpLayer::serializeLayer(serializer);

		auto* header = getNotificationMsgHeader();
		serializer.writeField(SerializedFields::ErrorCode, header->errorCode);
		serializer.writeField(SerializedFields::ErrorSubCode, header->errorSubCode);
	}

	// ~~~~~~~~~~~~~~~~~~~~~~~~
	// BgpKeepaliveMessageLayer
	// ~~~~~~~~~~~~~~~~~~~~~~~~

	BgpKeepaliveMessageLayer::BgpKeepaliveMessageLayer() : BgpLayer()
	{
		const size_t headerLen = sizeof(bgp_common_header);
		allocData(headerLen);
		setBgpFields(headerLen);
		m_Protocol = BGP;
	}

	// ~~~~~~~~~~~~~~~~~~~~~~~~~~~
	// BgpRouteRefreshMessageLayer
	// ~~~~~~~~~~~~~~~~~~~~~~~~~~~

	BgpRouteRefreshMessageLayer::BgpRouteRefreshMessageLayer(uint16_t afi, uint8_t safi)
	{
		const size_t headerLen = sizeof(bgp_route_refresh_message);
		allocData(headerLen);
		setBgpFields(headerLen);
		bgp_route_refresh_message* msgHdr = getRouteRefreshHeader();
		msgHdr->afi = htobe16(afi);
		msgHdr->safi = safi;
		m_Protocol = BGP;
	}

	const FieldDescriptor BgpRouteRefreshMessageLayer::SerializedFields::Afi{ BgpLayer::SerializedFields::MaxID + 1,
		                                                                      "afi" };
	const FieldDescriptor BgpRouteRefreshMessageLayer::SerializedFields::Safi{ BgpLayer::SerializedFields::MaxID + 2,
		                                                                       "safi" };

	void BgpRouteRefreshMessageLayer::serializeLayer(ObjectScope& serializer) const
	{
		BgpLayer::serializeLayer(serializer);

		auto* header = getRouteRefreshHeader();
		serializer.writeField(SerializedFields::Afi, be16toh(header->afi));
		serializer.writeField(SerializedFields::Safi, header->safi);
	}

}  // namespace pcpp
