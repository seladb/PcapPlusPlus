#define LOG_MODULE PacketLogModuleNflogLayer

#include "NflogLayer.h"
#include "IPv4Layer.h"
#include "IPv6Layer.h"
#include "PayloadLayer.h"
#include "GeneralUtils.h"
#include "EndianPortable.h"
#include <algorithm>
#include <cstring>

namespace pcpp
{
	/// IPv4 protocol
	constexpr uint8_t NflogFamilyIpv4 = 2;
	/// IPv6 protocol
	constexpr uint8_t NflogFamilyIpv6 = 10;

	uint8_t NflogLayer::getFamily() const
	{
		return getNflogHeader()->addressFamily;
	}

	uint8_t NflogLayer::getVersion() const
	{
		return getNflogHeader()->version;
	}

	uint16_t NflogLayer::getResourceId() const
	{
		return be16toh(getNflogHeader()->resourceId);
	}

	NflogTlv NflogLayer::getTlvByType(NflogTlvType type) const
	{
		const auto typeNum = static_cast<uint32_t>(type);
		NflogTlv tlv = m_TlvReader.getTLVRecord(typeNum, getTlvsBasePtr(), m_DataLen - sizeof(nflog_header));

		return tlv;
	}

	void NflogLayer::parseNextLayer()
	{
		// the payload starts right after the length and type of the payload TLV. If there is no NFULA_PAYLOAD TLV or
		// it is the last record in the layer without any data, there is no next layer
		const size_t headerLen = getHeaderLen();
		if (headerLen < sizeof(nflog_header) + sizeof(uint16_t) * 2 || headerLen >= m_DataLen)
		{
			return;
		}

		NflogTlv payloadInfo(m_Data + headerLen - sizeof(uint16_t) * 2);
		if (payloadInfo.getType() != static_cast<uint16_t>(NflogTlvType::NFULA_PAYLOAD) ||
		    payloadInfo.getTotalSize() <= sizeof(uint16_t) * 2)
		{
			return;
		}

		// the payload TLV may be the last record in the packet without its alignment padding
		uint8_t* payload = payloadInfo.getValue();
		size_t payloadLen = std::min(payloadInfo.getTotalSize() - sizeof(uint16_t) * 2, m_DataLen - headerLen);

		uint8_t family = getFamily();

		switch (family)
		{
		case NflogFamilyIpv4:
		{
			tryConstructNextLayerWithFallback<IPv4Layer, PayloadLayer>(payload, payloadLen);
			break;
		}
		case NflogFamilyIpv6:
		{
			tryConstructNextLayerWithFallback<IPv6Layer, PayloadLayer>(payload, payloadLen);
			break;
		}
		default:
		{
			constructNextLayer<PayloadLayer>(payload, payloadLen);
			break;
		}
		}
	}

	size_t NflogLayer::getHeaderLen() const
	{
		// nflog_header has not a form of TLV and contains 3 fields (family, resource_id, version)
		size_t headerLen = sizeof(nflog_header);
		if (m_DataLen <= sizeof(nflog_header))
		{
			return headerLen;
		}

		const uint8_t* tlvsBasePtr = getTlvsBasePtr();
		const size_t tlvsLen = m_DataLen - sizeof(nflog_header);
		size_t offset = 0;

		while (tlvsLen - offset >= sizeof(uint16_t) * 2)
		{
			NflogTlv currentTLV(const_cast<uint8_t*>(tlvsBasePtr + offset));
			if (currentTLV.getType() == static_cast<uint16_t>(NflogTlvType::NFULA_PAYLOAD))
			{
				// Only the length and type of the payload TLV belong to this layer. Its length isn't checked here
				// because it can be stale while the encapsulated layers are being extended or shortened, and the
				// header length must not depend on it
				headerLen += sizeof(uint16_t) * 2;
				break;
			}

			const size_t tlvSize = currentTLV.getTotalSize();
			if (tlvSize == 0 || tlvSize > tlvsLen - offset)
			{
				break;
			}

			headerLen += tlvSize;
			offset += tlvSize;
		}

		return headerLen;
	}

	void NflogLayer::computeCalculateFields()
	{
		if (m_NextLayer == nullptr)
		{
			return;
		}

		// the next layer is created right after the length and type of the payload TLV
		const size_t headerLen = getHeaderLen();
		if (headerLen < sizeof(nflog_header) + sizeof(uint16_t) * 2 || m_NextLayer->getData() != m_Data + headerLen)
		{
			return;
		}

		NflogTlv payloadTlv(m_Data + headerLen - sizeof(uint16_t) * 2);
		if (payloadTlv.getType() != static_cast<uint16_t>(NflogTlvType::NFULA_PAYLOAD))
		{
			return;
		}

		const size_t payloadTlvSize = sizeof(uint16_t) * 2 + m_NextLayer->getDataLen();

		// The payload TLV length may not include the alignment padding that is part of the next layer. Only update it
		// if it doesn't match the size of the encapsulated data anymore
		if (payloadTlv.getTotalSize() == payloadTlvSize || payloadTlvSize > UINT16_MAX)
		{
			return;
		}

		const uint16_t recordLen = static_cast<uint16_t>(payloadTlvSize);
		memcpy(payloadTlv.getRecordBasePtr(), &recordLen, sizeof(recordLen));
	}

	std::string NflogLayer::toString() const
	{
		return "Linux Netfilter NFLOG";
	}

	bool NflogLayer::isDataValid(const uint8_t* data, size_t dataLen)
	{
		return data && dataLen >= sizeof(nflog_header);
	}

	const FieldDescriptor NflogLayer::SerializedFields::Family{ Layer::SerializedFields::MaxID + 1, "family" };
	const FieldDescriptor NflogLayer::SerializedFields::Version{ Layer::SerializedFields::MaxID + 2, "version" };
	const FieldDescriptor NflogLayer::SerializedFields::ResourceID{ Layer::SerializedFields::MaxID + 3, "resourceID" };
	const FieldDescriptor NflogLayer::SerializedFields::Attributes{ Layer::SerializedFields::MaxID + 4, "attributes" };
	const FieldDescriptor NflogLayer::SerializedFields::Attribute{ 0, "attribute" };

	static const char* getAttributeTypeAsString(const NflogTlv& attribute)
	{
		switch (attribute.getType())
		{
		case 1:
			return "NFULA_PACKET_HDR";
		case 2:
			return "NFULA_MARK";
		case 3:
			return "NFULA_TIMESTAMP";
		case 4:
			return "NFULA_IFINDEX_INDEV";
		case 5:
			return "NFULA_IFINDEX_OUTDEV";
		case 6:
			return "NFULA_IFINDEX_PHYSINDEV";
		case 7:
			return "NFULA_IFINDEX_PHYSOUTDEV";
		case 8:
			return "NFULA_HWADDR";
		case 9:
			return "NFULA_PAYLOAD";
		case 10:
			return "NFULA_PREFIX";
		case 11:
			return "NFULA_UID";
		case 12:
			return "NFULA_SEQ";
		case 13:
			return "NFULA_SEQ_GLOBAL";
		case 14:
			return "NFULA_GID";
		case 15:
			return "NFULA_HWTYPE";
		case 16:
			return "NFULA_HWHEADER";
		case 17:
			return "NFULA_HWLEN";
		default:
			return "Unknown";
		}
	}

	void NflogLayer::serializeLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::Family, getFamily());
		serializer.writeField(SerializedFields::Version, getVersion());
		serializer.writeField(SerializedFields::ResourceID, getResourceId());
		{
			auto attributesArray = serializer.writeArray(SerializedFields::Attributes);
			for (auto currentAttr = m_TlvReader.getFirstTLVRecord(getTlvsBasePtr(), m_DataLen - sizeof(nflog_header));
			     !currentAttr.isNull(); currentAttr = m_TlvReader.getNextTLVRecord(currentAttr, getTlvsBasePtr(),
			                                                                       m_DataLen - sizeof(nflog_header)))
			{
				attributesArray.writeField(SerializedFields::Attribute, getAttributeTypeAsString(currentAttr));
			}
		}
	}
}  // namespace pcpp
