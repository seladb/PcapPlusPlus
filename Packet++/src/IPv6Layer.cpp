#define LOG_MODULE PacketLogModuleIPv6Layer

#include <algorithm>
#include <stdexcept>
#include "IPv6Layer.h"
#include "IPv4Layer.h"
#include "PayloadLayer.h"
#include "UdpLayer.h"
#include "TcpLayer.h"
#include "GreLayer.h"
#include "IPSecLayer.h"
#include "IcmpV6Layer.h"
#include "VrrpLayer.h"
#include "Packet.h"
#include "EndianPortable.h"
#include "SystemUtils.h"

namespace pcpp
{

	void IPv6Layer::initLayer()
	{
		allocData(sizeof(ip6_hdr));
		m_Protocol = IPv6;
		m_FirstExtension = nullptr;
		m_LastExtension = nullptr;
		m_ExtensionsLen = 0;
	}

	IPv6Layer::IPv6Layer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
	    : Layer(data, dataLen, prevLayer, packet, IPv6)
	{
		m_FirstExtension = nullptr;
		m_LastExtension = nullptr;
		m_ExtensionsLen = 0;

		parseExtensions();

		// the payload length already includes the extension headers (RFC 8200 section 3)
		size_t totalLen = (std::max)(sizeof(ip6_hdr) + be16toh(getIPv6Header()->payloadLength), getHeaderLen());
		if (totalLen < m_DataLen)
			m_DataLen = totalLen;
	}

	IPv6Layer::IPv6Layer()
	{
		initLayer();
	}

	IPv6Layer::IPv6Layer(const IPv6Address& srcIP, const IPv6Address& dstIP)
	{
		initLayer();
		ip6_hdr* ipHdr = getIPv6Header();
		srcIP.copyTo(ipHdr->ipSrc);
		dstIP.copyTo(ipHdr->ipDst);
	}

	IPv6Layer::IPv6Layer(const IPv6Layer& other) : Layer(other)
	{
		m_FirstExtension = nullptr;
		m_LastExtension = nullptr;
		m_ExtensionsLen = 0;
		parseExtensions();
	}

	IPv6Layer::~IPv6Layer()
	{
		deleteExtensions();
	}

	IPv6Layer& IPv6Layer::operator=(const IPv6Layer& other)
	{
		Layer::operator=(other);

		deleteExtensions();

		parseExtensions();

		return *this;
	}

	void IPv6Layer::parseExtensions()
	{
		uint8_t nextHdr = getIPv6Header()->nextHeader;
		IPv6Extension* curExt = nullptr;

		size_t offset = sizeof(ip6_hdr);

		while (offset <= m_DataLen - 2 * sizeof(uint8_t))  // 2*sizeof(uint8_t) is the min len for IPv6 extensions
		{
			IPv6Extension* newExt = nullptr;

			switch (nextHdr)
			{
			case PACKETPP_IPPROTO_FRAGMENT:
			{
				newExt = new IPv6FragmentationHeader(this, offset);
				break;
			}
			case PACKETPP_IPPROTO_HOPOPTS:
			{
				newExt = new IPv6HopByHopHeader(this, offset);
				break;
			}
			case PACKETPP_IPPROTO_DSTOPTS:
			{
				newExt = new IPv6DestinationHeader(this, offset);
				break;
			}
			case PACKETPP_IPPROTO_ROUTING:
			{
				newExt = new IPv6RoutingHeader(this, offset);
				break;
			}
			case PACKETPP_IPPROTO_AH:
			{
				newExt = new IPv6AuthenticationHeader(this, offset);
				break;
			}
			default:
			{
				break;
			}
			}

			if (newExt == nullptr)
				break;

			// the extension length may claim more bytes than the layer actually holds
			if (newExt->getExtensionLen() > m_DataLen - offset)
			{
				delete newExt;
				break;
			}

			if (m_FirstExtension == nullptr)
			{
				m_FirstExtension = newExt;
				curExt = m_FirstExtension;
			}
			else
			{
				if (curExt == nullptr)
				{
					throw std::logic_error("curExt is nullptr");
				}
				curExt->setNextHeader(newExt);
				curExt = curExt->getNextHeader();
			}

			offset += newExt->getExtensionLen();
			nextHdr = newExt->getBaseHeader()->nextHeader;
			m_ExtensionsLen += newExt->getExtensionLen();
		}

		m_LastExtension = curExt;
	}

	void IPv6Layer::deleteExtensions()
	{
		IPv6Extension* curExt = m_FirstExtension;
		while (curExt != nullptr)
		{
			IPv6Extension* tmpExt = curExt->getNextHeader();
			delete curExt;
			curExt = tmpExt;
		}

		m_FirstExtension = nullptr;
		m_LastExtension = nullptr;
		m_ExtensionsLen = 0;
	}

	size_t IPv6Layer::getExtensionCount() const
	{
		size_t extensionCount = 0;

		IPv6Extension* curExt = m_FirstExtension;

		while (curExt != nullptr)
		{
			extensionCount++;
			curExt = curExt->getNextHeader();
		}

		return extensionCount;
	}

	void IPv6Layer::removeAllExtensions()
	{
		if (m_LastExtension != nullptr)
			getIPv6Header()->nextHeader = m_LastExtension->getBaseHeader()->nextHeader;

		shortenLayer((int)sizeof(ip6_hdr), m_ExtensionsLen);

		deleteExtensions();
	}

	bool IPv6Layer::isFragment() const
	{
		return getExtensionOfType<IPv6FragmentationHeader>() != nullptr;
	}

	void IPv6Layer::parseNextLayer()
	{
		size_t headerLen = getHeaderLen();

		if (m_DataLen <= headerLen)
			return;

		uint8_t* payload = m_Data + headerLen;
		size_t payloadLen = m_DataLen - headerLen;

		uint8_t nextHdr;
		if (m_LastExtension != nullptr)
		{
			if (m_LastExtension->getExtensionType() == IPv6Extension::IPv6Fragmentation)
			{
				constructNextLayer<PayloadLayer>(payload, payloadLen);
				return;
			}

			nextHdr = m_LastExtension->getBaseHeader()->nextHeader;
		}
		else
		{
			nextHdr = getIPv6Header()->nextHeader;
		}

		switch (nextHdr)
		{
		case PACKETPP_IPPROTO_UDP:
		{
			tryConstructNextLayerWithFallback<UdpLayer, PayloadLayer>(payload, payloadLen);
			break;
		}
		case PACKETPP_IPPROTO_TCP:
		{
			tryConstructNextLayerWithFallback<TcpLayer, PayloadLayer>(payload, payloadLen);
			break;
		}
		case PACKETPP_IPPROTO_IPIP:
		{
			uint8_t ipVersion = *payload >> 4;
			switch (ipVersion)
			{
			case 4:
			{
				tryConstructNextLayerWithFallback<IPv4Layer, PayloadLayer>(payload, payloadLen);
				break;
			}
			case 6:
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
			break;
		}
		case PACKETPP_IPPROTO_GRE:
		{
			ProtocolType greVer = GreLayer::getGREVersion(payload, payloadLen);

			switch (greVer)
			{
			case GREv0:
			{
				tryConstructNextLayerWithFallback<GREv0Layer, PayloadLayer>(payload, payloadLen);
				break;
			}
			case GREv1:
			{
				tryConstructNextLayerWithFallback<GREv1Layer, PayloadLayer>(payload, payloadLen);
				break;
			}
			default:
				constructNextLayer<PayloadLayer>(payload, payloadLen);
				break;
			}
			break;
		}
		case PACKETPP_IPPROTO_AH:
		{
			tryConstructNextLayerWithFallback<AuthenticationHeaderLayer, PayloadLayer>(payload, payloadLen);
			break;
		}
		case PACKETPP_IPPROTO_ESP:
		{
			tryConstructNextLayerWithFallback<ESPLayer, PayloadLayer>(payload, payloadLen);
			break;
		}
		case PACKETPP_IPPROTO_ICMPV6:
		{
			constructNextLayerFromFactory(IcmpV6Layer::parseIcmpV6Layer, payload, payloadLen);
			break;
		}
		case PACKETPP_IPPROTO_VRRP:
		{
			auto vrrpVer = VrrpLayer::getVersionFromData(payload, payloadLen);

			if (vrrpVer == VRRPv3)
			{
				constructNextLayer<VrrpV3Layer>(payload, payloadLen, IPAddress::IPv6AddressType);
			}
			else
			{
				constructNextLayer<PayloadLayer>(payload, payloadLen);
			}
			break;
		}
		default:
		{
			constructNextLayer<PayloadLayer>(payload, payloadLen);
			break;
		}
		}
	}

	void IPv6Layer::computeCalculateFields()
	{
		ip6_hdr* ipHdr = getIPv6Header();
		ipHdr->payloadLength = htobe16(m_DataLen - sizeof(ip6_hdr));
		ipHdr->ipVersion = (6 & 0x0f);

		if (m_NextLayer != nullptr)
		{
			uint8_t nextHeader = 0;
			switch (m_NextLayer->getProtocol())
			{
			case TCP:
				nextHeader = PACKETPP_IPPROTO_TCP;
				break;
			case UDP:
				nextHeader = PACKETPP_IPPROTO_UDP;
				break;
			case ICMP:
				nextHeader = PACKETPP_IPPROTO_ICMP;
				break;
			case ICMPv6:
				nextHeader = PACKETPP_IPPROTO_ICMPV6;
				break;
			case GREv0:
			case GREv1:
				nextHeader = PACKETPP_IPPROTO_GRE;
				break;
			case VRRPv3:
				nextHeader = PACKETPP_IPPROTO_VRRP;
				break;
			default:
				break;
			}

			if (nextHeader != 0)
			{
				if (m_LastExtension != nullptr)
					m_LastExtension->getBaseHeader()->nextHeader = nextHeader;
				else
					ipHdr->nextHeader = nextHeader;
			}
		}
	}

	std::string IPv6Layer::toString() const
	{
		std::string result =
		    "IPv6 Layer, Src: " + getSrcIPv6Address().toString() + ", Dst: " + getDstIPv6Address().toString();
		if (m_ExtensionsLen > 0)
		{
			result += ", Options=[";
			for (auto const* curExt = m_FirstExtension; curExt != nullptr; curExt = curExt->getNextHeader())
			{
				result += curExt->getExtensionTypeAsString();
				result += ",";
			}

			// replace the last ','
			result[result.size() - 1] = ']';
		}

		return result;
	}

	const FieldDescriptor IPv6Layer::SerializedFields::SrcIp{ Layer::SerializedFields::MaxID + 1, "srcIP" };
	const FieldDescriptor IPv6Layer::SerializedFields::DstIp{ Layer::SerializedFields::MaxID + 2, "dstIP" };
	const FieldDescriptor IPv6Layer::SerializedFields::PayloadLength{ Layer::SerializedFields::MaxID + 3,
		                                                              "payloadLength" };
	const FieldDescriptor IPv6Layer::SerializedFields::IsFragment{ Layer::SerializedFields::MaxID + 4, "isFragment" };
	const FieldDescriptor IPv6Layer::SerializedFields::NextHeader{ Layer::SerializedFields::MaxID + 5, "nextHeader" };
	const FieldDescriptor IPv6Layer::SerializedFields::Extensions{ Layer::SerializedFields::MaxID + 6, "extensions" };
	const IPv6Layer::SerializedFields::IPv6ExtensionObject ExtensionObject{ 0, "extension" };
	const FieldDescriptor IPv6Layer::SerializedFields::IPv6ExtensionObject::Name{ 0, "name" };
	const FieldDescriptor IPv6Layer::SerializedFields::IPv6ExtensionObject::Type{ 1, "type" };

	void IPv6Layer::serializeLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::SrcIp, getSrcIPAddress().toString());
		serializer.writeField(SerializedFields::DstIp, getDstIPAddress().toString());
		auto header = getIPv6Header();
		serializer.writeField(SerializedFields::PayloadLength, netToHost16(header->payloadLength));
		serializer.writeField(SerializedFields::IsFragment, isFragment());
		serializer.writeField(SerializedFields::NextHeader, header->nextHeader);
		auto extensions = serializer.writeArray(SerializedFields::Extensions);
		for (auto extension = m_FirstExtension; extension != nullptr; extension = extension->getNextHeader())
		{
			auto extensionObject = extensions.writeObject(ExtensionObject);
			extensionObject.writeField(SerializedFields::IPv6ExtensionObject::Name,
			                           extension->getExtensionTypeAsString());
			extensionObject.writeField(SerializedFields::IPv6ExtensionObject::Type,
			                           static_cast<uint8_t>(extension->getExtensionType()));
		}
	}
}  // namespace pcpp
