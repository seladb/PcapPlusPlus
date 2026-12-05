#define LOG_MODULE PacketLogModuleUdpLayer

#include "EndianPortable.h"
#include "SystemUtils.h"
#include "UdpLayer.h"
#include "PayloadLayer.h"
#include "IPv4Layer.h"
#include "IPv6Layer.h"
#include "DnsLayer.h"
#include "DhcpLayer.h"
#include "DhcpV6Layer.h"
#include "DoIpLayer.h"
#include "VxlanLayer.h"
#include "GeneveLayer.h"
#include "SipLayer.h"
#include "RadiusLayer.h"
#include "GtpLayer.h"
#include "GvcpLayer.h"
#include "NtpLayer.h"
#include "SomeIpLayer.h"
#include "WakeOnLanLayer.h"
#include "WireGuardLayer.h"
#include "PacketUtils.h"
#include "Logger.h"
#include "QuicLayer.h"

#include <sstream>

namespace pcpp
{

	UdpLayer::UdpLayer(uint16_t portSrc, uint16_t portDst)
	{
		allocData(sizeof(udphdr));

		udphdr* udpHdr = reinterpret_cast<udphdr*>(m_Data);
		udpHdr->portDst = htobe16(portDst);
		udpHdr->portSrc = htobe16(portSrc);
		m_Protocol = UDP;
	}

	uint16_t UdpLayer::getSrcPort() const
	{
		return be16toh(getUdpHeader()->portSrc);
	}

	uint16_t UdpLayer::getDstPort() const
	{
		return be16toh(getUdpHeader()->portDst);
	}

	uint16_t UdpLayer::calculateChecksum(bool writeResultToPacket)
	{
		udphdr* udpHdr = reinterpret_cast<udphdr*>(m_Data);
		uint16_t checksumRes = 0;
		uint16_t currChecksumValue = udpHdr->headerChecksum;

		if (m_PrevLayer != nullptr)
		{
			udpHdr->headerChecksum = 0;
			PCPP_LOG_DEBUG("UDP data len = " << m_DataLen);

			if (m_PrevLayer->getProtocol() == IPv4)
			{
				IPv4Address srcIP = static_cast<IPv4Layer*>(m_PrevLayer)->getSrcIPv4Address();
				IPv4Address dstIP = static_cast<IPv4Layer*>(m_PrevLayer)->getDstIPv4Address();

				checksumRes = pcpp::computePseudoHdrChecksum(reinterpret_cast<const uint8_t*>(udpHdr), getDataLen(),
				                                             PACKETPP_IPPROTO_UDP, srcIP, dstIP);

				PCPP_LOG_DEBUG("calculated IPv4 UDP checksum = 0x" << std::uppercase << std::hex << checksumRes);
			}
			else if (m_PrevLayer->getProtocol() == IPv6)
			{
				IPv6Address srcIP = static_cast<IPv6Layer*>(m_PrevLayer)->getSrcIPv6Address();
				IPv6Address dstIP = static_cast<IPv6Layer*>(m_PrevLayer)->getDstIPv6Address();

				checksumRes = computePseudoHdrChecksum(reinterpret_cast<const uint8_t*>(udpHdr), getDataLen(),
				                                       PACKETPP_IPPROTO_UDP, srcIP, dstIP);

				PCPP_LOG_DEBUG("calculated IPv6 UDP checksum = 0xX" << std::uppercase << std::hex << checksumRes);
			}
		}

		if (checksumRes == 0)
			checksumRes = 0xffff;

		if (writeResultToPacket)
			udpHdr->headerChecksum = htobe16(checksumRes);
		else
			udpHdr->headerChecksum = currChecksumValue;

		return checksumRes;
	}

	void UdpLayer::parseNextLayer()
	{
		LayerParseContext context;
		parseNextLayer(context);
	}

	void UdpLayer::parseNextLayer(LayerParseContext& context)
	{
		if (m_DataLen <= sizeof(udphdr))
			return;

		uint16_t portDst = getDstPort();
		uint16_t portSrc = getSrcPort();

		uint8_t* udpData = m_Data + sizeof(udphdr);
		size_t udpDataLen = m_DataLen - sizeof(udphdr);

		if (DhcpLayer::isDhcpPorts(portSrc, portDst))
		{
			tryConstructNextLayerWithFallback<DhcpLayer, PayloadLayer>(context, udpData, udpDataLen);
		}
		else if (VxlanLayer::isVxlanPort(portDst))
		{
			tryConstructNextLayerWithFallback<VxlanLayer, PayloadLayer>(context, udpData, udpDataLen);
		}
		else if (GeneveLayer::isGenevePort(portDst))
		{
			tryConstructNextLayerWithFallback<GeneveLayer, PayloadLayer>(context, udpData, udpDataLen);
		}
		else if (DnsLayer::isDataValid(udpData, udpDataLen) &&
		         (DnsLayer::isDnsPort(portDst) || DnsLayer::isDnsPort(portSrc)))
		{
			constructNextLayer<DnsLayer>(context, udpData, udpDataLen);
		}
		else if (QuicV1Layer::isQuicPort(portDst) || QuicV1Layer::isQuicPort(portSrc))
		{
			tryConstructNextLayerFromFactoryWithFallback<PayloadLayer>(context, QuicV1Layer::parseQuicLayer, udpData,
			                                                           udpDataLen);
		}
		else if (SipLayer::isSipPort(portDst) || SipLayer::isSipPort(portSrc))
		{
			// Resolves the overload of parseSipLayer, without static_casting a function pointer.
			auto* (*fac)(uint8_t*, size_t, Layer*, Packet*, uint16_t, uint16_t) = SipLayer::parseSipLayer;
			tryConstructNextLayerFromFactoryWithFallback<PayloadLayer>(context, fac, udpData, udpDataLen, portSrc,
			                                                           portDst);
		}
		else if ((RadiusLayer::isRadiusPort(portDst) || RadiusLayer::isRadiusPort(portSrc)) &&
		         RadiusLayer::isDataValid(udpData, udpDataLen))
		{
			constructNextLayer<RadiusLayer>(context, udpData, udpDataLen);
		}
		else if ((GtpV1Layer::isGTPv1Port(portDst) || GtpV1Layer::isGTPv1Port(portSrc)) &&
		         GtpV1Layer::isGTPv1(udpData, udpDataLen))
		{
			constructNextLayer<GtpV1Layer>(context, udpData, udpDataLen);
		}
		else if ((GtpV2Layer::isGTPv2Port(portDst) || GtpV2Layer::isGTPv2Port(portSrc)) &&
		         GtpV2Layer::isDataValid(udpData, udpDataLen))
		{
			constructNextLayer<GtpV2Layer>(context, udpData, udpDataLen);
		}
		else if (DhcpV6LayerBase::isDhcpV6Port(portSrc) || DhcpV6LayerBase::isDhcpV6Port(portDst))
		{
			if (!tryConstructNextLayer<DhcpV6RelayLayer>(context, udpData, udpDataLen))
			{
				tryConstructNextLayer<DhcpV6Layer>(context, udpData, udpDataLen);
			}
		}
		else if ((NtpLayer::isNTPPort(portSrc) || NtpLayer::isNTPPort(portDst)) &&
		         NtpLayer::isDataValid(udpData, udpDataLen))
		{
			constructNextLayer<NtpLayer>(context, udpData, udpDataLen);
		}
		else if ((DoIpLayer::isDoIpPort(portSrc) || DoIpLayer::isDoIpPort(portDst)) &&
		         (DoIpLayer::isDataValid(udpData, udpDataLen)))
		{
			tryConstructNextLayerFromFactoryWithFallback<PayloadLayer>(context, DoIpLayer::parseDoIpLayer, udpData,
			                                                           udpDataLen);
		}
		else if (SomeIpLayer::isSomeIpPort(portSrc) || SomeIpLayer::isSomeIpPort(portDst))
		{
			constructNextLayerFromFactory(context, SomeIpLayer::parseSomeIpLayer, udpData, udpDataLen);
		}
		else if ((WakeOnLanLayer::isWakeOnLanPort(portDst) && WakeOnLanLayer::isDataValid(udpData, udpDataLen)))
		{
			constructNextLayer<WakeOnLanLayer>(context, udpData, udpDataLen);
		}
		else if ((WireGuardLayer::isWireGuardPorts(portDst, portSrc) &&
		          WireGuardLayer::isDataValid(udpData, udpDataLen)))
		{
			tryConstructNextLayerFromFactoryWithFallback<PayloadLayer>(context, WireGuardLayer::parseWireGuardLayer,
			                                                           udpData, udpDataLen);
		}
		else if (GvcpLayer::isGvcpPort(portDst) || GvcpLayer::isGvcpPort(portSrc))
		{
			tryConstructNextLayerFromFactoryWithFallback<PayloadLayer>(context, GvcpLayer::parseGvcpLayer, udpData,
			                                                           udpDataLen);
		}

		// If a valid layer was found, return immediately
		if (hasNextLayer())
		{
			return;
		}

		// Here, heuristics for all protocols should be invoked to determine the correct layer
		{
			// Resolves the overload of parseSipLayer, without static_casting a function pointer.
			auto* (*fac)(uint8_t*, size_t, Layer*, Packet*) = SipLayer::parseSipLayer;
			tryConstructNextLayerFromFactoryWithFallback<PayloadLayer>(context, fac, udpData, udpDataLen);
		}

		// cppcheck-suppress knownConditionTrueFalse
		if (!hasNextLayer())
		{
			constructNextLayer<PayloadLayer>(context, udpData, udpDataLen);
		}
	}

	void UdpLayer::computeCalculateFields()
	{
		udphdr* udpHdr = reinterpret_cast<udphdr*>(m_Data);
		udpHdr->length = htobe16(m_DataLen);
		calculateChecksum(true);
	}

	std::string UdpLayer::toString() const
	{
		std::ostringstream srcPortStream;
		srcPortStream << getSrcPort();
		std::ostringstream dstPortStream;
		dstPortStream << getDstPort();

		return "UDP Layer, Src port: " + srcPortStream.str() + ", Dst port: " + dstPortStream.str();
	}

	const FieldDescriptor UdpLayer::SerializedFields::SrcPort{ Layer::SerializedFields::MaxID + 1, "srcPort" };
	const FieldDescriptor UdpLayer::SerializedFields::DstPort{ Layer::SerializedFields::MaxID + 2, "dstPort" };
	const FieldDescriptor UdpLayer::SerializedFields::Checksum{ Layer::SerializedFields::MaxID + 3, "checksum" };

	void UdpLayer::serializeLayer(ObjectScope& serializer) const
	{
		auto* header = getUdpHeader();
		serializer.writeField(SerializedFields::SrcPort, netToHost16(header->portSrc));
		serializer.writeField(SerializedFields::DstPort, netToHost16(header->portDst));
		serializer.writeHexField(SerializedFields::Checksum, netToHost16(header->headerChecksum));
	}

}  // namespace pcpp
