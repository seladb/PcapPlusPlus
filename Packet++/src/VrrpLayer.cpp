#define LOG_MODULE PacketLogModuleVrrpLayer

#include "SystemUtils.h"
#include "PacketUtils.h"
#include "Logger.h"
#include "EndianPortable.h"
#include "IPv4Layer.h"
#include "PayloadLayer.h"
#include "UnalignedAccess.h"
#include "VrrpLayer.h"
#include <algorithm>

namespace pcpp
{

	constexpr uint8_t VrrpPriorityStop = 0;       ///< priority to stop
	constexpr uint8_t VrrpPriorityDefault = 100;  ///< default priority
	constexpr uint8_t VrrpPriorityOwner = 255;    ///< priority of the IP owner

	constexpr uint8_t VrrpPacketFixedLength = 8;
	constexpr uint8_t VrrpPacketMaxIpAddressCount = 255;

	constexpr uint8_t VrrpVersion2 = 2;
	constexpr uint8_t VrrpVersion3 = 3;

	// -------- Class VrrpLayer -----------------

	VrrpLayer::VrrpLayer(ProtocolType subProtocol, uint8_t virtualRouterId, uint8_t priority)
	{
		allocData(VrrpPacketFixedLength);
		m_Protocol = subProtocol;
		m_AddressType = IPAddress::IPv4AddressType;
		auto vrrpHeader = getVrrpHeader();
		if (subProtocol == VRRPv2)
		{
			vrrpHeader->version = VrrpVersion2;
		}
		else if (subProtocol == VRRPv3)
		{
			vrrpHeader->version = VrrpVersion3;
		}
		vrrpHeader->type = static_cast<uint8_t>(VrrpType::VrrpType_Advertisement);
		setVirtualRouterID(virtualRouterId);
		setPriority(priority);
	}

	ProtocolType VrrpLayer::getVersionFromData(uint8_t* data, size_t dataLen)
	{
		if (!data || dataLen <= VrrpPacketFixedLength)
		{
			return UnknownProtocol;
		}

		auto* vrrpPacketCommon = (vrrp_header*)data;
		uint8_t version = vrrpPacketCommon->version;
		switch (version)
		{
		case VrrpVersion2:
			return VRRPv2;
		case VrrpVersion3:
			return VRRPv3;
		default:
			return UnknownProtocol;
		}
	}

	void VrrpLayer::computeCalculateFields()
	{
		// calculate and fill the checksum to packet
		calculateAndSetChecksum();
	}

	uint8_t VrrpLayer::getIPAddressLen() const
	{
		if (getAddressType() == IPAddress::IPv4AddressType)
		{
			return 4;
		}

		return 16;
	}

	bool VrrpLayer::isChecksumCorrect() const
	{
		auto vrrpHeader = getVrrpHeader();
		if (vrrpHeader == nullptr)
		{
			return false;
		}

		return (calculateChecksum() == be16toh(vrrpHeader->checksum));
	}

	VrrpLayer::VrrpPriority VrrpLayer::getPriorityAsEnum() const
	{
		switch (getVrrpHeader()->priority)
		{
		case VrrpPriorityDefault:
			return VrrpLayer::VrrpPriority::Default;

		case VrrpPriorityStop:
			return VrrpLayer::VrrpPriority::Stop;

		case VrrpPriorityOwner:
			return VrrpLayer::VrrpPriority::Owner;

		default:
			return VrrpLayer::VrrpPriority::Other;
		}
	}

	std::string VrrpLayer::toString() const
	{
		return "VRRP v" + std::to_string(getVersion()) +
		       " Layer, virtual router ID: " + std::to_string(getVirtualRouterID()) +
		       ", IP address count: " + std::to_string(getIPAddressesCount());
	}

	uint8_t VrrpLayer::getVersion() const
	{
		return getVrrpHeader()->version;
	}

	VrrpLayer::VrrpType VrrpLayer::getType() const
	{
		if (getVrrpHeader()->type == VrrpType_Advertisement)
		{
			return VrrpType_Advertisement;
		}

		return VrrpType_Unknown;
	}

	uint8_t VrrpLayer::getVirtualRouterID() const
	{
		return getVrrpHeader()->vrId;
	}

	void VrrpLayer::setVirtualRouterID(uint8_t virtualRouterID)
	{
		getVrrpHeader()->vrId = virtualRouterID;
	}

	uint8_t VrrpLayer::getPriority() const
	{
		return getVrrpHeader()->priority;
	}

	void VrrpLayer::setPriority(uint8_t priority)
	{
		getVrrpHeader()->priority = priority;
	}

	uint16_t VrrpLayer::getChecksum() const
	{
		return be16toh(getVrrpHeader()->checksum);
	}

	void VrrpLayer::calculateAndSetChecksum()
	{
		getVrrpHeader()->checksum = htobe16(calculateChecksum());
	}

	uint8_t VrrpLayer::getIPAddressesCount() const
	{
		return getVrrpHeader()->ipAddrCount;
	}

	std::vector<IPAddress> VrrpLayer::getIPAddresses() const
	{
		std::vector<IPAddress> ipAddressesVec;
		auto ipAddressesPtr = getFirstIPAddressPtr();
		while (ipAddressesPtr != nullptr)
		{
			IPAddress ipAddress = getIPAddressFromData(ipAddressesPtr);
			ipAddressesVec.push_back(ipAddress);
			ipAddressesPtr = getNextIPAddressPtr(ipAddressesPtr);
		}

		return ipAddressesVec;
	}

	uint8_t* VrrpLayer::getFirstIPAddressPtr() const
	{
		size_t ipAddressLen = getIPAddressLen();

		// check if there are virtual IP address at all
		if (getHeaderLen() <= VrrpPacketFixedLength + ipAddressLen)
		{
			return nullptr;
		}

		return (m_Data + VrrpPacketFixedLength);
	}

	uint8_t* VrrpLayer::getNextIPAddressPtr(const uint8_t* ipAddressPtr) const
	{
		if (ipAddressPtr == nullptr)
		{
			return nullptr;
		}

		size_t ipAddressLen = getIPAddressLen();
		size_t nextOffset = static_cast<size_t>(ipAddressPtr - m_Data) + ipAddressLen;

		// The next virtual IP address must fit entirely inside the layer. Checking only that the current
		// address ends inside it leaves a trailing partial address reachable, which the caller then reads
		// in full and runs past the end of the buffer.
		if (nextOffset + ipAddressLen > getHeaderLen())
		{
			return nullptr;
		}

		return (m_Data + nextOffset);
	}

	bool VrrpLayer::addIPAddressesAt(const std::vector<IPAddress>& ipAddresses, int offset)
	{
		if (offset > (int)getHeaderLen())
		{
			PCPP_LOG_ERROR("Cannot add virtual IP address offset(" << offset << ") is out of layer bounds");
			return false;
		}

		if (std::any_of(ipAddresses.begin(), ipAddresses.end(),
		                [this](const IPAddress& a) { return !isIPAddressValid(a); }))
		{
			PCPP_LOG_ERROR("Cannot add virtual IP address, for IP address is invalid.");
			return false;
		}

		if (getIPAddressesCount() + ipAddresses.size() > VrrpPacketMaxIpAddressCount)
		{
			PCPP_LOG_ERROR("Cannot add virtual IP address, for virtual IP address has already exceed maximum.");
			return false;
		}

		size_t ipAddrLen = getIPAddressLen();
		size_t ipAddressesLen = ipAddrLen * ipAddresses.size();
		if (ipAddressesLen == 0)
		{
			return true;
		}

		if (!extendLayer(offset, ipAddressesLen))
		{
			PCPP_LOG_ERROR("Cannot add virtual IP address, cannot extend layer");
			return false;
		}

		size_t ipAddrOffset = 0;
		uint8_t* newIpAddresses = getData() + offset;
		for (auto const& ipAddress : ipAddresses)
		{
			copyIPAddressToData(newIpAddresses + ipAddrOffset, ipAddress);
			ipAddrOffset += ipAddrLen;
		}

		getVrrpHeader()->ipAddrCount = getIPAddressesCount() + ipAddresses.size();

		return true;
	}

	bool VrrpLayer::addIPAddresses(const std::vector<IPAddress>& ipAddresses)
	{
		return addIPAddressesAt(ipAddresses, (int)getHeaderLen());
	}

	bool VrrpLayer::addIPAddress(const IPAddress& ipAddress)
	{
		std::vector<IPAddress> ipAddresses;
		ipAddresses.push_back(ipAddress);

		return addIPAddressesAt(ipAddresses, (int)getHeaderLen());
	}

	bool VrrpLayer::removeIPAddressAtIndex(int index)
	{
		int ipAddressCount = (int)getIPAddressesCount();

		if (index < 0 || index >= ipAddressCount)
		{
			PCPP_LOG_ERROR("Cannot remove virtual IP address, index " << index << " is out of bounds");
			return false;
		}

		size_t ipAddressLen = getIPAddressLen();

		size_t offset = VrrpPacketFixedLength;
		auto curIpAddressPtr = getFirstIPAddressPtr();
		for (int i = 0; i < index; i++)
		{
			if (curIpAddressPtr == nullptr)
			{
				PCPP_LOG_ERROR("Cannot remove virtual IP address at index "
				               << index << ", cannot find virtual IP address at index " << i);
				return false;
			}

			offset += ipAddressLen;
			curIpAddressPtr = getNextIPAddressPtr(curIpAddressPtr);
		}

		if (!shortenLayer((int)offset, ipAddressLen))
		{
			PCPP_LOG_ERROR("Cannot remove virtual IP address at index " << index << ", cannot shorted layer");
			return false;
		}

		getVrrpHeader()->ipAddrCount = ipAddressCount - 1;

		return true;
	}

	bool VrrpLayer::removeAllIPAddresses()
	{
		size_t offset = VrrpPacketFixedLength;
		size_t packetLen = getHeaderLen();
		if (packetLen <= offset)
		{
			return false;
		}

		if (!shortenLayer((int)offset, packetLen - offset))
		{
			PCPP_LOG_ERROR("Cannot remove all virtual IP address(es), cannot shorted layer");
			return false;
		}

		getVrrpHeader()->ipAddrCount = 0;

		return true;
	}

	void VrrpLayer::copyIPAddressToData(uint8_t* data, const IPAddress& ipAddress) const
	{
		size_t ipAddressLen = getIPAddressLen();

		if (ipAddress.isIPv4())
		{
			memcpy(data, ipAddress.getIPv4().toBytes(), ipAddressLen);
		}
		else if (ipAddress.isIPv6())
		{
			memcpy(data, ipAddress.getIPv6().toBytes(), ipAddressLen);
		}
	}

	IPAddress VrrpLayer::getIPAddressFromData(uint8_t* data) const
	{
		if (getAddressType() == IPAddress::IPv4AddressType)
		{
			uint32_t address = readUint<uint32_t, ByteOrder::Native>(data);
			return IPv4Address(address);
		}

		return IPv6Address(data);
	}

	bool VrrpLayer::isIPAddressValid(const IPAddress& ipAddress) const
	{
		if (ipAddress.isIPv6() && (getProtocol() != VRRPv3))
		{
			PCPP_LOG_ERROR("Only VRRPv3 support IPv6 virtual address");
			return false;
		}
		if (ipAddress.getType() != getAddressType())
		{
			PCPP_LOG_ERROR("IP address version is not equal to layer's");
			return false;
		}

		return true;
	}

	IPAddress::AddressType VrrpLayer::getAddressType() const
	{
		return m_AddressType;
	}

	void VrrpLayer::setAddressType(IPAddress::AddressType addressType)
	{
		m_AddressType = addressType;
	}

	constexpr const char* vrrpTypeToString(VrrpLayer::VrrpType type)
	{
		if (type == VrrpLayer::VrrpType_Advertisement)
		{
			return "Advertisement";
		}

		return "Unknown";
	}

	static constexpr const char* vrrpPriorityToString(VrrpLayer::VrrpPriority priority)
	{
		switch (priority)
		{
		case VrrpLayer::Default:
			return "Default";
		case VrrpLayer::Stop:
			return "Stop";
		case VrrpLayer::Owner:
			return "Owner";
		default:
			return "Other";
		}
	}

	const FieldDescriptor VrrpLayer::SerializedFields::Type{ Layer::SerializedFields::MaxID + 1, "type" };
	const FieldDescriptor VrrpLayer::SerializedFields::VirtualRouterID{ Layer::SerializedFields::MaxID + 2,
		                                                                "virtualRouterID" };
	const FieldDescriptor VrrpLayer::SerializedFields::Priority{ Layer::SerializedFields::MaxID + 3, "priority" };
	const FieldDescriptor VrrpLayer::SerializedFields::PriorityValue{ Layer::SerializedFields::MaxID + 4,
		                                                              "priorityValue" };
	const FieldDescriptor VrrpLayer::SerializedFields::Checksum{ Layer::SerializedFields::MaxID + 5, "checksum" };
	const FieldDescriptor VrrpLayer::SerializedFields::IPAddresses{ Layer::SerializedFields::MaxID + 6, "ipAddresses" };
	const FieldDescriptor VrrpLayer::SerializedFields::IPAddress{ 0, "ipAddress" };

	void VrrpLayer::serializeLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::Type, vrrpTypeToString(getType()));
		serializer.writeField(SerializedFields::VirtualRouterID, getVirtualRouterID());
		serializer.writeField(SerializedFields::Priority, vrrpPriorityToString(getPriorityAsEnum()));
		serializer.writeField(SerializedFields::PriorityValue, getPriority());
		serializer.writeHexField(SerializedFields::Checksum, getChecksum());
		serializeVrrpLayer(serializer);
		{
			auto ipAddressArray = serializer.writeArray(SerializedFields::IPAddresses);
			auto ipAddresses = getIPAddresses();
			for (const auto ipAddress : ipAddresses)
			{
				ipAddressArray.writeField(SerializedFields::IPAddress, ipAddress.toString());
			}
		}
	}

	// -------- Class Vrrpv2Layer -----------------

	VrrpV2Layer::VrrpV2Layer(uint8_t virtualRouterId, uint8_t priority, uint8_t advInt, uint8_t authType)
	    : VrrpLayer(VRRPv2, virtualRouterId, priority)
	{
		setAdvInt(advInt);
		setAuthType(authType);
	}

	VrrpV2Layer::VrrpAuthType VrrpV2Layer::getAuthTypeAsEnum() const
	{
		auto authType = getAuthType();
		if (authType > 3)
		{
			return VrrpAuthType::Other;
		}

		return static_cast<VrrpAuthType>(authType);
	}

	uint8_t VrrpV2Layer::getAdvInt() const
	{
		uint16_t authAdvInt = getVrrpHeader()->authTypeAdvInt;
		auto authAdvIntPtr = reinterpret_cast<vrrpv2_auth_adv*>(&authAdvInt);
		return authAdvIntPtr->advInt;
	}

	void VrrpV2Layer::setAdvInt(uint8_t advInt)
	{
		auto authAdvIntPtr = reinterpret_cast<vrrpv2_auth_adv*>(&getVrrpHeader()->authTypeAdvInt);
		authAdvIntPtr->advInt = advInt;
	}

	uint8_t VrrpV2Layer::getAuthType() const
	{
		uint16_t authAdvInt = getVrrpHeader()->authTypeAdvInt;
		auto* authAdvIntPtr = reinterpret_cast<vrrpv2_auth_adv*>(&authAdvInt);
		return authAdvIntPtr->authType;
	}

	void VrrpV2Layer::setAuthType(uint8_t authType)
	{
		auto authAdvIntPtr = reinterpret_cast<vrrpv2_auth_adv*>(&getVrrpHeader()->authTypeAdvInt);
		authAdvIntPtr->authType = authType;
	}

	uint16_t VrrpV2Layer::calculateChecksum() const
	{
		if ((getData() == nullptr) || (getDataLen() == 0))
		{
			return 0;
		}

		auto vrrpHeader = getVrrpHeader();
		ScalarBuffer<const uint16_t> buffer = {};
		buffer.buffer = reinterpret_cast<const uint16_t*>(vrrpHeader);
		buffer.len = getHeaderLen();

		uint16_t currChecksumValue = vrrpHeader->checksum;
		vrrpHeader->checksum = 0;
		uint16_t checksum = computeChecksum(&buffer, 1);
		vrrpHeader->checksum = currChecksumValue;

		return checksum;
	}

	static constexpr const char* authTypeToString(VrrpV2Layer::VrrpAuthType authType)
	{
		switch (authType)
		{
		case VrrpV2Layer::VrrpAuthType::NoAuthentication:
			return "NoAuthentication";
		case VrrpV2Layer::VrrpAuthType::SimpleTextPassword:
			return "SimpleTextPassword";
		case VrrpV2Layer::VrrpAuthType::IPAuthenticationHeader:
			return "IPAuthenticationHeader";
		case VrrpV2Layer::VrrpAuthType::MD5:
			return "MD5";
		default:
			return "Other";
		}
	}

	const FieldDescriptor VrrpV2Layer::SerializedFields::AdvInt{ VrrpLayer::SerializedFields::MaxID + 1, "advInt" };
	const FieldDescriptor VrrpV2Layer::SerializedFields::AuthType{ VrrpLayer::SerializedFields::MaxID + 2, "authType" };

	void VrrpV2Layer::serializeVrrpLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::AdvInt, getAdvInt());
		serializer.writeField(SerializedFields::AuthType, authTypeToString(getAuthTypeAsEnum()));
	}

	// -------- Class Vrrpv3Layer -----------------

	VrrpV3Layer::VrrpV3Layer(IPAddress::AddressType addressType, uint8_t virtualRouterId, uint8_t priority,
	                         uint16_t maxAdvInt)
	    : VrrpLayer(VRRPv3, virtualRouterId, priority)
	{
		setAddressType(addressType);
		setMaxAdvInt(maxAdvInt);
	}

	uint16_t VrrpV3Layer::getMaxAdvInt() const
	{
		uint16_t authAdvInt = getVrrpHeader()->authTypeAdvInt;
		auto rsvdAdv = reinterpret_cast<vrrpv3_rsvd_adv*>(&authAdvInt);
		return be16toh(rsvdAdv->maxAdvInt);
	}

	void VrrpV3Layer::setMaxAdvInt(uint16_t maxAdvInt)
	{
		if (maxAdvInt > 0xfff)
		{
			throw std::invalid_argument("maxAdvInt must not exceed 12 bits length");
		}
		auto rsvdAdv = reinterpret_cast<vrrpv3_rsvd_adv*>(&getVrrpHeader()->authTypeAdvInt);
		rsvdAdv->maxAdvInt = htobe16(maxAdvInt);
	}

	uint16_t VrrpV3Layer::calculateChecksum() const
	{
		auto* ipLayer = getAttachedPacket()->getLayerOfType<pcpp::IPLayer>();
		if (ipLayer == nullptr)
		{
			PCPP_LOG_ERROR("Calculate checksum failed, for can not get IPLayer" << "");
			return 0;
		}

		auto vrrpHeader = getVrrpHeader();
		uint16_t currChecksumValue = vrrpHeader->checksum;
		vrrpHeader->checksum = 0;

		pcpp::IPAddress srcIPAddr = ipLayer->getSrcIPAddress();
		pcpp::IPAddress dstIPAddr = ipLayer->getDstIPAddress();
		uint16_t checksum;
		if (getAddressType() == IPAddress::IPv4AddressType)
		{
			checksum = computePseudoHdrChecksum(reinterpret_cast<const uint8_t*>(vrrpHeader), getDataLen(),
			                                    PACKETPP_IPPROTO_VRRP, srcIPAddr.getIPv4(), dstIPAddr.getIPv4());
		}
		else
		{
			checksum = computePseudoHdrChecksum(reinterpret_cast<const uint8_t*>(vrrpHeader), getDataLen(),
			                                    PACKETPP_IPPROTO_VRRP, srcIPAddr.getIPv6(), dstIPAddr.getIPv6());
		}

		vrrpHeader->checksum = currChecksumValue;

		return checksum;
	}

	const FieldDescriptor VrrpV3Layer::SerializedFields::MaxAdvInt{ VrrpLayer::SerializedFields::MaxID + 1,
		                                                            "maxAdvInt" };

	void VrrpV3Layer::serializeVrrpLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::MaxAdvInt, getMaxAdvInt());
	}
}  // namespace pcpp
