#define LOG_MODULE PacketLogModuleIgmpLayer

#include "IgmpLayer.h"
#include "PacketUtils.h"
#include "Logger.h"
#include "EndianPortable.h"
#include "Serializers.h"
#include <algorithm>

namespace pcpp
{
	// -------- Class IgmpLayer -----------------

	IgmpLayer::IgmpLayer(IgmpType type, const IPv4Address& groupAddr, uint8_t maxResponseTime, ProtocolType igmpVer)
	{
		allocData(getHeaderSizeByVerAndType(igmpVer, type));
		m_Protocol = igmpVer;

		setType(type);
		setGroupAddress(groupAddr);

		getIgmpHeader()->maxResponseTime = maxResponseTime;
	}

	void IgmpLayer::setGroupAddress(const IPv4Address& groupAddr)
	{
		igmp_header* hdr = getIgmpHeader();
		hdr->groupAddress = groupAddr.toInt();
	}

	IgmpType IgmpLayer::getType() const
	{
		uint8_t type = getIgmpHeader()->type;
		if (type < (uint8_t)IgmpType_MembershipQuery ||
		    (type > (uint8_t)IgmpType_LeaveGroup && type < (uint8_t)IgmpType_MulticastTracerouteResponse) ||
		    (type > (uint8_t)IgmpType_MulticastTraceroute && type < (uint8_t)IgmpType_MembershipReportV3) ||
		    (type > (uint8_t)IgmpType_MembershipReportV3 && type < (uint8_t)IgmpType_MulticastRouterAdvertisement) ||
		    type > IgmpType_MulticastRouterTermination)
		{
			return IgmpType_Unknown;
		}

		return (IgmpType)type;
	}

	void IgmpLayer::setType(IgmpType type)
	{
		if (type == IgmpType_Unknown)
			return;

		igmp_header* hdr = getIgmpHeader();
		hdr->type = type;
	}

	ProtocolType IgmpLayer::getIGMPVerFromData(uint8_t* data, size_t dataLen, bool& isQuery)
	{
		isQuery = false;

		if (dataLen < 8 || data == nullptr)
			return UnknownProtocol;

		switch ((int)data[0])
		{
		case IgmpType_MembershipReportV2:
		case IgmpType_LeaveGroup:
			return IGMPv2;
		case IgmpType_MembershipReportV1:
			return IGMPv1;
		case IgmpType_MembershipReportV3:
			return IGMPv3;
		case IgmpType_MembershipQuery:
		{
			isQuery = true;

			if (dataLen >= sizeof(igmpv3_query_header))
				return IGMPv3;

			if (data[1] == 0)
				return IGMPv1;
			else
				return IGMPv2;
		}
		default:
			return UnknownProtocol;
		}
	}

	uint16_t IgmpLayer::calculateChecksum()
	{
		ScalarBuffer<const uint16_t> buffer;
		buffer.buffer = reinterpret_cast<const uint16_t*>(getIgmpHeader());
		buffer.len = getHeaderLen();
		return computeChecksum(&buffer, 1);
	}

	size_t IgmpLayer::getHeaderSizeByVerAndType(ProtocolType igmpVer, IgmpType igmpType) const
	{
		if (igmpVer == IGMPv1 || igmpVer == IGMPv2)
			return sizeof(igmp_header);

		if (igmpVer == IGMPv3)
		{
			if (igmpType == IgmpType_MembershipQuery)
				return sizeof(igmpv3_query_header);
			else if (igmpType == IgmpType_MembershipReportV3)
				return sizeof(igmpv3_report_header);
		}

		return 0;
	}

	std::string IgmpLayer::toString() const
	{
		std::string igmpVer = "";
		switch (getProtocol())
		{
		case IGMPv1:
			igmpVer = "1";
			break;
		case IGMPv2:
			igmpVer = "2";
			break;
		default:
			igmpVer = "3";
		}

		std::string msgType;

		switch (getType())
		{
		case IgmpType_MembershipQuery:
			msgType = "Membership Query";
			break;
		case IgmpType_MembershipReportV1:
			msgType = "Membership Report";
			break;
		case IgmpType_DVMRP:
			msgType = "DVMRP";
			break;
		case IgmpType_P1Mv1:
			msgType = "PIMv1";
			break;
		case IgmpType_CiscoTrace:
			msgType = "Cisco Trace";
			break;
		case IgmpType_MembershipReportV2:
			msgType = "Membership Report";
			break;
		case IgmpType_LeaveGroup:
			msgType = "Leave Group";
			break;
		case IgmpType_MulticastTracerouteResponse:
			msgType = "Multicast Traceroute Response";
			break;
		case IgmpType_MulticastTraceroute:
			msgType = "Multicast Traceroute";
			break;
		case IgmpType_MembershipReportV3:
			msgType = "Membership Report";
			break;
		case IgmpType_MulticastRouterAdvertisement:
			msgType = "Multicast Router Advertisement";
			break;
		case IgmpType_MulticastRouterSolicitation:
			msgType = "Multicast Router Solicitation";
			break;
		case IgmpType_MulticastRouterTermination:
			msgType = "Multicast Router Termination";
			break;
		default:
			msgType = "Unknown";
			break;
		}

		std::string result = "IGMPv" + igmpVer + " Layer, " + msgType + " message";
		return result;
	}

	// -------- Class IgmpV1Layer -----------------

	void IgmpV1Layer::computeCalculateFields()
	{
		igmp_header* hdr = getIgmpHeader();
		hdr->checksum = 0;
		hdr->checksum = htobe16(calculateChecksum());
		hdr->maxResponseTime = 0;
	}

	// -------- Class IgmpV2Layer -----------------

	void IgmpV2Layer::computeCalculateFields()
	{
		igmp_header* hdr = getIgmpHeader();
		hdr->checksum = 0;
		hdr->checksum = htobe16(calculateChecksum());
	}

	// -------- Class IgmpV3QueryLayer -----------------

	IgmpV3QueryLayer::IgmpV3QueryLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
	    : IgmpLayer(data, dataLen, prevLayer, packet, IGMPv3)
	{}

	IgmpV3QueryLayer::IgmpV3QueryLayer(const IPv4Address& multicastAddr, uint8_t maxResponseTime, uint8_t s_qrv)
	    : IgmpLayer(IgmpType_MembershipQuery, multicastAddr, maxResponseTime, IGMPv3)
	{
		getIgmpV3QueryHeader()->s_qrv = s_qrv;
	}

	uint16_t IgmpV3QueryLayer::getSourceAddressCount() const
	{
		return be16toh(getIgmpV3QueryHeader()->numOfSources);
	}

	IPv4Address IgmpV3QueryLayer::getSourceAddressAtIndex(int index) const
	{
		uint16_t numOfSources = getSourceAddressCount();
		if (index < 0 || index >= numOfSources)
			return IPv4Address();

		// verify numOfRecords is a reasonable number that points to data within the packet
		int ptrOffset = index * sizeof(uint32_t) + sizeof(igmpv3_query_header);
		if (ptrOffset + sizeof(uint32_t) > getDataLen())
			return IPv4Address();

		uint8_t* ptr = m_Data + ptrOffset;
		return IPv4Address(*reinterpret_cast<uint32_t*>(ptr));
	}

	size_t IgmpV3QueryLayer::getHeaderLen() const
	{
		uint16_t numOfSources = getSourceAddressCount();

		int headerLen = numOfSources * sizeof(uint32_t) + sizeof(igmpv3_query_header);

		// verify numOfRecords is a reasonable number that points to data within the packet
		if ((size_t)headerLen > getDataLen())
			return getDataLen();

		return (size_t)headerLen;
	}

	void IgmpV3QueryLayer::computeCalculateFields()
	{
		igmpv3_query_header* hdr = getIgmpV3QueryHeader();
		hdr->checksum = 0;
		hdr->checksum = htobe16(calculateChecksum());
	}

	bool IgmpV3QueryLayer::addSourceAddress(const IPv4Address& addr)
	{
		return addSourceAddressAtIndex(addr, getSourceAddressCount());
	}

	bool IgmpV3QueryLayer::addSourceAddressAtIndex(const IPv4Address& addr, int index)
	{
		uint16_t sourceAddrCount = getSourceAddressCount();

		if (index < 0 || index > static_cast<int>(sourceAddrCount))
		{
			PCPP_LOG_ERROR("Cannot add source address at index " << index << ", index is out of bounds");
			return false;
		}

		size_t offset = sizeof(igmpv3_query_header) + index * sizeof(uint32_t);
		if (offset > getHeaderLen())
		{
			PCPP_LOG_ERROR("Cannot add source address at index " << index << ", index is out of packet bounds");
			return false;
		}

		if (!extendLayer(offset, sizeof(uint32_t)))
		{
			PCPP_LOG_ERROR("Cannot add source address at index " << index << ", didn't manage to extend layer");
			return false;
		}

		memcpy(m_Data + offset, addr.toBytes(), sizeof(uint32_t));

		getIgmpV3QueryHeader()->numOfSources = htobe16(sourceAddrCount + 1);

		return true;
	}

	bool IgmpV3QueryLayer::removeSourceAddressAtIndex(int index)
	{
		uint16_t sourceAddrCount = getSourceAddressCount();

		if (index < 0 || index > static_cast<int>(sourceAddrCount) - 1)
		{
			PCPP_LOG_ERROR("Cannot remove source address at index " << index << ", index is out of bounds");
			return false;
		}

		size_t offset = sizeof(igmpv3_query_header) + index * sizeof(uint32_t);
		if (offset >= getHeaderLen())
		{
			PCPP_LOG_ERROR("Cannot remove source address at index " << index << ", index is out of packet bounds");
			return false;
		}

		if (!shortenLayer(offset, sizeof(uint32_t)))
		{
			PCPP_LOG_ERROR("Cannot remove source address at index " << index << ", didn't manage to shorten layer");
			return false;
		}

		getIgmpV3QueryHeader()->numOfSources = htobe16(sourceAddrCount - 1);

		return true;
	}

	bool IgmpV3QueryLayer::removeAllSourceAddresses()
	{
		size_t offset = sizeof(igmpv3_query_header);
		size_t numOfBytesToShorted = getHeaderLen() - offset;

		if (!shortenLayer(offset, numOfBytesToShorted))
		{
			PCPP_LOG_ERROR("Cannot remove all source addresses, didn't manage to shorten layer");
			return false;
		}

		getIgmpV3QueryHeader()->numOfSources = 0;

		return true;
	}

	// -------- Class IgmpV3ReportLayer -----------------

	uint16_t IgmpV3ReportLayer::getGroupRecordCount() const
	{
		return be16toh(getReportHeader()->numOfGroupRecords);
	}

	igmpv3_group_record* IgmpV3ReportLayer::getFirstGroupRecord() const
	{
		// a group record is only usable if its fixed part fits inside the layer, otherwise reading
		// the record type, the source count or the multicast address runs past the end of the data
		if (getHeaderLen() < sizeof(igmpv3_report_header) + sizeof(igmpv3_group_record))
			return nullptr;

		uint8_t* curGroupPtr = m_Data + sizeof(igmpv3_report_header);
		auto* groupRecord = reinterpret_cast<igmpv3_group_record*>(curGroupPtr);

		// the source addresses the record declares must be inside the layer as well, otherwise
		// getSourceAddressAtIndex() reads them from past the end of the data
		if (sizeof(igmpv3_report_header) + groupRecord->getRecordLen() > getHeaderLen())
			return nullptr;

		return groupRecord;
	}

	igmpv3_group_record* IgmpV3ReportLayer::getNextGroupRecord(igmpv3_group_record* groupRecord) const
	{
		if (groupRecord == nullptr)
			return nullptr;

		size_t recordOffset = static_cast<size_t>(reinterpret_cast<uint8_t*>(groupRecord) - m_Data);
		size_t nextOffset = recordOffset + groupRecord->getRecordLen();

		// checking only that the next record starts inside the layer leaves a trailing partial
		// record reachable, which the caller then reads in full
		if (nextOffset + sizeof(igmpv3_group_record) > getHeaderLen())
		{
			return nullptr;
		}

		auto* nextGroupRecord = reinterpret_cast<igmpv3_group_record*>(m_Data + nextOffset);

		// the same holds for the source addresses the next record declares
		if (nextOffset + nextGroupRecord->getRecordLen() > getHeaderLen())
		{
			return nullptr;
		}

		return nextGroupRecord;
	}

	void IgmpV3ReportLayer::computeCalculateFields()
	{
		igmpv3_report_header* hdr = getReportHeader();
		hdr->checksum = 0;
		hdr->checksum = htobe16(calculateChecksum());
	}

	igmpv3_group_record* IgmpV3ReportLayer::addGroupRecordAt(uint8_t recordType, const IPv4Address& multicastAddress,
	                                                         const std::vector<IPv4Address>& sourceAddresses,
	                                                         int offset)
	{
		if (offset > static_cast<int>(getHeaderLen()))
		{
			PCPP_LOG_ERROR("Cannot add group record, offset is out of layer bounds");
			return nullptr;
		}

		size_t groupRecordSize = sizeof(igmpv3_group_record) + sizeof(uint32_t) * sourceAddresses.size();

		if (!extendLayer(offset, groupRecordSize))
		{
			PCPP_LOG_ERROR("Cannot add group record, cannot extend layer");
			return nullptr;
		}

		uint8_t* groupRecordBuffer = new uint8_t[groupRecordSize];
		memset(groupRecordBuffer, 0, groupRecordSize);
		igmpv3_group_record* newGroupRecord = reinterpret_cast<igmpv3_group_record*>(groupRecordBuffer);
		newGroupRecord->multicastAddress = multicastAddress.toInt();
		newGroupRecord->recordType = recordType;
		newGroupRecord->auxDataLen = 0;
		newGroupRecord->numOfSources = htobe16(sourceAddresses.size());

		int srcAddrOffset = 0;
		for (const auto& address : sourceAddresses)
		{
			memcpy(newGroupRecord->sourceAddresses + srcAddrOffset, address.toBytes(), sizeof(uint32_t));
			srcAddrOffset += sizeof(uint32_t);
		}

		memcpy(m_Data + offset, groupRecordBuffer, groupRecordSize);

		delete[] groupRecordBuffer;

		getReportHeader()->numOfGroupRecords = htobe16(getGroupRecordCount() + 1);

		return reinterpret_cast<igmpv3_group_record*>(m_Data + offset);
	}

	igmpv3_group_record* IgmpV3ReportLayer::addGroupRecord(uint8_t recordType, const IPv4Address& multicastAddress,
	                                                       const std::vector<IPv4Address>& sourceAddresses)
	{
		return addGroupRecordAt(recordType, multicastAddress, sourceAddresses, static_cast<int>(getHeaderLen()));
	}

	igmpv3_group_record* IgmpV3ReportLayer::addGroupRecordAtIndex(uint8_t recordType,
	                                                              const IPv4Address& multicastAddress,
	                                                              const std::vector<IPv4Address>& sourceAddresses,
	                                                              int index)
	{
		int groupCnt = (int)getGroupRecordCount();

		if (index < 0 || index > groupCnt)
		{
			PCPP_LOG_ERROR("Cannot add group record, index " << index << " out of bounds");
			return nullptr;
		}

		size_t offset = sizeof(igmpv3_report_header);

		igmpv3_group_record* curRecord = getFirstGroupRecord();
		for (int i = 0; i < index; i++)
		{
			if (curRecord == nullptr)
			{
				PCPP_LOG_ERROR("Cannot add group record, cannot find group record at index " << i);
				return nullptr;
			}

			offset += curRecord->getRecordLen();
			curRecord = getNextGroupRecord(curRecord);
		}

		return addGroupRecordAt(recordType, multicastAddress, sourceAddresses, (int)offset);
	}

	bool IgmpV3ReportLayer::removeGroupRecordAtIndex(int index)
	{
		int groupCnt = (int)getGroupRecordCount();

		if (index < 0 || index >= groupCnt)
		{
			PCPP_LOG_ERROR("Cannot remove group record, index " << index << " is out of bounds");
			return false;
		}

		size_t offset = sizeof(igmpv3_report_header);

		igmpv3_group_record* curRecord = getFirstGroupRecord();
		for (int i = 0; i < index; i++)
		{
			if (curRecord == nullptr)
			{
				PCPP_LOG_ERROR("Cannot remove group record at index " << index << ", cannot find group record at index "
				                                                      << i);
				return false;
			}

			offset += curRecord->getRecordLen();
			curRecord = getNextGroupRecord(curRecord);
		}

		if (!shortenLayer((int)offset, curRecord->getRecordLen()))
		{
			PCPP_LOG_ERROR("Cannot remove group record at index " << index << ", cannot shorted layer");
			return false;
		}

		getReportHeader()->numOfGroupRecords = htobe16(groupCnt - 1);

		return true;
	}

	bool IgmpV3ReportLayer::removeAllGroupRecords()
	{
		int offset = (int)sizeof(igmpv3_report_header);

		if (!shortenLayer(offset, getHeaderLen() - offset))
		{
			PCPP_LOG_ERROR("Cannot remove all group records, cannot shorted layer");
			return false;
		}

		getReportHeader()->numOfGroupRecords = 0;
		return true;
	}

	// -------- Struct igmpv3_group_record -----------------

	uint16_t igmpv3_group_record::getSourceAddressCount() const
	{
		return be16toh(numOfSources);
	}

	IPv4Address igmpv3_group_record::getSourceAddressAtIndex(int index) const
	{
		uint16_t numOfRecords = getSourceAddressCount();
		if (index < 0 || index >= numOfRecords)
			return IPv4Address();

		int offset = index * sizeof(uint32_t);
		const uint8_t* ptr = sourceAddresses + offset;
		return IPv4Address(*reinterpret_cast<const uint32_t*>(ptr));
	}

	size_t igmpv3_group_record::getRecordLen() const
	{
		uint16_t numOfRecords = getSourceAddressCount();

		int headerLen = numOfRecords * sizeof(uint32_t) + sizeof(igmpv3_group_record);
		return (size_t)headerLen;
	}

	static constexpr const char* igmpTypeToString(IgmpType type)
	{
		switch (type)
		{
		case IgmpType_MembershipQuery:
			return "MembershipQuery";
		case IgmpType_MembershipReportV1:
			return "MembershipReportV1";
		case IgmpType_DVMRP:
			return "DVMRP";
		case IgmpType_P1Mv1:
			return "P1Mv1";
		case IgmpType_CiscoTrace:
			return "CiscoTrace";
		case IgmpType_MembershipReportV2:
			return "MembershipReportV2";
		case IgmpType_LeaveGroup:
			return "LeaveGroup";
		case IgmpType_MulticastTracerouteResponse:
			return "MulticastTracerouteResponse";
		case IgmpType_MulticastTraceroute:
			return "MulticastTraceroute";
		case IgmpType_MembershipReportV3:
			return "MembershipReportV3";
		case IgmpType_MulticastRouterAdvertisement:
			return "MulticastRouterAdvertisement";
		case IgmpType_MulticastRouterSolicitation:
			return "MulticastRouterSolicitation";
		case IgmpType_MulticastRouterTermination:
			return "MulticastRouterTermination";
		default:
			return "Unknown";
		}
	}

	const FieldDescriptor IgmpLayer::SerializedFields::Type{ Layer::SerializedFields::MaxID + 1, "type" };
	const FieldDescriptor IgmpLayer::SerializedFields::TypeName{ Layer::SerializedFields::MaxID + 2, "typeName" };
	const FieldDescriptor IgmpLayer::SerializedFields::MaxResponseTime{ Layer::SerializedFields::MaxID + 3,
		                                                                "maxResponseTime" };
	const FieldDescriptor IgmpLayer::SerializedFields::Checksum{ Layer::SerializedFields::MaxID + 4, "checksum" };
	const FieldDescriptor IgmpLayer::SerializedFields::GroupAddress{ Layer::SerializedFields::MaxID + 5,
		                                                             "groupAddress" };

	void IgmpLayer::serializeLayer(ObjectScope& serializer) const
	{
		serializer.writeField(SerializedFields::Type, getIgmpHeader()->type);
		serializer.writeField(SerializedFields::TypeName, igmpTypeToString(getType()));
		serializer.writeField(SerializedFields::MaxResponseTime, getIgmpHeader()->maxResponseTime);
		serializer.writeHexField(SerializedFields::Checksum, be16toh(getIgmpHeader()->checksum));
		serializer.writeField(SerializedFields::GroupAddress, getGroupAddress().toString());
	}

	const FieldDescriptor IgmpV3QueryLayer::SerializedFields::SuppressRouterSideProcessing{
		IgmpLayer::SerializedFields::MaxID + 1, "suppressRouterSideProcessing"
	};
	const FieldDescriptor IgmpV3QueryLayer::SerializedFields::RobustnessVariable{
		IgmpLayer::SerializedFields::MaxID + 2, "robustnessVariable"
	};
	const FieldDescriptor IgmpV3QueryLayer::SerializedFields::QueryIntervalCode{ IgmpLayer::SerializedFields::MaxID + 3,
		                                                                         "queryIntervalCode" };
	const FieldDescriptor IgmpV3QueryLayer::SerializedFields::Sources{ IgmpLayer::SerializedFields::MaxID + 4,
		                                                               "sources" };
	const FieldDescriptor IgmpV3QueryLayer::SerializedFields::Source{ 0, "source" };

	void IgmpV3QueryLayer::serializeLayer(ObjectScope& serializer) const
	{
		IgmpLayer::serializeLayer(serializer);
		serializer.writeField(SerializedFields::SuppressRouterSideProcessing,
		                      (getIgmpV3QueryHeader()->s_qrv & 0x08) != 0);
		serializer.writeField(SerializedFields::RobustnessVariable, getIgmpV3QueryHeader()->s_qrv & 0x07);
		serializer.writeField(SerializedFields::QueryIntervalCode, getIgmpV3QueryHeader()->qqic);
		auto sources = serializer.writeArray(SerializedFields::Sources);
		// numOfSources may contain garbage, so limit the loop to the source addresses actually present in the layer
		const size_t availableSources = (getHeaderLen() - sizeof(igmpv3_query_header)) / sizeof(uint32_t);
		const size_t sourceCount = (std::min)(static_cast<size_t>(getSourceAddressCount()), availableSources);
		for (size_t i = 0; i < sourceCount; ++i)
		{
			sources.writeField(SerializedFields::Source, getSourceAddressAtIndex(static_cast<int>(i)).toString());
		}
	}

	const FieldDescriptor IgmpV3ReportLayer::SerializedFields::GroupRecords{ IgmpLayer::SerializedFields::MaxID + 1,
		                                                                     "groupRecords" };
	const IgmpV3ReportLayer::SerializedFields::GroupRecordObject IgmpV3GroupRecordObject{ 0, "groupRecord" };
	const FieldDescriptor IgmpV3ReportLayer::SerializedFields::GroupRecordObject::RecordType{ 0, "recordType" };
	const FieldDescriptor IgmpV3ReportLayer::SerializedFields::GroupRecordObject::AuxDataLen{ 1, "auxDataLen" };
	const FieldDescriptor IgmpV3ReportLayer::SerializedFields::GroupRecordObject::MulticastAddress{
		2, "multicastAddress"
	};
	const FieldDescriptor IgmpV3ReportLayer::SerializedFields::GroupRecordObject::Sources{ 3, "sources" };
	const FieldDescriptor IgmpV3ReportLayer::SerializedFields::GroupRecordObject::Source{ 0, "source" };

	void IgmpV3ReportLayer::serializeLayer(ObjectScope& serializer) const
	{
		using GroupRecordFields = SerializedFields::GroupRecordObject;

		serializer.writeField(SerializedFields::Type, getReportHeader()->type);
		serializer.writeField(SerializedFields::TypeName, igmpTypeToString(getType()));
		serializer.writeHexField(SerializedFields::Checksum, be16toh(getReportHeader()->checksum));
		auto groupRecords = serializer.writeArray(SerializedFields::GroupRecords);
		for (auto* record = getFirstGroupRecord(); record != nullptr; record = getNextGroupRecord(record))
		{
			auto obj = groupRecords.writeObject(IgmpV3GroupRecordObject);
			obj.writeField(GroupRecordFields::RecordType, record->recordType);
			obj.writeField(GroupRecordFields::AuxDataLen, record->auxDataLen);
			obj.writeField(GroupRecordFields::MulticastAddress, record->getMulticastAddress().toString());
			auto sources = obj.writeArray(GroupRecordFields::Sources);
			// numOfSources may contain garbage, so limit the loop to the source addresses actually present
			const size_t availableSources =
			    static_cast<size_t>(m_Data + getHeaderLen() - record->sourceAddresses) / sizeof(uint32_t);
			const size_t sourceCount =
			    (std::min)(static_cast<size_t>(record->getSourceAddressCount()), availableSources);
			for (size_t i = 0; i < sourceCount; ++i)
			{
				sources.writeField(GroupRecordFields::Source,
				                   record->getSourceAddressAtIndex(static_cast<int>(i)).toString());
			}
		}
	}
}  // namespace pcpp
