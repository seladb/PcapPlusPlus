#define LOG_MODULE PacketLogModulePayloadLayer

#include "PayloadLayer.h"
#include "GeneralUtils.h"
#include <sstream>
#include <cstring>
#include <stdexcept>

namespace pcpp
{

	PayloadLayer::PayloadLayer(const uint8_t* data, size_t dataLen) : Layer()
	{
		if (data == nullptr && dataLen != 0)
		{
			throw std::invalid_argument("Payload data is null but its length is not zero");
		}

		allocData(dataLen, false);
		if (dataLen > 0)
		{
			memcpy(m_Data, data, dataLen);
		}
		m_DataLen = dataLen;
		m_Protocol = GenericPayload;
	}

	PayloadLayer::PayloadLayer(const std::string& payloadAsHexStream)
	{
		m_Protocol = GenericPayload;
		auto const dataLen = payloadAsHexStream.size() / 2;
		if (dataLen > 0)
		{
			allocData(dataLen, false);
			if (hexStringToByteArray(payloadAsHexStream, m_Data, m_DataLen) == 0)
			{
				// TODO: Move to base Layer class.
				delete[] m_Data;
				m_Data = nullptr;
				m_DataLen = 0;
			}
		}
	}

	void PayloadLayer::setPayload(const uint8_t* newPayload, size_t newPayloadLength)
	{
		if (newPayload == nullptr && newPayloadLength != 0)
		{
			throw std::invalid_argument("Payload data is null but its length is not zero");
		}

		if (newPayloadLength < m_DataLen)
		{
			// shorten payload layer
			if (!shortenLayer(newPayloadLength, m_DataLen - newPayloadLength))
			{
				throw std::runtime_error("Could not shorten the Payload layer to fit the new payload");
			}
		}
		else if (newPayloadLength > m_DataLen)
		{
			// extend payload layer
			if (!extendLayer(m_DataLen, newPayloadLength - m_DataLen))
			{
				throw std::runtime_error("Could not extend the Payload layer to fit the new payload");
			}
		}

		// and copy data to layer
		// this is also executed if the newPayloadLength == m_DataLen
		if (newPayloadLength > 0)
		{
			memcpy(m_Data, newPayload, newPayloadLength);
		}
	}

	std::string PayloadLayer::toString() const
	{
		std::ostringstream dataLenStream;
		dataLenStream << m_DataLen;

		return "Payload Layer, Data length: " + dataLenStream.str() + " [Bytes]";
	}

}  // namespace pcpp
