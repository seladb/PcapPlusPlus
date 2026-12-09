#define LOG_MODULE PcapLogModuleWinPcapLiveDevice

#include "WinPcapLiveDevice.h"
#include "Logger.h"
#include "TimespecTimeval.h"
#include "AssertionUtils.h"
#include "pcap.h"

#include <memory>
#include <vector>
#include <limits>
#include <cstdint>

namespace pcpp
{

	WinPcapLiveDevice::WinPcapLiveDevice(DeviceInterfaceDetails interfaceDetails, bool calculateMTU,
	                                     bool calculateMacAddress, bool calculateDefaultGateway)
	    : PcapLiveDevice(std::move(interfaceDetails), calculateMTU, calculateMacAddress, calculateDefaultGateway)
	{
		m_MinAmountOfDataToCopyFromKernelToApplication = 16000;
	}

	bool WinPcapLiveDevice::setMinAmountOfDataToCopyFromKernelToApplication(int size)
	{
		if (!m_DeviceOpened)
		{
			PCPP_LOG_ERROR("Device not opened");
			return false;
		}

		if (pcap_setmintocopy(m_PcapDescriptor.get(), size) != 0)
		{
			PCPP_LOG_ERROR("pcap_setmintocopy failed");
			return false;
		}
		m_MinAmountOfDataToCopyFromKernelToApplication = size;
		return true;
	}

	WinPcapLiveDevice* WinPcapLiveDevice::clone() const
	{
		return new WinPcapLiveDevice(m_InterfaceDetails, true, true, true);
	}

	void WinPcapLiveDevice::prepareCapture(bool asyncCapture, bool captureStats)
	{

		int mode = captureStats ? MODE_STAT : MODE_CAPT;
		int res = pcap_setmode(m_PcapDescriptor.get(), mode);
		if (res < 0)
		{
			throw std::runtime_error("Error setting the mode for device '" + m_InterfaceDetails.name +
			                         "': " + m_PcapDescriptor.getLastError());
		}
	}

	namespace
	{
		struct PcapSendQueueDeleter
		{
			void operator()(pcap_send_queue* ptr) const noexcept
			{
				pcap_sendqueue_destroy(ptr);
			}
		};

		class PcapSendQueue
		{
		public:
			explicit PcapSendQueue(std::uint32_t maxBuffer) : m_Queue(pcap_sendqueue_alloc(maxBuffer))
			{
				if (m_Queue == nullptr)
				{
					throw std::runtime_error("Failed to allocate pcap send queue");
				}
			}

			int pushPacket(RawPacket const& packet)
			{
				pcap_pkthdr header;
				header.caplen = packet.getRawDataLen();
				header.len = packet.getRawDataLen();
				header.ts = internal::toTimeval(packet.getPacketTimeStamp());
				int res = pcap_sendqueue_queue(m_Queue.get(), &header, packet.getRawData());
				return res;
			}

			/// @brief Transmits the packets in the send queue through the specified pcap handle.
			/// @param handle The pcap handle to use for transmission.
			/// @return The number of bytes transmitted.
			size_t transmit(pcap_t* handle)
			{
				return pcap_sendqueue_transmit(handle, m_Queue.get(), 0);
			}

			size_t maxSizeBytes() const
			{
				return m_Queue->maxlen;
			}

			size_t sizeBytes() const
			{
				return m_Queue->len;
			}

		private:
			std::unique_ptr<pcap_send_queue, PcapSendQueueDeleter> m_Queue;
		};
	}  // namespace

	size_t WinPcapLiveDevice::sendPacketBatchUnchecked(IRawPacketSendBatch const& rawPacketBatch)
	{
		if (!m_DeviceOpened || m_PcapDescriptor == nullptr)
		{
			PCPP_LOG_ERROR("Device '" << m_InterfaceDetails.name << "' not opened");
			return 0;
		}

		size_t arrLength = rawPacketBatch.getLength();
		if (arrLength == 0)
		{
			PCPP_LOG_DEBUG("Empty array. No packets to send");
			return 0;
		}

		// The send queue API is limited to uint32_t max data buffer size.
		// Collect micro-batch of packets up to uint32_t max size data buffer.
		size_t packetIndex = 0;

		// Buffer size is always calculated in uint64_t to avoid overflow when summing up packet lengths.
		// A micro batch is limited to maximum uint32_t, but in 32-bit mode, size_t and uint32_t are the same size and
		// risk overflow.
		constexpr uint64_t maxMicroBatchBufferSize = (std::numeric_limits<uint32_t>::max)();
		// cppcheck-suppress knownConditionTrueFalse
		static_assert(maxMicroBatchBufferSize <= (std::numeric_limits<uint32_t>::max)(),
		              "WinPcap/NPcap send queue API only support uint32_t buffer size");

		do
		{
			const size_t microBatchStartIndex = packetIndex;
			size_t microBatchSize = 0;
			uint64_t microBatchDataSize = 0;

			auto canAppendToMicroBatch = [&microBatchDataSize, &microBatchSize,
			                              &maxMicroBatchBufferSize](uint64_t packetLength) -> bool {
				const uint64_t headerDataSize = static_cast<uint64_t>((microBatchSize + 1) * sizeof(pcap_pkthdr));
				return microBatchDataSize + packetLength + headerDataSize <= maxMicroBatchBufferSize;
			};

			for (; packetIndex < arrLength; packetIndex++, microBatchSize++)
			{
				int packetLength = rawPacketBatch.getRawPacketAt(packetIndex).getRawDataLen();
				PCPP_ASSERT(packetLength >= 0, "Packet length is negative");
				size_t packetLengthSZ = static_cast<size_t>(packetLength);

				// Check if adding this packet would exceed the maximum data buffer size for the send queue.
				if (!canAppendToMicroBatch(packetLengthSZ))
				{
					break;  // Stop adding packets to the micro-batch if it would exceed the maximum size.
				}

				microBatchDataSize += packetLengthSZ;
			}
			// After the loop, packetIndex points to the next packet that would exceed the max size,
			// or to arrLength if all packets fit.

			// Push the micro-batch to the send queue.
			// TODO: Cache the send queue across micro-batches.
			const uint64_t microBatchBufferSize =
			    microBatchDataSize + static_cast<uint64_t>(microBatchSize) * sizeof(pcap_pkthdr);
			PCPP_ASSERT(microBatchBufferSize <= maxMicroBatchBufferSize,
			            "Micro-batch size exceeds maximum micro-batch buffer size");

			PcapSendQueue sendQueue(static_cast<uint32_t>(microBatchBufferSize));
			PCPP_LOG_DEBUG("Allocated send queue of size " << sendQueue.maxSizeBytes());

			for (size_t i = microBatchStartIndex; i < packetIndex; i++)
			{
				if (sendQueue.pushPacket(rawPacketBatch.getRawPacketAt(i)) == -1)
				{
					// PCPP_LOG_ERROR("pcap_send_queue is too small for all packets. Sending only " << i << " packets");
					PCPP_ASSERT(
					    false,
					    "Failed to push packet to send queue. This should not happen as we already checked the size.");
				}
			}
			PCPP_LOG_DEBUG(packetIndex - microBatchStartIndex << " packets were queued successfully");

			// Transmit the micro-batch of packets.
			size_t bytesTransmitted = sendQueue.transmit(m_PcapDescriptor.get());
			PCPP_LOG_DEBUG("Transmitted " << bytesTransmitted << " bytes");
			if (bytesTransmitted < sendQueue.sizeBytes())
			{
				PCPP_LOG_ERROR("An error occurred sending the packets: " << m_PcapDescriptor.getLastError() << ". Only "
				                                                         << bytesTransmitted << " bytes were sent");

				// Calculate how many packets were sent before the error occurred.
				size_t microBatchPacketsSent = 0;
				size_t microBatchDataSize2 = 0;
				for (size_t i = microBatchStartIndex; i < packetIndex; i++, microBatchPacketsSent++)
				{
					size_t packetSize = static_cast<size_t>(rawPacketBatch.getRawPacketAt(i).getRawDataLen());
					microBatchDataSize2 += packetSize + sizeof(pcap_pkthdr);
					if (microBatchDataSize2 > bytesTransmitted)
					{
						break;  // Stop counting packets if the total size exceeds the number of bytes transmitted.
					}
				}
				// Return the total number of packets sent successfully across all micro-batches.
				return microBatchStartIndex + microBatchPacketsSent;
			}
		} while (packetIndex < arrLength);

		PCPP_LOG_DEBUG("Packets were sent successfully");
		return packetIndex;
	}
}  // namespace pcpp
