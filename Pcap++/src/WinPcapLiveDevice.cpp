#define LOG_MODULE PcapLogModuleWinPcapLiveDevice

#include "WinPcapLiveDevice.h"
#include "Logger.h"
#include "TimespecTimeval.h"
#include "AssertionUtils.h"
#include "pcap.h"
#include "Packet.h"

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

	int WinPcapLiveDevice::sendPackets(RawPacket* rawPacketsArr, int arrLength, bool checkMtu)
	{
		if (arrLength < 0)
		{
			PCPP_LOG_ERROR("Array length is negative, no packets to send");
			return 0;
		}
		
		if (arrLength == 0)
		{
			PCPP_LOG_DEBUG("Array length is 0, no packets to send");
			return 0;
		}

		if (!m_UseSendQueue)
			return PcapLiveDevice::sendPackets(rawPacketsArr, arrLength, checkMtu);

		PacketBatchOptions opts;
		opts.checkMtu = checkMtu;
		return sendPacketBatchSQ(rawPacketsArr, rawPacketsArr + arrLength, opts);
	}

	int WinPcapLiveDevice::sendPackets(Packet** packetsArr, int arrLength, bool checkMtu)
	{
		if (arrLength < 0)
		{
			PCPP_LOG_ERROR("Array length is negative, no packets to send");
			return 0;
		}

		if (arrLength == 0)
		{
			PCPP_LOG_DEBUG("Array length is 0, no packets to send");
			return 0;
		}

		if (!m_UseSendQueue)
			return PcapLiveDevice::sendPackets(packetsArr, arrLength, checkMtu);

		PacketBatchOptions opts;
		opts.checkMtu = checkMtu;
		return sendPacketBatchSQ(packetsArr, packetsArr + arrLength, opts);
	}

	int WinPcapLiveDevice::sendPackets(const RawPacketVector& rawPackets, bool checkMtu)
	{
		if (rawPackets.size() == 0)
		{
			PCPP_LOG_DEBUG("Array length is 0, no packets to send");
			return 0;
		}

		if (!m_UseSendQueue)
			return PcapLiveDevice::sendPackets(rawPackets, checkMtu);

		PacketBatchOptions opts;
		opts.checkMtu = checkMtu;
		return sendPacketBatchSQ(rawPackets.begin(), rawPackets.end(), opts);
	}

	namespace
	{
		Packet const& derefPacketOrRawPacket(Packet const& p)
		{
			return p;
		}

		Packet const& derefPacketOrRawPacket(Packet const* p)
		{
			if (p == nullptr)
				throw std::invalid_argument("Packet pointer is null");
			return *p;
		}

		RawPacket const& derefPacketOrRawPacket(RawPacket const& p)
		{
			return p;
		}

		RawPacket const& derefPacketOrRawPacket(RawPacket const* p)
		{
			if (p == nullptr)
				throw std::invalid_argument("RawPacket pointer is null");
			return *p;
		}

		RawPacket const& derefRawPacket(RawPacket const& p)
		{
			return p;
		}

		RawPacket const& derefRawPacket(RawPacket const* p)
		{
			if (p == nullptr)
				throw std::invalid_argument("RawPacket pointer is null");
			return *p;
		}

		RawPacket const& derefRawPacket(Packet const& p)
		{
			return *p.getRawPacketReadOnly();
		}

		RawPacket const& derefRawPacket(Packet const* p)
		{
			if (p == nullptr)
				throw std::invalid_argument("Packet pointer is null");

			return *p->getRawPacketReadOnly();
		}
	}

	template <typename It, typename T>
	size_t WinPcapLiveDevice::sendPacketBatchSQ(It first, It last, PacketBatchOptions options)
	{
		size_t packetsSent = 0;
		size_t batchSize = std::distance(first, last);

		// Buffer size is always calculated in uint64_t to avoid overflow when summing up packet lengths.
		// A micro batch is limited to maximum uint32_t, but in 32-bit mode, size_t and uint32_t are the same size and
		// risk overflow.
		constexpr uint64_t maxMicroBatchBufferSize = (std::numeric_limits<uint32_t>::max)();
		// cppcheck-suppress knownConditionTrueFalse
		static_assert(maxMicroBatchBufferSize <= (std::numeric_limits<uint32_t>::max)(),
		              "WinPcap/NPcap send queue API only support uint32_t buffer size");

		/// @brief A micro-batch of packets to be sent together in a single send queue.
		struct MicroBatch
		{
			explicit MicroBatch(It startIt) : startIt(startIt)
			{}

			It startIt;
			size_t size = 0;
			uint64_t dataSize = 0;

			bool canAppendPacket(size_t packetLength) const
			{
				const uint64_t headerDataSize = static_cast<uint64_t>((size + 1) * sizeof(pcap_pkthdr));
				return dataSize + packetLength + headerDataSize <= maxMicroBatchBufferSize;
			}

			void appendPacket(size_t packetLength)
			{
				dataSize += packetLength;
				size++;
			}

			uint64_t getTotalSizeBytes() const
			{
				return dataSize + static_cast<uint64_t>(size) * sizeof(pcap_pkthdr);
			}
		};

		bool failFastTrigger = false;
		auto it = first;
		while (it != last && !failFastTrigger)
		{
			MicroBatch microBatch(it);

			for(; it != last; ++it)
			{
				// If MTU checks are enabled, check if the packet payload length exceeds the device MTU.
				// If so, handle according to the send mode.
				// - FailFast: stop collecting packets for micro-batch, send the micro-batch, and terminate.
				// - BestEffort: stop collecting packets for micro-batch, send the micro-batch, and continue to the next
				// micro-batch.
				if (options.checkMtu && !isPayloadWithinMtu(derefPacketOrRawPacket(*it), true))
				{
					if (options.sendMode == PacketBatchSendMode::BestEffort)
					{
						// Complete this micro batch, and skip the packet that exceeds the MTU.
						// The next micro batch will start from the next packet.
						++it;
						break;
					}
					else if (options.sendMode == PacketBatchSendMode::FailFast)
					{
						// Complete this micro batch, and terminate after sending it.
						// Skip the packet that exceeds the MTU to maintain compatibility with BestEffort.
						++it;
						failFastTrigger = true;
						break;
					}
					else
						throw std::logic_error("Invalid PacketBatchSendMode value");
				}

				// Check if adding this packet would exceed the maximum data buffer size for the send queue.
				int packetLength = derefRawPacket(*it).getRawDataLen();
				PCPP_ASSERT(packetLength >= 0, "Packet length is negative");
				size_t packetLengthSZ = static_cast<size_t>(packetLength);

				// Check if adding this packet would exceed the maximum data buffer size for the send queue.
				if (!microBatch.canAppendPacket(packetLengthSZ))
				{
					break;  // Stop adding packets to the micro-batch if it would exceed the maximum size.
				}

				microBatch.appendPacket(packetLengthSZ);
			}

			// After the loop, packetIndex points to the next packet that either:
			// - Will exceed the maximum data buffer size for the send queue.
			// - Or, if MTU checks are enabled, the packet after a packet that exceeds the device MTU.
			// - Or, packetIndex == batchSize, meaning all packets have been processed and added to the micro batch.

			// Push the micro-batch to the send queue.
			// TODO: Cache the send queue across micro-batches.
			const uint64_t microBatchBufferSize = microBatch.getTotalSizeBytes();
			PCPP_ASSERT(microBatchBufferSize <= maxMicroBatchBufferSize,
			            "Micro-batch size exceeds maximum micro-batch buffer size");

			PcapSendQueue sendQueue(static_cast<uint32_t>(microBatchBufferSize));
			PCPP_LOG_DEBUG("Allocated send queue of size " << sendQueue.maxSizeBytes());
			{
				size_t i = 0; 
				for (auto batchIt = microBatch.startIt; i < microBatch.size; ++i, ++batchIt)
				{
					if (sendQueue.pushPacket(derefRawPacket(*batchIt)) == -1)
					{
						// This should not happen!
						// We already checked the size of the micro-batch against the maximum size of the send queue.
						throw std::logic_error("Failed to push packet to send queue.");
					}
				}
			}
			PCPP_LOG_DEBUG(microBatch.size << " packets were queued successfully");

			// If micro-batch transmission fails:
			// - FailFast: terminate and return the number of packets sent successfully so far.
			// - BestEffort: roll back the packetIndex to the first packet that did not get sent,
			// and continue to the next micro-batch. Is this the best approach?
			// TODO: Consider skipping a packet that is partially transmitted?

			// Transmit the micro-batch of packets.
			size_t bytesTransmitted = sendQueue.transmit(m_PcapDescriptor.get());
			PCPP_LOG_DEBUG("Transmitted " << bytesTransmitted << " bytes");
			if (bytesTransmitted < sendQueue.sizeBytes())
			{
				PCPP_LOG_ERROR("An error occurred sending the packets: " << m_PcapDescriptor.getLastError() << ". Only "
				                                                         << bytesTransmitted << " bytes were sent");

				// Calculate how many packets were sent before the error occurred.
				size_t microBatchPacketsSent = 0;
				size_t microBatchDataSize = 0;
				{
					size_t i = 0;
					for (auto mbIt = microBatch.startIt; i < microBatch.size; i++, microBatchPacketsSent++, ++mbIt)
					{
						size_t packetSize = static_cast<size_t>(derefRawPacket(*mbIt).getRawDataLen());
						microBatchDataSize += packetSize + sizeof(pcap_pkthdr);
						if (microBatchDataSize > bytesTransmitted)
						{
							break;  // Stop counting packets if the total size exceeds the number of bytes transmitted.
						}
					}
				}

				if (options.sendMode == PacketBatchSendMode::FailFast)
				{
					// Return the total number of packets sent successfully across all micro-batches.
					const size_t totalSent = packetsSent + microBatchPacketsSent;
					PCPP_LOG_DEBUG("Fail Fast: " << totalSent << " packets sent successfully");
					return totalSent;
				}
				else if (options.sendMode == PacketBatchSendMode::BestEffort)
				{
					// Continue to the next micro-batch, skipping the packets that failed to send.
					// The next micro-batch will start from the next packet after the last successfully sent packet.
					it = std::next(microBatch.startIt, microBatchPacketsSent);
					packetsSent += microBatchPacketsSent;
					continue;
				}
				else
					throw std::logic_error("Invalid PacketBatchSendMode value");
			}
			packetsSent += microBatch.size;
		}

		PCPP_LOG_DEBUG(packetsSent << " packets of " << batchSize << " were sent successfully.");
		return packetsSent;
	}
}  // namespace pcpp
