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
#include <type_traits>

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
			/// @brief Creates an empty send queue. Requires call to @ref resize(std::uint32_t newSize) to allocate the
			/// queue.
			PcapSendQueue() = default;

			int pushPacket(RawPacket const& packet)
			{
				if (m_Queue == nullptr)
				{
					throw std::runtime_error("Send queue is not initialized");
				}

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
				if (m_Queue == nullptr)
				{
					throw std::runtime_error("Send queue is not initialized");
				}
				return pcap_sendqueue_transmit(handle, m_Queue.get(), 0);
			}

			size_t maxSizeBytes() const
			{
				return m_Queue ? m_Queue->maxlen : 0;
			}

			size_t sizeBytes() const
			{
				return m_Queue ? m_Queue->len : 0;
			}

			/// @brief Resizes the send queue to the specified size. Basic exception guarantee only.
			/// @param newSize The new size of the send queue in bytes.
			void resize(std::uint32_t newSize)
			{
				if (m_Queue && m_Queue->maxlen >= newSize)
				{
					// No need to resize if the current queue is already large enough.
					// Just cleanup the queue metadata and reset the length to 0 for reuse.
					m_Queue->len = 0;
					return;
				}

				m_Queue.reset();  // Free the existing queue before allocating a new one
				m_Queue.reset(pcap_sendqueue_alloc(newSize));
				if (m_Queue == nullptr)
				{
					throw std::runtime_error("Failed to allocate pcap send queue");
				}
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

		if (!m_UseSendQueue || arrLength == 1)
			return PcapLiveDevice::sendPackets(rawPacketsArr, arrLength, checkMtu);

		return static_cast<int>(sendPacketBatchSQ(rawPacketsArr, rawPacketsArr + arrLength, checkMtu));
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

		if (!m_UseSendQueue || arrLength == 1)
			return PcapLiveDevice::sendPackets(packetsArr, arrLength, checkMtu);

		return static_cast<int>(sendPacketBatchSQ(packetsArr, packetsArr + arrLength, checkMtu));
	}

	int WinPcapLiveDevice::sendPackets(const RawPacketVector& rawPackets, bool checkMtu)
	{
		if (rawPackets.size() == 0)
		{
			PCPP_LOG_DEBUG("Array length is 0, no packets to send");
			return 0;
		}

		if (!m_UseSendQueue || rawPackets.size() == 1)
			return PcapLiveDevice::sendPackets(rawPackets, checkMtu);

		size_t result = sendPacketBatchSQ(rawPackets.begin(), rawPackets.end(), checkMtu);
		if (result > static_cast<size_t>((std::numeric_limits<int>::max)()))
		{
			constexpr int maxInt = (std::numeric_limits<int>::max)();
			PCPP_LOG_WARN("Number of packets sent ["
			              << result << "] exceeds maximum value for int. Value will be clamped to " << maxInt);
			return maxInt;
		}
		return static_cast<int>(result);
	}

	namespace
	{
		// Helper functions to dereference pointers or return references as-is, depending on the type.
		// SFINAE used to force `T*` input to use the `T const*` overload, instead of dereferencing as a `T* const&`.
		template <typename T, typename std::enable_if_t<!std::is_pointer<T>::value, bool> = true>
		T const& deref(T const& p)
		{
			return p;
		}

		template <typename T> T const& deref(T const* p)
		{
			if (p == nullptr)
				throw std::invalid_argument("Pointer is null");
			return *p;
		}

		RawPacket const& toRawPacket(RawPacket const& p)
		{
			return p;
		}

		RawPacket const& toRawPacket(Packet const& p)
		{
			return *p.getRawPacketReadOnly();
		}
	}  // namespace

	template <typename It, typename T> size_t WinPcapLiveDevice::sendPacketBatchSQ(It first, It last, bool checkMTU)
	{
		if (!m_DeviceOpened)
		{
			// Log an error and return 0, since the device is not opened and cannot send packets.
			PCPP_LOG_ERROR("Device '" << m_InterfaceDetails.name << "' not opened! Cannot send packets!");
			return 0;
		}

		PCPP_ASSERT(m_PcapDescriptor != nullptr, "Pcap descriptor is null");
		PCPP_ASSERT(m_PcapSendDescriptor != nullptr, "Pcap send descriptor is null");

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

		PcapSendQueue sendQueue;
		const size_t deviceMtu = static_cast<size_t>(getMtu());
		auto it = first;
		while (it != last)
		{
			MicroBatch microBatch(it);

			for (; it != last; ++it)
			{
				try
				{
					deref(*it);  // Check if the pointer is null (if applicable)
				}
				catch (const std::invalid_argument&)
				{
					PCPP_LOG_WARN("Encountered null pointer in packet array. Packet will be skipped.");
					// Generates a breakpoint in microbatch generation, and skips the null packet.
					++it;
					break;
				}

				// If MTU checks are enabled, check if the packet payload length exceeds the device MTU.
				// If it does, skip this packet and continue to the next one.
				size_t payloadLength = 0;
				if (checkMTU && !isPayloadWithinMtu(deref(*it), true, &payloadLength))
				{
					PCPP_LOG_ERROR("Packet payload length [" << payloadLength << " bytes] exceeds device MTU ["
					                                         << deviceMtu << " bytes]. Packet will be skipped.");
					// Complete this micro batch, and skip the packet that exceeds the MTU.
					// The next micro batch will start from the next packet.
					++it;
					break;
				}

				// Check if adding this packet would exceed the maximum data buffer size for the send queue.
				int packetLength = toRawPacket(deref(*it)).getRawDataLen();
				PCPP_ASSERT(packetLength >= 0, "Packet length is negative");
				size_t packetLengthSZ = static_cast<size_t>(packetLength);

				// If the packet length is 0, skip this packet and continue to the next one.
				// Currently this also generates a breakpoint in microbatch generation.
				if (packetLengthSZ == 0)
				{
					PCPP_LOG_WARN("Packet length is 0 bytes. Packet will be skipped.");
					++it;
					break;
				}

				// Check if adding this packet would exceed the maximum data buffer size for the send queue.
				if (!microBatch.canAppendPacket(packetLengthSZ))
				{
					break;  // Stop adding packets to the micro-batch if it would exceed the maximum size.
				}

				microBatch.appendPacket(packetLengthSZ);
			}

			if (microBatch.size == 0)
			{
				// No packets were added to the micro-batch.
				// This can happen if the first packet in the micro-batch generated a breakpoint
				// (e.g., null pointer, zero-length packet, or MTU size violation).
				continue;
			}

			// After the loop, it points to the next packet that either:
			// - Will exceed the maximum data buffer size for the send queue.
			// - Or, the packet after a packet that generated a breakpoint
			//   (e.g., null pointer, zero-length packet, or MTU size violation).
			// - Or, it == last, meaning all packets have been processed and added to the micro batch.

			// Push the micro-batch to the send queue.
			const uint64_t microBatchBufferSize = microBatch.getTotalSizeBytes();
			PCPP_ASSERT(microBatchBufferSize <= maxMicroBatchBufferSize,
			            "Micro-batch size exceeds maximum micro-batch buffer size");

			try
			{
				sendQueue.resize(static_cast<uint32_t>(microBatchBufferSize));
			}
			catch (const std::runtime_error& e)
			{
				PCPP_LOG_ERROR("Failed to allocate send queue of size "
				               << microBatchBufferSize
				               << ". Sending of remaining packets will be aborted. Error: " << e.what());
				break;
			}

			PCPP_LOG_DEBUG("Allocated send queue of size " << sendQueue.maxSizeBytes());
			{
				bool queueFillFailed = false;
				size_t i = 0;
				for (auto batchIt = microBatch.startIt; i < microBatch.size; ++i, ++batchIt)
				{
					if (sendQueue.pushPacket(toRawPacket(deref(*batchIt))) == -1)
					{
						// This should not happen!
						// We already checked the size of the micro-batch against the maximum size of the send queue.
						PCPP_LOG_ERROR("Failed to push packet to send queue. "
						               "Sending of remaining packets will be aborted.");
						queueFillFailed = true;
						break;
					}
				}

				if (queueFillFailed)
				{
					break;  // Abort sending the remaining packets.
				}
			}

			PCPP_LOG_DEBUG(microBatch.size << " packets were queued successfully");

			// Transmit the micro-batch of packets.
			size_t bytesTransmitted = sendQueue.transmit(m_PcapSendDescriptor);
			PCPP_LOG_DEBUG("Transmitted " << bytesTransmitted << " bytes");
			if (bytesTransmitted < sendQueue.sizeBytes())
			{
				PCPP_LOG_ERROR("An error occurred sending the packets: " << pcap_geterr(m_PcapSendDescriptor)
				                                                         << ". Only " << bytesTransmitted
				                                                         << " bytes were sent");

				// Calculate how many packets were fully sent before the error occurred.
				// WinPcap / Npcap transmit packets in the queue atomically, so every packet in the queue is either
				// fully transmitted or not transmitted at all. A packet that wasn't completely sent doesn't count.
				size_t microBatchPacketsSent = 0;
				size_t transmittedOffset = 0;
				for (auto mbIt = microBatch.startIt; microBatchPacketsSent < microBatch.size;
				     ++mbIt, ++microBatchPacketsSent)
				{
					transmittedOffset +=
					    sizeof(pcap_pkthdr) + static_cast<size_t>(toRawPacket(deref(*mbIt)).getRawDataLen());
					if (transmittedOffset > bytesTransmitted)
						break;  // Stop counting packets if the total size exceeds the number of bytes transmitted.
				}

				// Continue to the next micro-batch.
				// The next micro-batch will start from the packet after the one that failed to be send.
				// This is to mirror behavior of PcapLiveDevice.
				it = std::next(microBatch.startIt, microBatchPacketsSent + 1);
				packetsSent += microBatchPacketsSent;
				continue;
			}
			packetsSent += microBatch.size;
		}

		PCPP_LOG_DEBUG(packetsSent << " packets of " << batchSize << " were sent successfully.");
		return packetsSent;
	}
}  // namespace pcpp
