#pragma once

/// @file

#include <iterator>
#include "PcapLiveDevice.h"

/// @namespace pcpp
/// @brief The main namespace for the PcapPlusPlus lib
namespace pcpp
{
	/// @class WinPcapLiveDevice
	/// A class that wraps a Windows network interface (each of the interfaces listed in ipconfig).
	/// This class is almost similar in its capabilities to PcapLiveDevice (its parent class) with some small changes
	/// that mainly result from differences between libpcap and WinPcap/Npcap. Please see the reference for
	/// PcapLiveDevice for more details
	class WinPcapLiveDevice : public PcapLiveDevice
	{
		friend class PcapLiveDeviceList;

	protected:
		int m_MinAmountOfDataToCopyFromKernelToApplication;

		// c'tor is not public, there should be only one for every interface (created by PcapLiveDeviceList)
		WinPcapLiveDevice(pcap_if_t* iface, bool calculateMTU, bool calculateMacAddress, bool calculateDefaultGateway)
		    : WinPcapLiveDevice(DeviceInterfaceDetails(iface), calculateMTU, calculateMacAddress,
		                        calculateDefaultGateway)
		{}
		WinPcapLiveDevice(DeviceInterfaceDetails interfaceDetails, bool calculateMTU, bool calculateMacAddress,
		                  bool calculateDefaultGateway);

	public:
		WinPcapLiveDevice(const WinPcapLiveDevice& other) = delete;
		WinPcapLiveDevice& operator=(const WinPcapLiveDevice& other) = delete;

		LiveDeviceType getDeviceType() const override
		{
			return WinPcapDevice;
		}

		/// @brief Enable or disable the usage of WinPcap/Npcap send queue for sending packets.
		///
		/// WinPcap/Npcap support sending a batch of packets in one call to the kernel.
		/// This can reduce the overhead of syscalls between the application and the kernel driver.
		///
		/// If this setting is enabled, WinPcapLiveDevice leverages this API during sendPackets() calls to send packets
		/// in batches. If this setting is disabled, each packet is sent individually, via standard libpcap sendpacket
		/// calls.
		///
		/// @param enable True to enable the send queue, false to disable it.
		void enableSendQueue(bool enable)
		{
			m_UseSendQueue = enable;
		}

		/// @brief Check if send queue usage is enabled or not.
		bool isSendQueueEnabled() const
		{
			return m_UseSendQueue;
		}

		/// WinPcap/Npcap have a feature (that doesn't exist in libpcap) to change the minimum amount of data in the
		/// kernel buffer that causes a read from the application to return (unless the timeout expires). Please see
		/// documentation for pcap_setmintocopy for more info. This method enables the user to change this size. Note
		/// the device must be open for this method to work
		/// @param[in] size The size to set in bytes
		/// @return True if set succeeded, false if the device is closed or if pcap_setmintocopy failed
		bool setMinAmountOfDataToCopyFromKernelToApplication(int size);

		/// @return The current amount of data in the kernel buffer that causes a read from the application to return
		/// (see also setMinAmountOfDataToCopyFromKernelToApplication())
		int getMinAmountOfDataToCopyFromKernelToApplication() const
		{
			return m_MinAmountOfDataToCopyFromKernelToApplication;
		}

		int sendPackets(RawPacket* rawPacketsArr, int arrLength, bool checkMtu = false) override;
		int sendPackets(Packet** packetsArr, int arrLength, bool checkMtu = true) override;
		int sendPackets(const RawPacketVector& rawPackets, bool checkMtu = false) override;

		WinPcapLiveDevice* clone() const override;

	protected:
		void prepareCapture(bool asyncCapture, bool captureStats) override;

	private:
		bool m_UseSendQueue = true;

		/// @brief Send a batch of packets using the WinPcap/Npcap send queue API.
		template <typename It, typename T = typename std::iterator_traits<It>::value_type>
		size_t sendPacketBatchSQ(It first, It last, bool checkMTU);
	};
}  // namespace pcpp
