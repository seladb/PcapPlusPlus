#include <array>
#include <cstdint>
#include <iostream>

#include <Packet.h>
#include <PcapLiveDevice.h>
#include <RawPacket.h>

int main()
{
	// A minimal Ethernet + IPv4 frame (IPv4 header only, no payload).
	// Bytes are embedded so the test doesn't depend on any pcap file.
	const std::array<uint8_t, 34> rawBytes = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
		                                       0x08, 0x00, 0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06,
		                                       0x00, 0x00, 0x7f, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01 };

	timeval timestamp = { 0, 0 };
	pcpp::RawPacket rawPacket(rawBytes.data(), static_cast<int>(rawBytes.size()), timestamp, false);
	pcpp::Packet packet(&rawPacket);

	if (!packet.isPacketOfType(pcpp::Ethernet) || !packet.isPacketOfType(pcpp::IPv4))
	{
		std::cerr << "Failed to parse the embedded Ethernet/IPv4 frame" << std::endl;
		return 1;
	}

	if (pcpp::PcapLiveDevice::getPcapLibVersionInfo().empty())
	{
		std::cerr << "Failed to query the packet capture library version" << std::endl;
		return 1;
	}

	std::cout << "Installed package smoke test passed" << std::endl;
	return 0;
}
