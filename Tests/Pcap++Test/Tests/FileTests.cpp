#include "../TestDefinition.h"
#include "Logger.h"
#include "IPv4Layer.h"
#include "Packet.h"
#include "PcapFileDevice.h"
#include "../Common/PcapFileNamesDef.h"
#include "../Common/TestUtils.h"
#include "EndianPortable.h"
#include <array>
#include <fstream>
#include <chrono>
#include <vector>
#include <cstring>

#if defined(__linux__) && defined(PCPP_HAS_IO_URING_SUPPORT)
#	include "IoUringPcapDevice.h"
#endif

using namespace std::chrono_literals;

class FileReaderTeardown
{
private:
	pcpp::IFileReaderDevice* m_Reader;

public:
	explicit FileReaderTeardown(pcpp::IFileReaderDevice* reader)
	{
		m_Reader = reader;
	}

	~FileReaderTeardown()
	{
		if (m_Reader != nullptr)
		{
			delete m_Reader;
		}
	}
};

namespace
{
	void copyContents(const std::string& srcFilePath, const std::string& dstFilePath)
	{
		std::ifstream srcFile(srcFilePath, std::ios::binary);
		std::ofstream dstFile(dstFilePath, std::ios::binary);
		dstFile << srcFile.rdbuf();
	}

	void writeContents(const std::string& filePath, char const* data, size_t dataSize)
	{
		std::ofstream outFile(filePath, std::ios::binary);
		outFile.write(data, dataSize);
	}
}  // namespace

PTF_TEST_CASE(TestFileFormatDetector)
{
	std::vector<uint32_t> pcapTestCases = {
		0xa1'b2'c3'd4,  // regular pcap, microsecond-precision
		0xd4'c3'b2'a1,  // regular pcap, microsecond-precision (byte-swapped)

		// Modified pcaps are not supported by the pcpp internal parser.
		// 0xa1'b2'cd'34,  // Alexey Kuznetzov's modified libpcap format
		// 0x34'cd'b2'a1,  // Alexey Kuznetzov's modified libpcap format (byte-swapped)
	};

	for (const auto& testCase : pcapTestCases)
	{
		writeContents("PcapExamples/file_heuristics/pcap_test.tmp", reinterpret_cast<const char*>(&testCase),
		              sizeof(testCase));

		auto dev = pcpp::IFileReaderDevice::createReader("PcapExamples/file_heuristics/pcap_test.tmp");
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapFileReaderDevice*>(dev.get()));
	}

	std::vector<uint32_t> pcapNanoTestCases = {
		0xa1'b2'3c'4d,  // regular pcap, nanosecond-precision
		0x4d'3c'b2'a1,  // regular pcap, nanosecond-precision (byte-swapped)
	};

	for (const auto& testCase : pcapNanoTestCases)
	{
		writeContents("PcapExamples/file_heuristics/pcap_test.tmp", reinterpret_cast<const char*>(&testCase),
		              sizeof(testCase));

		auto dev = pcpp::IFileReaderDevice::createReader("PcapExamples/file_heuristics/pcap_test.tmp");
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapFileReaderDevice*>(dev.get()));
	}

	std::vector<uint32_t> pcapngTestCases = {
		0x0A'0D'0D'0A,  // pcapng magic number (palindrome)
	};

	for (const auto& testCase : pcapngTestCases)
	{
		writeContents("PcapExamples/file_heuristics/pcapng_test.tmp", reinterpret_cast<const char*>(&testCase),
		              sizeof(testCase));

		auto dev = pcpp::IFileReaderDevice::createReader("PcapExamples/file_heuristics/pcapng_test.tmp");
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(dev.get()));
	}

	if (pcpp::PcapNgFileReaderDevice::isZstdSupported())
	{
		std::vector<uint32_t> zstdTestCases = {
			0x28'B5'2F'FD,  // zstd archive magic number
			0xFD'2F'B5'28,  // zstd archive magic number (byte-swapped)
		};

		for (const auto& testCase : zstdTestCases)
		{
			writeContents("PcapExamples/file_heuristics/zstd_test.tmp", reinterpret_cast<const char*>(&testCase),
			              sizeof(testCase));
			auto dev = pcpp::IFileReaderDevice::createReader("PcapExamples/file_heuristics/zstd_test.tmp");
			PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(dev.get()));
		}
	}

	std::vector<uint32_t> unknownTestCases = {
		0x12'34'56'78,  // unknown
		0x00'00'00'00,  // unknown
		0xFF'FF'FF'FF,  // unknown
	};

	for (const auto& testCase : unknownTestCases)
	{
		writeContents("PcapExamples/file_heuristics/unknown_test.tmp", reinterpret_cast<const char*>(&testCase),
		              sizeof(testCase));

		PTF_ASSERT_RAISES(pcpp::IFileReaderDevice::createReader("PcapExamples/file_heuristics/unknown_test.tmp"),
		                  std::runtime_error,
		                  "File format of PcapExamples/file_heuristics/unknown_test.tmp is not supported");

		auto dev = pcpp::IFileReaderDevice::tryCreateReader("PcapExamples/file_heuristics/unknown_test.tmp");
		PTF_ASSERT_NULL(dev);
	}

	// Snoop is special as it uses a 64-bit magic number sequence.
	std::vector<uint64_t> snoopTestCases = {
		0x73'6E'6F'6F'70'00'00'00,  // snoop magic number, "snoop" in ASCII
		0x00'00'00'70'6F'6F'6E'73,  // snoop magic number, "snoop" in ASCII (byte-swapped)
	};

	for (const auto& testCase : snoopTestCases)
	{
		writeContents("PcapExamples/file_heuristics/snoop_test.tmp", reinterpret_cast<const char*>(&testCase),
		              sizeof(testCase));

		auto dev = pcpp::IFileReaderDevice::createReader("PcapExamples/file_heuristics/snoop_test.tmp");
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::SnoopFileReaderDevice*>(dev.get()));
	}
}

PTF_TEST_CASE(TestReaderFactory_Pcap_Micro)
{
	// Correct format
	constexpr const char* PCAP_MICROSEC_FILE_PATH = "PcapExamples/file_heuristics/microsecs.pcap";

	// Correct format, wrong extension, microsecond precision
	constexpr const char* PCAP_AS_DAT_FILE_PATH = "PcapExamples/file_heuristics/microsecs.pcap.tmp";

	copyContents(PCAP_MICROSEC_FILE_PATH, PCAP_AS_DAT_FILE_PATH);

	std::unique_ptr<pcpp::IFileReaderDevice> dev;

	for (const auto& filePath : { PCAP_MICROSEC_FILE_PATH, PCAP_AS_DAT_FILE_PATH })
	{
		dev = pcpp::IFileReaderDevice::createReader(filePath);
		PTF_ASSERT_NOT_NULL(dev);
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapFileReaderDevice*>(dev.get()));
		PTF_ASSERT_TRUE(dev->open());

		dev = pcpp::IFileReaderDevice::tryCreateReader(filePath);
		PTF_ASSERT_NOT_NULL(dev);
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapFileReaderDevice*>(dev.get()));
		PTF_ASSERT_TRUE(dev->open());
	}
}

PTF_TEST_CASE(TestReaderFactory_Pcap_Nano)
{
	// cppcheck-suppress knownConditionTrueFalse
	if (!pcpp::PcapFileReaderDevice::isNanoSecondPrecisionSupported())
	{
		PTF_SKIP_TEST("Nano-second precision is not supported in this platform/environment");
	}

	constexpr const char* PCAP_NANOSEC_FILE_PATH = "PcapExamples/file_heuristics/nanosecs.pcap";

	auto dev = pcpp::IFileReaderDevice::createReader(PCAP_NANOSEC_FILE_PATH);
	PTF_ASSERT_NOT_NULL(dev);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapFileReaderDevice*>(dev.get()));
	PTF_ASSERT_TRUE(dev->open());

	dev = pcpp::IFileReaderDevice::tryCreateReader(PCAP_NANOSEC_FILE_PATH);
	PTF_ASSERT_NOT_NULL(dev);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapFileReaderDevice*>(dev.get()));
	PTF_ASSERT_TRUE(dev->open());
}

PTF_TEST_CASE(TestReaderFactory_Pcap_Nano_Unsupported)
{
	if (pcpp::PcapFileReaderDevice::isNanoSecondPrecisionSupported())
	{
		PTF_SKIP_TEST("Nano-second precision is supported in this platform/environment");
	}

	constexpr const char* PCAP_NANOSEC_FILE_PATH = "PcapExamples/file_heuristics/nanosecs.pcap";

	PTF_ASSERT_RAISES(pcpp::IFileReaderDevice::createReader(PCAP_NANOSEC_FILE_PATH), std::runtime_error,
	                  "Pcap files with nanosecond precision are not supported in this build of PcapPlusPlus");

	auto dev = pcpp::IFileReaderDevice::tryCreateReader(PCAP_NANOSEC_FILE_PATH);
	PTF_ASSERT_NULL(dev);
}

PTF_TEST_CASE(TestReaderFactory_PcapNG)
{
	// Correct format
	constexpr const char* PCAPNG_FILE_PATH = "PcapExamples/file_heuristics/pcapng-example.pcapng";

	// Correct format, wrong extension
	constexpr const char* PCAPNG_AS_PCAP_FILE_PATH = "PcapExamples/file_heuristics/pcapng-example.pcapng.pcap";

	copyContents(PCAPNG_FILE_PATH, PCAPNG_AS_PCAP_FILE_PATH);

	std::unique_ptr<pcpp::IFileReaderDevice> dev;

	for (const auto& filePath : { PCAPNG_FILE_PATH, PCAPNG_AS_PCAP_FILE_PATH })
	{
		dev = pcpp::IFileReaderDevice::createReader(filePath);
		PTF_ASSERT_NOT_NULL(dev);
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(dev.get()));
		PTF_ASSERT_TRUE(dev->open());

		dev = pcpp::IFileReaderDevice::tryCreateReader(filePath);
		PTF_ASSERT_NOT_NULL(dev);
		PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(dev.get()));
		PTF_ASSERT_TRUE(dev->open());
	}
}

PTF_TEST_CASE(TestReaderFactory_PcapNG_ZST)
{
	if (!pcpp::PcapNgFileReaderDevice::isZstdSupported())
	{
		PTF_SKIP_TEST("Zstandard compression is not supported in this platform/environment");
	}

	constexpr const char* PCAPNG_ZST_FILE_PATH = "PcapExamples/file_heuristics/pcapng-example.pcapng.zst";

	auto dev = pcpp::IFileReaderDevice::createReader(PCAPNG_ZST_FILE_PATH);
	PTF_ASSERT_NOT_NULL(dev);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(dev.get()));
	PTF_ASSERT_TRUE(dev->open());

	dev = pcpp::IFileReaderDevice::tryCreateReader(PCAPNG_ZST_FILE_PATH);
	PTF_ASSERT_NOT_NULL(dev);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(dev.get()));
	PTF_ASSERT_TRUE(dev->open());
}

PTF_TEST_CASE(TestReaderFactory_PcapNG_ZST_Unsupported)
{
	if (pcpp::PcapNgFileReaderDevice::isZstdSupported())
	{
		PTF_SKIP_TEST("Zstandard compression is supported in this platform/environment");
	}

	constexpr const char* PCAPNG_ZST_FILE_PATH = "PcapExamples/file_heuristics/pcapng-example.pcapng.zst";

	PTF_ASSERT_RAISES(pcpp::IFileReaderDevice::createReader(PCAPNG_ZST_FILE_PATH), std::runtime_error,
	                  "PcapNG Zstd compressed files are not supported in this build of PcapPlusPlus");

	auto dev = pcpp::IFileReaderDevice::tryCreateReader(PCAPNG_ZST_FILE_PATH);
	PTF_ASSERT_NULL(dev);
}

PTF_TEST_CASE(TestReaderFactory_Snoop)
{
	constexpr const char* SNOOP_FILE_PATH = EXAMPLE_SOLARIS_SNOOP;

	auto dev = pcpp::IFileReaderDevice::createReader(SNOOP_FILE_PATH);
	PTF_ASSERT_NOT_NULL(dev);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::SnoopFileReaderDevice*>(dev.get()));
	PTF_ASSERT_TRUE(dev->open());

	dev = pcpp::IFileReaderDevice::tryCreateReader(SNOOP_FILE_PATH);
	PTF_ASSERT_NOT_NULL(dev);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::SnoopFileReaderDevice*>(dev.get()));
	PTF_ASSERT_TRUE(dev->open());
}

PTF_TEST_CASE(TestReaderFactory_InvalidFile)
{
	// Garbage data
	constexpr const char* BOGUS_FILE_PATH = "PcapExamples/file_heuristics/bogus-content.txt";

	// Test non-existent file
	PTF_ASSERT_RAISES(pcpp::IFileReaderDevice::createReader("this-file-does-not-exist.pcap"), std::runtime_error,
	                  "Could not open file: this-file-does-not-exist.pcap");

	auto dev = pcpp::IFileReaderDevice::tryCreateReader("this-file-does-not-exist.pcap");
	PTF_ASSERT_NULL(dev);

	// Test existent file with wrong extension and bogus content
	PTF_ASSERT_RAISES(pcpp::IFileReaderDevice::createReader(BOGUS_FILE_PATH), std::runtime_error,
	                  "File format of PcapExamples/file_heuristics/bogus-content.txt is not supported");

	dev = pcpp::IFileReaderDevice::tryCreateReader(BOGUS_FILE_PATH);
	PTF_ASSERT_NULL(dev);
}

constexpr uint32_t TCPDUMP_MAGIC = 0xa1b2c3d4;
constexpr uint32_t TCPDUMP_MAGIC_SWAPPED = 0xd4c3b2a1;
constexpr uint32_t NSEC_TCPDUMP_MAGIC = 0xa1b23c4d;
constexpr uint32_t NSEC_TCPDUMP_MAGIC_SWAPPED = 0x4d3cb2a1;

enum class PcapHeaderParam
{
	Magic,
	MajorVersion,
	MinorVersion,
	Snaplen,
	LinkType,
};

std::vector<uint8_t> createPcapHeader(const std::unordered_map<PcapHeaderParam, uint32_t>& params, bool swapped = false)
{
	constexpr uint16_t PCAP_MAJOR_VERSION = 2;
	constexpr uint16_t PCAP_MINOR_VERSION = 4;
	constexpr uint32_t DEFAULT_SNAPLEN = 65535;

	auto swap16 = [](uint16_t value) { return static_cast<uint16_t>((value >> 8) | (value << 8)); };

	auto swap32 = [](uint32_t value) {
		return (value >> 24) | ((value >> 8) & 0x0000FF00) | ((value << 8) & 0x00FF0000) | (value << 24);
	};

	struct pcap_file_header
	{
		uint32_t magic;
		uint16_t version_major;
		uint16_t version_minor;
		int32_t thiszone;
		uint32_t sigfigs;
		uint32_t snaplen;
		uint32_t linktype;
	};

	pcap_file_header header = { swapped ? TCPDUMP_MAGIC_SWAPPED : TCPDUMP_MAGIC,
		                        swapped ? swap16(PCAP_MAJOR_VERSION) : PCAP_MAJOR_VERSION,
		                        swapped ? swap16(PCAP_MINOR_VERSION) : PCAP_MINOR_VERSION,
		                        0,
		                        0,
		                        swapped ? swap32(DEFAULT_SNAPLEN) : DEFAULT_SNAPLEN,
		                        swapped ? swap32(pcpp::LINKTYPE_ETHERNET) : pcpp::LINKTYPE_ETHERNET };

	for (auto& param : params)
	{
		switch (param.first)
		{
		case PcapHeaderParam::Magic:
		{
			header.magic = param.second;
			break;
		}
		case PcapHeaderParam::MajorVersion:
		{
			header.version_major = static_cast<uint16_t>(param.second);
			break;
		}
		case PcapHeaderParam::MinorVersion:
		{
			header.version_minor = static_cast<uint16_t>(param.second);
			break;
		}
		case PcapHeaderParam::LinkType:
		{
			header.linktype = param.second;
			break;
		}
		case PcapHeaderParam::Snaplen:
		{
			header.snaplen = param.second;
			break;
		}
		}
	}

	std::vector<uint8_t> result(sizeof(pcap_file_header));
	std::memcpy(result.data(), &header, sizeof(pcap_file_header));
	return result;
}

enum class PcapPacketHeaderParam
{
	TimestampSec,
	TimestampUsec,
	Caplen,
	Len
};

std::vector<uint8_t> createPcapPacketHeader(
    const std::unordered_map<PcapPacketHeaderParam, uint32_t>& params,
    pcpp::FileTimestampPrecision precision = pcpp::FileTimestampPrecision::Microseconds)
{
	struct packet_header
	{
		uint32_t tv_sec;
		uint32_t tv_usec;
		uint32_t caplen;
		uint32_t len;
	};

	auto now = std::chrono::system_clock::now();
	auto duration = now.time_since_epoch();

	auto subSec = duration % 1s;
	auto sec = std::chrono::duration_cast<std::chrono::seconds>(duration).count();
	auto nsec = precision == pcpp::FileTimestampPrecision::Nanoseconds
	                ? std::chrono::duration_cast<std::chrono::nanoseconds>(subSec).count()
	                : std::chrono::duration_cast<std::chrono::microseconds>(subSec).count();
	packet_header header = { static_cast<uint32_t>(sec), static_cast<uint32_t>(nsec), 1514, 1514 };

	for (const auto& param : params)
	{
		switch (param.first)
		{
		case PcapPacketHeaderParam::TimestampSec:
		{
			header.tv_sec = param.second;
			break;
		}
		case PcapPacketHeaderParam::TimestampUsec:
		{
			header.tv_usec = param.second;
			break;
		}
		case PcapPacketHeaderParam::Caplen:
		{
			header.caplen = param.second;
			break;
		}
		case PcapPacketHeaderParam::Len:
		{
			header.len = param.second;
			break;
		}
		}
	}

	std::vector<uint8_t> result(sizeof(packet_header));
	std::memcpy(result.data(), &header, sizeof(packet_header));
	return result;
}

PTF_TEST_CASE(TestPcapFileReadWrite)
{
	// Read and write packets
	{
		pcpp::PcapFileReaderDevice readerDev(EXAMPLE_PCAP_PATH);
		pcpp::PcapFileWriterDevice writerDev(EXAMPLE_PCAP_WRITE_PATH);
		PTF_ASSERT_TRUE(readerDev.open());
		PTF_ASSERT_TRUE(readerDev.isOpened());
		PTF_ASSERT_TRUE(writerDev.open());
		PTF_ASSERT_TRUE(writerDev.isOpened());
		PTF_ASSERT_EQUAL(readerDev.getFileName(), EXAMPLE_PCAP_PATH);
		PTF_ASSERT_EQUAL(writerDev.getFileName(), EXAMPLE_PCAP_WRITE_PATH);
		PTF_ASSERT_EQUAL(readerDev.getFileSize(), 3'812'643);
		pcpp::RawPacket rawPacket;
		int packetCount = 0;
		int ethCount = 0;
		int sllCount = 0;
		int ipCount = 0;
		int tcpCount = 0;
		int udpCount = 0;
		while (readerDev.getNextPacket(rawPacket))
		{
			packetCount++;
			pcpp::Packet packet(&rawPacket);
			if (packet.isPacketOfType(pcpp::Ethernet))
				ethCount++;
			if (packet.isPacketOfType(pcpp::SLL))
				sllCount++;
			if (packet.isPacketOfType(pcpp::IPv4))
				ipCount++;
			if (packet.isPacketOfType(pcpp::TCP))
				tcpCount++;
			if (packet.isPacketOfType(pcpp::UDP))
				udpCount++;

			PTF_ASSERT_TRUE(writerDev.writePacket(rawPacket));
		}

		// TODO: Fix defect where getStatistics() is shadowed in derived classes.
		auto rs = static_cast<pcpp::IPcapStatisticsProvider&>(readerDev).getStatistics();
		PTF_ASSERT_EQUAL((uint32_t)rs.packetsRecv, 4631);
		PTF_ASSERT_EQUAL((uint32_t)rs.packetsDrop, 0);

		pcpp::PcapStats readerStatistics;
		pcpp::PcapStats writerStatistics;

		readerDev.getStatistics(readerStatistics);
		PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 4631);
		PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

		writerDev.getStatistics(writerStatistics);
		PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsRecv, 4631);
		PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsDrop, 0);

		PTF_ASSERT_EQUAL(packetCount, 4631);
		PTF_ASSERT_EQUAL(ethCount, 4631);
		PTF_ASSERT_EQUAL(sllCount, 0);
		PTF_ASSERT_EQUAL(ipCount, 4631);
		PTF_ASSERT_EQUAL(tcpCount, 4492);
		PTF_ASSERT_EQUAL(udpCount, 139);

		readerDev.close();
		PTF_ASSERT_FALSE(readerDev.isOpened());
		writerDev.close();
		PTF_ASSERT_FALSE(writerDev.isOpened());
	}

	// Read and write packets in a bulk
	{
		pcpp::PcapFileReaderDevice readerDev(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(readerDev.open());
		PTF_ASSERT_TRUE(readerDev.isOpened());

		pcpp::RawPacketVector packetVec;
		int numOfPacketsRead = readerDev.getNextPackets(packetVec);
		PTF_ASSERT_EQUAL(numOfPacketsRead, 4631);
		PTF_ASSERT_EQUAL(packetVec.size(), numOfPacketsRead);

		pcpp::PcapFileWriterDevice writerDev(EXAMPLE_PCAP_WRITE_PATH);
		PTF_ASSERT_TRUE(writerDev.open());
		PTF_ASSERT_TRUE(writerDev.writePackets(packetVec));
		pcpp::PcapStats writerStatistics;
		writerDev.getStatistics(writerStatistics);
		PTF_ASSERT_EQUAL(writerStatistics.packetsRecv, numOfPacketsRead);
	}
}  // TestPcapFileReadWrite

PTF_TEST_CASE(TestPcapFileMicroPrecision)
{
	std::array<uint8_t, 16> testPayload = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };

	pcpp::RawPacket rawPacketMicro(testPayload.data(), testPayload.size(), timeval({ 1, 2 }),
	                               false);  // 1.000002000
	pcpp::RawPacket rawPacketNano(testPayload.data(), testPayload.size(), timespec({ 1, 1234 }),
	                              false);  // 1.000001234

	// Write micro precision file
	pcpp::PcapFileWriterDevice writerDevMicro(EXAMPLE_PCAP_MICRO_WRITE_PATH, pcpp::LINKTYPE_ETHERNET, false);
	PTF_ASSERT_EQUAL(writerDevMicro.getTimestampPrecision(), pcpp::FileTimestampPrecision::Microseconds, enumclass);
	PTF_ASSERT_TRUE(writerDevMicro.open());
	PTF_ASSERT_EQUAL(writerDevMicro.getTimestampPrecision(), pcpp::FileTimestampPrecision::Microseconds, enumclass);

	// File precision should remain Micro. Nano precision will be truncated to micro precision.
	PTF_ASSERT_TRUE(writerDevMicro.writePacket(rawPacketMicro));
	PTF_ASSERT_TRUE(writerDevMicro.writePacket(rawPacketNano));
	writerDevMicro.close();

	// Read micro precision file, both original and written
	for (auto const path : { EXAMPLE_PCAP_MICRO_PATH, EXAMPLE_PCAP_MICRO_WRITE_PATH })
	{
		// Read micro precision file
		pcpp::PcapFileReaderDevice readerDevMicro(path);
		PTF_ASSERT_EQUAL(readerDevMicro.getTimestampPrecision(), pcpp::FileTimestampPrecision::Unknown, enumclass);
		PTF_ASSERT_TRUE(readerDevMicro.open());
		PTF_ASSERT_EQUAL(readerDevMicro.getTimestampPrecision(), pcpp::FileTimestampPrecision::Microseconds, enumclass);

		pcpp::RawPacket readPacketNano2, readPacketMicro2;
		PTF_ASSERT_TRUE(readerDevMicro.getNextPacket(readPacketMicro2));
		PTF_ASSERT_EQUAL(readPacketMicro2.getPacketTimeStamp().tv_sec, 1);
		PTF_ASSERT_EQUAL(readPacketMicro2.getPacketTimeStamp().tv_nsec, 2000);

		PTF_ASSERT_TRUE(readerDevMicro.getNextPacket(readPacketNano2));
		PTF_ASSERT_EQUAL(readPacketNano2.getPacketTimeStamp().tv_sec, 1);
		PTF_ASSERT_EQUAL(readPacketNano2.getPacketTimeStamp().tv_nsec, 1000);
		readerDevMicro.close();
	}

	// Big endian pcap file
	{
		pcpp::PcapFileReaderDevice readerDevMicroBE(EXAMPLE_PCAP_MICRO_BIG_ENDIAN_PATH);
		PTF_ASSERT_EQUAL(readerDevMicroBE.getTimestampPrecision(), pcpp::FileTimestampPrecision::Unknown, enumclass);
		PTF_ASSERT_TRUE(readerDevMicroBE.open());
		PTF_ASSERT_EQUAL(readerDevMicroBE.getTimestampPrecision(), pcpp::FileTimestampPrecision::Microseconds,
		                 enumclass);

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(readerDevMicroBE.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_sec, 1'474'059'824);
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_nsec, 864'984'000);
	}
}  // TestPcapFileMicroPrecision

PTF_TEST_CASE(TestPcapFileNanoPrecision)
{
	std::array<uint8_t, 16> testPayload = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };

	pcpp::RawPacket rawPacketMicro(testPayload.data(), testPayload.size(), timeval({ 1, 2 }),
	                               false);  // 1.000002000
	pcpp::RawPacket rawPacketNano(testPayload.data(), testPayload.size(), timespec({ 1, 1234 }),
	                              false);  // 1.000001234

	// Write nano precision file
	pcpp::PcapFileWriterDevice writerDevNano(EXAMPLE_PCAP_NANO_WRITE_PATH, pcpp::LINKTYPE_ETHERNET, true);
	PTF_ASSERT_EQUAL(writerDevNano.getTimestampPrecision(), pcpp::FileTimestampPrecision::Nanoseconds, enumclass);
	PTF_ASSERT_TRUE(writerDevNano.open());
	PTF_ASSERT_EQUAL(writerDevNano.getTimestampPrecision(), pcpp::FileTimestampPrecision::Nanoseconds, enumclass);

	// File precision should remain Nano. Micro precision packet will be scaled to Nano precision.
	PTF_ASSERT_TRUE(writerDevNano.writePacket(rawPacketMicro));
	PTF_ASSERT_TRUE(writerDevNano.writePacket(rawPacketNano));
	writerDevNano.close();

	// Read nano precision file, both original and written
	for (auto const path : { EXAMPLE_PCAP_NANO_PATH, EXAMPLE_PCAP_NANO_WRITE_PATH })
	{
		pcpp::PcapFileReaderDevice readerDevNano(path);
		PTF_ASSERT_EQUAL(readerDevNano.getTimestampPrecision(), pcpp::FileTimestampPrecision::Unknown, enumclass);
		PTF_ASSERT_TRUE(readerDevNano.open());
		PTF_ASSERT_EQUAL(readerDevNano.getTimestampPrecision(), pcpp::FileTimestampPrecision::Nanoseconds, enumclass);

		pcpp::RawPacket readPacketNano, readPacketMicro;
		PTF_ASSERT_TRUE(readerDevNano.getNextPacket(readPacketMicro));
		PTF_ASSERT_EQUAL(readPacketMicro.getPacketTimeStamp().tv_sec, 1);
		PTF_ASSERT_EQUAL(readPacketMicro.getPacketTimeStamp().tv_nsec, 2000);

		PTF_ASSERT_TRUE(readerDevNano.getNextPacket(readPacketNano));
		PTF_ASSERT_EQUAL(readPacketNano.getPacketTimeStamp().tv_sec, 1);
		PTF_ASSERT_EQUAL(readPacketNano.getPacketTimeStamp().tv_nsec, 1234);
		readerDevNano.close();
	}

	// Big endian pcap file
	{
		pcpp::PcapFileReaderDevice readerDevNanoBE(EXAMPLE_PCAP_NANO_BIG_ENDIAN_PATH);
		PTF_ASSERT_EQUAL(readerDevNanoBE.getTimestampPrecision(), pcpp::FileTimestampPrecision::Unknown, enumclass);
		PTF_ASSERT_TRUE(readerDevNanoBE.open());
		PTF_ASSERT_EQUAL(readerDevNanoBE.getTimestampPrecision(), pcpp::FileTimestampPrecision::Nanoseconds, enumclass);

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(readerDevNanoBE.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_sec, 1'766'361'926);
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_nsec, 167'647'291);
	}
}  // TestPcapFileNanoPrecision

PTF_TEST_CASE(TestPcapFileReadAdv)
{
	SuppressLogs logSuppress;

	std::array<uint8_t, 5> packetData = { 0x1, 0x2, 0x3, 0x4, 0x5 };

	// Reopen after close
	{
		pcpp::RawPacket rawPacket, rawPacket2;
		pcpp::PcapFileReaderDevice reader(EXAMPLE2_PCAP_PATH);
		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket));

		reader.close();

		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket2));

		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), rawPacket2.getRawDataLen());
		PTF_ASSERT_BUF_COMPARE(rawPacket.getRawData(), rawPacket2.getRawData(), rawPacket.getRawDataLen());
	}

#ifdef USE_PCAP
	// Filter packets
	{
		constexpr int expectedTotalPacketCount = 4631;
		constexpr int expectedFilteredPacketCount = 1813;

		pcpp::PcapFileReaderDevice reader(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_TRUE(reader.setFilter("ip src 10.0.0.6"));

		pcpp::RawPacketVector rawPackets;

		PTF_ASSERT_EQUAL(reader.getNextPackets(rawPackets), expectedFilteredPacketCount);
		PTF_ASSERT_EQUAL(rawPackets.size(), expectedFilteredPacketCount);
		pcpp::PcapStats stats;
		reader.getStatistics(stats);
		PTF_ASSERT_EQUAL(stats.packetsRecv, expectedFilteredPacketCount);
		PTF_ASSERT_EQUAL(stats.packetsDrop, 0);

		reader.close();
		PTF_ASSERT_TRUE(reader.open());

		PTF_ASSERT_TRUE(reader.clearFilter());
		rawPackets.clear();

		PTF_ASSERT_EQUAL(reader.getNextPackets(rawPackets), expectedTotalPacketCount);
		PTF_ASSERT_EQUAL(rawPackets.size(), expectedTotalPacketCount);

		PTF_ASSERT_FALSE(reader.setFilter("invalid"));
	}
#endif

	// File already open
	{
		pcpp::PcapFileReaderDevice reader(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "File already opened");
	}

	// File doesn't exist
	{
		pcpp::PcapFileReaderDevice reader("file_does_not_exist.pcap");
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Cannot open pcap reader device for filename 'file_does_not_exist.pcap'");
	}

	// Empty file
	{
		TempFile pcapFile("pcap");
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Cannot read pcap file header");
	}

	// File content is shorter than a pcap header
	{
		TempFile pcapFile("pcap");
		pcapFile << 0xa1b2;
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Cannot read pcap file header");
		PTF_ASSERT_FALSE(reader.isOpened());
	}

	// Invalid magic number
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Magic, 0xdeadbeef }
        });
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(
		    pcpp::Logger::getInstance().getLastError(),
		    "File content is not pcap or byte order can't be determined. Detected magic number: 0xdeadbeef");
	}

	// Older pcap version
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::MajorVersion, 2 },
            { PcapHeaderParam::MinorVersion, 3 }
        });
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
	}

	// Invalid pcap version
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::MajorVersion, 1 }
        });
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Unsupported pcap file version: 1.4");
	}

	// Snapshot length is zero
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Snaplen, 0 }
        });
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Invalid snapshot length: 0");
	}

	// Snapshot length is too large
	{
		TempFile pcapFile("pcap");
		constexpr uint32_t LARGE_SNAPLEN = 1024 * 1024 + 1;
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Snaplen, LARGE_SNAPLEN }
        });
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_FALSE(reader.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Invalid snapshot length: " + std::to_string(LARGE_SNAPLEN));
	}

	// File with a header but no packets
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});
		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket));
	}

	// Unsupported link type
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::LinkType, 300 }
        });

		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, packetData.size() }
        });
		pcapFile << packetData;

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_EQUAL(reader.getLinkLayerType(), pcpp::LINKTYPE_INVALID, enum);

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getLinkLayerType(), pcpp::LINKTYPE_INVALID, enum);
	}

	// Zero timestamp
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});

		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::TimestampSec,  0                 },
		    { PcapPacketHeaderParam::TimestampUsec, 0                 },
		    { PcapPacketHeaderParam::Caplen,        packetData.size() }
        });
		pcapFile << packetData;

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_sec, 0);
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_nsec, 0);
	}

	// Invalid microseconds timestamp
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});

		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::TimestampUsec, 1'000'001 }
        });

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Invalid microsecond timestamp: 1000001");
	}

	// Invalid nanoseconds timestamp
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Magic, NSEC_TCPDUMP_MAGIC }
        });

		pcapFile << createPcapPacketHeader(
		    {
		        { PcapPacketHeaderParam::TimestampUsec, 1'000'000'001 }
        },
		    pcpp::FileTimestampPrecision::Nanoseconds);

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_EQUAL(reader.getTimestampPrecision(), pcpp::FileTimestampPrecision::Nanoseconds, enumclass);

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Invalid nanosecond timestamp: 1000000001");
	}

	// Snapshot length is smaller than packet length
	{
		constexpr uint32_t snapshotLen = 2;

		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Snaplen, snapshotLen }
        });

		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, packetData.size() }
        });
		pcapFile << packetData;

		std::array<uint8_t, snapshotLen> secondPacketData = { 0x11, 0x12 };
		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, secondPacketData.size() }
        });
		pcapFile << secondPacketData;

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;

		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), snapshotLen);
		PTF_ASSERT_BUF_COMPARE(rawPacket.getRawData(), packetData.data(), snapshotLen);

		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), snapshotLen);
		PTF_ASSERT_BUF_COMPARE(rawPacket.getRawData(), secondPacketData.data(), snapshotLen);
	}

	// Captured length is smaller than actual length
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});

		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, packetData.size()     },
		    { PcapPacketHeaderParam::Len,    packetData.size() + 1 }
        });
		pcapFile << packetData;

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), packetData.size());
		PTF_ASSERT_EQUAL(rawPacket.getFrameLength(), packetData.size() + 1);
	}

	// Captured length is larger than actual length
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});

		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, packetData.size() },
            { PcapPacketHeaderParam::Len,    1                 }
        });

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Packet captured length 5 exceeds packet length 1");
	}

	// Captured length is zero
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});
		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, 0 }
        });

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), 0);
		PTF_ASSERT_NULL(rawPacket.getRawData());
	}

	// Captured length is too large
	{
		constexpr uint32_t tooLargeCapturedLength = 256 * 1024 + 1;

		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Snaplen, tooLargeCapturedLength }
        });
		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, tooLargeCapturedLength },
		    { PcapPacketHeaderParam::Len,    tooLargeCapturedLength }
        });

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Packet captured length " + std::to_string(tooLargeCapturedLength) + " is suspiciously large");
	}

	// Incomplete packet header
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});
		pcapFile << 0x11 << 0x22;

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Failed to read packet metadata");
	}

	// Incomplete packet data
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});
		pcapFile << createPcapPacketHeader({});
		pcapFile << 0x11;

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Failed to read packet data");
	}
}  // TestPcapFileReadAdv

PTF_TEST_CASE(TestPcapFileWriteAdv)
{
	SuppressLogs logSuppress;

	std::array<uint8_t, 5> packetData = { 0x00, 0x01, 0x02, 0x03, 0x04 };
	pcpp::RawPacket rawPacket(packetData.data(), packetData.size(), timespec({ 1, 1234 }), false);

	// Reopen after close
	{
		TempFile pcapFile("pcap");
		pcapFile.close();
		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_TRUE(writer.open());
		PTF_ASSERT_TRUE(writer.writePacket(rawPacket));

		writer.close();

		PTF_ASSERT_TRUE(writer.open());
		PTF_ASSERT_TRUE(writer.writePacket(rawPacket));
	}

#ifdef USE_PCAP
	// Filter packets
	{
		constexpr int expectedTotalPacketCount = 4631;
		constexpr int expectedFilteredPacketCount = 1813;

		pcpp::RawPacketVector rawPackets;
		pcpp::PcapFileReaderDevice reader(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_EQUAL(reader.getNextPackets(rawPackets), expectedTotalPacketCount);

		TempFile pcapFile("pcap");
		pcapFile.close();
		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_TRUE(writer.open());

		PTF_ASSERT_TRUE(writer.setFilter("ip src 10.0.0.6"));
		PTF_ASSERT_FALSE(writer.writePackets(rawPackets));
		pcpp::PcapStats stats;
		writer.getStatistics(stats);
		PTF_ASSERT_EQUAL(stats.packetsRecv, expectedFilteredPacketCount);
		PTF_ASSERT_EQUAL(stats.packetsDrop, 0);

		PTF_ASSERT_FALSE(writer.setFilter("invalid"));
		writer.close();

		pcpp::PcapFileReaderDevice reader2(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader2.open());
		PTF_ASSERT_EQUAL(reader2.getNextPackets(rawPackets), expectedFilteredPacketCount);
	}
#endif

	// File already open
	{
		TempFile pcapFile("pcap");
		pcapFile.close();
		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_TRUE(writer.open());
		PTF_ASSERT_FALSE(writer.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "File already opened");
	}

	// Cannot open file for write
	{
		pcpp::PcapFileWriterDevice writer("/non/existent/directory/file.pcap");
		PTF_ASSERT_FALSE(writer.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Failed to open file: /non/existent/directory/file.pcap");
		PTF_ASSERT_FALSE(writer.open(true));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Failed to open file: /non/existent/directory/file.pcap");
	}

	// Write when file isn't open
	{
		TempFile pcapFile("pcap");
		pcapFile.close();
		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_FALSE(writer.writePacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "File is not open");
		pcpp::RawPacketVector rawPackets;
		PTF_ASSERT_FALSE(writer.writePackets(rawPackets));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "File is not open");
	}

	// Write packet with a different link type
	{
		TempFile pcapFile("pcap");
		pcapFile.close();
		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName(), pcpp::LINKTYPE_RAW);

		PTF_ASSERT_TRUE(writer.open());
		PTF_ASSERT_FALSE(writer.writePacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Cannot write a packet with a different link type");
	}
}  // TestPcapFileWriteAdv

PTF_TEST_CASE(TestPcapNgFilePrecision)
{
	std::array<uint8_t, 16> testPayload = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };
	pcpp::RawPacket rawPacketNano(testPayload.data(), testPayload.size(), timespec({ 1'722'196'160, 123'456'789 }),
	                              false);  // 1722196160.123456789

	pcpp::PcapNgFileWriterDevice writerDev(EXAMPLE_PCAPNG_NANO_PATH);
	PTF_ASSERT_TRUE(writerDev.open());
	PTF_ASSERT_TRUE(writerDev.writePacket(rawPacketNano));
	writerDev.close();

	pcpp::PcapNgFileReaderDevice readerDev(EXAMPLE_PCAPNG_NANO_PATH);
	PTF_ASSERT_TRUE(readerDev.open());
	pcpp::RawPacket readPacket;
	PTF_ASSERT_TRUE(readerDev.getNextPacket(readPacket));
	PTF_ASSERT_EQUAL(readPacket.getPacketTimeStamp().tv_sec, 1'722'196'160);
	PTF_ASSERT_EQUAL(readPacket.getPacketTimeStamp().tv_nsec, 123'456'789);
	readerDev.close();
}  // TestPcapNgFilePrecision

PTF_TEST_CASE(TestPcapNgFileSectionLength)
{
	// Section Length is the 8 bytes at offset 16 of the Section Header Block. The writer doesn't know the length
	// in advance, so it must stay -1 (not specified), also when metadata options are added to the header
	const std::array<uint8_t, 8> unspecifiedLength = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

	for (bool withMetadata : { false, true })
	{
		pcpp::PcapNgFileWriterDevice writerDev(EXAMPLE_PCAPNG_SECTION_LENGTH_PATH);
		if (withMetadata)
		{
			PTF_ASSERT_TRUE(writerDev.open("Linux", "x86", "app", "comment"));
		}
		else
		{
			PTF_ASSERT_TRUE(writerDev.open());
		}
		writerDev.close();

		std::ifstream file(EXAMPLE_PCAPNG_SECTION_LENGTH_PATH, std::ios::binary);
		std::array<char, 24> header = {};
		PTF_ASSERT_TRUE(static_cast<bool>(file.read(header.data(), header.size())));
		PTF_ASSERT_BUF_COMPARE(reinterpret_cast<const uint8_t*>(header.data()) + 16, unspecifiedLength.data(),
		                       unspecifiedLength.size());
	}
}  // TestPcapNgFileSectionLength

PTF_TEST_CASE(TestPcapNgSimplePacketBlockOverlongLength)
{
	pcpp::PcapNgFileReaderDevice readerDev("PcapExamples/SpbOverlongOriginalLength.pcapng");
	PTF_ASSERT_TRUE(readerDev.open());

	pcpp::RawPacket rawPacket;
	PTF_ASSERT_TRUE(readerDev.getNextPacket(rawPacket));
	// The SPB contains 64 packet bytes but claims original_packet_length=60000.
	// captured_length must be clamped to the bytes present in the block.
	PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), 64);
	PTF_ASSERT_EQUAL(rawPacket.getFrameLength(), 60000);
	readerDev.close();
}  // TestPcapNgSimplePacketBlockOverlongLength

PTF_TEST_CASE(TestPcapNgShortBlockLength)
{
	// block_total_length is too small for the fixed fields of the block, nothing may be read past it
	for (const auto* path :
	     { "PcapExamples/PcapNgShortSectionHeader.pcapng", "PcapExamples/PcapNgShortEnhancedPacket.pcapng" })
	{
		pcpp::PcapNgFileReaderDevice readerDev(path);
		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(readerDev.open());
		PTF_ASSERT_FALSE(readerDev.getNextPacket(rawPacket));
		readerDev.close();
	}
}  // TestPcapNgShortBlockLength

PTF_TEST_CASE(TestPcapNgUnknownLinkType)
{
	pcpp::PcapNgFileReaderDevice readerDev("PcapExamples/UnknownLinkType.pcapng");
	PTF_ASSERT_TRUE(readerDev.open());

	pcpp::RawPacket rawPacket;
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_TRUE(readerDev.getNextPacket(rawPacket));
	}
	PTF_ASSERT_EQUAL(rawPacket.getLinkLayerType(), pcpp::LINKTYPE_INVALID, enum);
	PTF_ASSERT_EQUAL(std::string(pcpp::linkLayerToString(rawPacket.getLinkLayerType())), "Invalid");

	// Serializing a packet with an unknown link type must not throw
	std::ostringstream oss;
	pcpp::JsonSerializer serializer(oss);
	pcpp::Packet parsedPacket(&rawPacket);
	parsedPacket.serialize(serializer);
	PTF_ASSERT_TRUE(oss.str().find("\"linkLayer\":65535") != std::string::npos);
	PTF_ASSERT_TRUE(oss.str().find("\"linkLayerName\":\"Invalid\"") != std::string::npos);
	readerDev.close();
}  // TestPcapNgUnknownLinkType

PTF_TEST_CASE(TestPcapSllFileReadWrite)
{
	pcpp::PcapFileReaderDevice readerDev(SLL_PCAP_PATH);
	pcpp::PcapFileWriterDevice writerDev(SLL_PCAP_WRITE_PATH, pcpp::LINKTYPE_LINUX_SLL);
	PTF_ASSERT_TRUE(readerDev.open());
	PTF_ASSERT_TRUE(writerDev.open());
	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	int sllCount = 0;
	int ethCount = 0;
	int ipCount = 0;
	int tcpCount = 0;
	int udpCount = 0;
	while (readerDev.getNextPacket(rawPacket))
	{
		packetCount++;
		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::Ethernet))
			ethCount++;
		if (packet.isPacketOfType(pcpp::SLL))
			sllCount++;
		if (packet.isPacketOfType(pcpp::IPv4))
			ipCount++;
		if (packet.isPacketOfType(pcpp::TCP))
			tcpCount++;
		if (packet.isPacketOfType(pcpp::UDP))
			udpCount++;

		PTF_ASSERT_TRUE(writerDev.writePacket(rawPacket));
	}

	pcpp::PcapStats readerStatistics;
	pcpp::PcapStats writerStatistics;

	readerDev.getStatistics(readerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 518);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

	writerDev.getStatistics(writerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsRecv, 518);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsDrop, 0);

	PTF_ASSERT_EQUAL(packetCount, 518);
	PTF_ASSERT_EQUAL(ethCount, 0);
	PTF_ASSERT_EQUAL(sllCount, 518);
	PTF_ASSERT_EQUAL(ipCount, 510);
	PTF_ASSERT_EQUAL(tcpCount, 483);
	PTF_ASSERT_EQUAL(udpCount, 28);

	readerDev.close();
	writerDev.close();
}  // TestPcapSllFileReadWrite

PTF_TEST_CASE(TestPcapSll2FileReadWrite)
{
	pcpp::PcapFileReaderDevice readerDev(SLL2_PCAP_PATH);
	pcpp::PcapFileWriterDevice writerDev(SLL2_PCAP_WRITE_PATH, pcpp::LINKTYPE_LINUX_SLL2);
	PTF_ASSERT_TRUE(readerDev.open());
	PTF_ASSERT_TRUE(writerDev.open());
	PTF_ASSERT_EQUAL(writerDev.getLinkLayerType(), pcpp::LINKTYPE_LINUX_SLL2, enum);
	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	int sll2Count = 0;
	int ipCount = 0;

	while (readerDev.getNextPacket(rawPacket))
	{
		packetCount++;
		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::SLL2))
			sll2Count++;
		if (packet.isPacketOfType(pcpp::IP))
			ipCount++;

		PTF_ASSERT_TRUE(writerDev.writePacket(rawPacket));
	}

	pcpp::PcapStats readerStatistics;

	readerDev.getStatistics(readerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 3);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

	pcpp::PcapStats writerStatistics;
	writerDev.getStatistics(writerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsRecv, 3);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsDrop, 0);
	writerDev.close();

	PTF_ASSERT_EQUAL(packetCount, 3);
	PTF_ASSERT_EQUAL(sll2Count, 3);
	PTF_ASSERT_EQUAL(ipCount, 3);

	readerDev.close();
}  // TestPcapSll2FileReadWrite

PTF_TEST_CASE(TestPcapRawIPFileReadWrite)
{
	pcpp::PcapFileReaderDevice readerDev(RAW_IP_PCAP_PATH);
	pcpp::PcapFileWriterDevice writerDev(RAW_IP_PCAP_WRITE_PATH, pcpp::LINKTYPE_DLT_RAW1);
	pcpp::PcapNgFileWriterDevice writerNgDev(RAW_IP_PCAPNG_PATH);
	PTF_ASSERT_TRUE(readerDev.open());
	PTF_ASSERT_TRUE(writerDev.open());
	PTF_ASSERT_EQUAL(writerDev.getLinkLayerType(), pcpp::LINKTYPE_RAW, enum);
	PTF_ASSERT_TRUE(writerNgDev.open());
	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	int ethCount = 0;
	int ipv4Count = 0;
	int ipv6Count = 0;
	int tcpCount = 0;
	int udpCount = 0;
	while (readerDev.getNextPacket(rawPacket))
	{
		packetCount++;
		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::Ethernet))
			ethCount++;
		if (packet.isPacketOfType(pcpp::IPv4))
			ipv4Count++;
		if (packet.isPacketOfType(pcpp::IPv6))
			ipv6Count++;
		if (packet.isPacketOfType(pcpp::TCP))
			tcpCount++;
		if (packet.isPacketOfType(pcpp::UDP))
			udpCount++;

		writerDev.writePacket(rawPacket);
		writerNgDev.writePacket(rawPacket);
	}

	pcpp::PcapStats readerStatistics;
	pcpp::PcapStats writerStatistics;
	pcpp::PcapStats writerNgStatistics;

	readerDev.getStatistics(readerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 100);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

	writerDev.getStatistics(writerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsRecv, 100);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsDrop, 0);

	writerNgDev.getStatistics(writerNgStatistics);
	PTF_ASSERT_EQUAL((uint32_t)writerNgStatistics.packetsRecv, 100);
	PTF_ASSERT_EQUAL((uint32_t)writerNgStatistics.packetsDrop, 0);

	PTF_ASSERT_EQUAL(packetCount, 100);
	PTF_ASSERT_EQUAL(ethCount, 0);
	PTF_ASSERT_EQUAL(ipv4Count, 50);
	PTF_ASSERT_EQUAL(ipv6Count, 50);
	PTF_ASSERT_EQUAL(tcpCount, 92);
	PTF_ASSERT_EQUAL(udpCount, 8);

	readerDev.close();
	writerDev.close();
	writerNgDev.close();
}  // TestPcapRawIPFileReadWrite

PTF_TEST_CASE(TestPcapFileAppend)
{
	std::array<uint8_t, 5> packetData = { 0x00, 0x01, 0x02, 0x03, 0x04 };
	pcpp::RawPacket rawPacket(packetData.data(), packetData.size(), timespec({ 1, 1234 }), false);

	// File does not exist
	{
		TempFile pcapFile("pcap", "", false);

		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_TRUE(writer.open(true));
		PTF_ASSERT_TRUE(writer.writePacket(rawPacket));
		writer.flush();

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
		pcpp::RawPacket rawPacket2;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket2));
		PTF_ASSERT_BUF_COMPARE_S(rawPacket2.getRawData(), rawPacket2.getRawDataLen(), packetData.data(),
		                         packetData.size());
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket2));
	}

	// Empty file
	{
		TempFile pcapFile("pcap");
		pcapFile.close();

		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_TRUE(writer.open(true));
		PTF_ASSERT_TRUE(writer.writePacket(rawPacket));
		writer.flush();

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
		pcpp::RawPacket rawPacket2;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket2));
		PTF_ASSERT_BUF_COMPARE_S(rawPacket2.getRawData(), rawPacket2.getRawDataLen(), packetData.data(),
		                         packetData.size());
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket2));
	}

	// File with header and no packets
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});
		pcapFile.close();

		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_TRUE(writer.open(true));
		PTF_ASSERT_TRUE(writer.writePacket(rawPacket));
		writer.flush();

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
		pcpp::RawPacket rawPacket2;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket2));
		PTF_ASSERT_BUF_COMPARE_S(rawPacket2.getRawData(), rawPacket2.getRawDataLen(), packetData.data(),
		                         packetData.size());
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket2));
	}

	// File with packets
	{
		std::array<uint8_t, 5> anotherPacketData = { 0x05, 0x06, 0x07, 0x08, 0x09 };
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({});
		pcapFile << createPcapPacketHeader({
		    { PcapPacketHeaderParam::Caplen, 5 }
        });
		pcapFile << anotherPacketData;
		pcapFile.close();

		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());
		PTF_ASSERT_TRUE(writer.open(true));
		PTF_ASSERT_TRUE(writer.writePacket(rawPacket));
		writer.flush();

		pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
		PTF_ASSERT_TRUE(reader.open());
		pcpp::RawPacket rawPacket2;
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket2));
		PTF_ASSERT_BUF_COMPARE_S(rawPacket2.getRawData(), rawPacket2.getRawDataLen(), anotherPacketData.data(),
		                         anotherPacketData.size());
		PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket2));
		PTF_ASSERT_BUF_COMPARE_S(rawPacket2.getRawData(), rawPacket2.getRawDataLen(), packetData.data(),
		                         packetData.size());
		PTF_ASSERT_FALSE(reader.getNextPacket(rawPacket2));
	}

	// Malformed file header
	{
		TempFile pcapFile("pcap");
		pcapFile << 0x01 << 0x02;
		pcapFile.close();

		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());

		SuppressLogs logSuppress;
		PTF_ASSERT_FALSE(writer.open(true));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Cannot read pcap file header. File may be malformed or not a pcap file");
		PTF_ASSERT_FALSE(writer.isOpened());
	}

	// Precision mismatch
	{
		TempFile pcapFile("pcap");
		// File with nanoseconds precision
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Magic, NSEC_TCPDUMP_MAGIC }
        });
		pcapFile.close();

		// Create the device with microseconds precision
		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());

		SuppressLogs logSuppress;
		PTF_ASSERT_FALSE(writer.open(true));
		PTF_ASSERT_EQUAL(
		    pcpp::Logger::getInstance().getLastError(),
		    "Existing file precision (Nanoseconds) does not match the requested device precision (Microseconds)");
	}

	// Link type mismatch
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::LinkType, pcpp::LINKTYPE_C_HDLC }
        });
		pcapFile.close();

		// Create the device with the default link type (Ethernet)
		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());

		SuppressLogs logSuppress;
		PTF_ASSERT_FALSE(writer.open(true));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Existing file link type does not match the requested device link type");
	}

	// Unsupported magic number
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::Magic, 1234 }
        });
		pcapFile.close();

		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());

		SuppressLogs logSuppress;
		PTF_ASSERT_FALSE(writer.open(true));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Cannot read pcap file header. Unsupported format or invalid magic number: 0x4d2");
	}

	// Unsupported version
	{
		TempFile pcapFile("pcap");
		pcapFile << createPcapHeader({
		    { PcapHeaderParam::MajorVersion, 5 }
        });
		pcapFile.close();

		pcpp::PcapFileWriterDevice writer(pcapFile.getFileName());

		SuppressLogs logSuppress;
		PTF_ASSERT_FALSE(writer.open(true));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Unsupported pcap file version");
	}

	// All magic numbers - micro/nano precision and little/big endian
	{
		std::vector<std::tuple<uint32_t, bool, bool>> magicNumberVariations = {
			{ TCPDUMP_MAGIC,              false, false },
			{ TCPDUMP_MAGIC_SWAPPED,      false, true  },
			{ NSEC_TCPDUMP_MAGIC,         true,  false },
			{ NSEC_TCPDUMP_MAGIC_SWAPPED, true,  true  }
		};

		for (auto const& magicNumberVariation : magicNumberVariations)
		{
			TempFile pcapFile("pcap");
			pcapFile << createPcapHeader(
			    {
			        { PcapHeaderParam::Magic, std::get<0>(magicNumberVariation) }
            },
			    std::get<2>(magicNumberVariation));
			pcapFile.close();

			pcpp::PcapFileWriterDevice writer(pcapFile.getFileName(), pcpp::LINKTYPE_ETHERNET,
			                                  std::get<1>(magicNumberVariation));
			PTF_ASSERT_TRUE(writer.open(true));
			PTF_ASSERT_TRUE(writer.writePacket(rawPacket));
			writer.flush();

			pcpp::PcapFileReaderDevice reader(pcapFile.getFileName());
			PTF_ASSERT_TRUE(reader.open());
			pcpp::RawPacket rawPacket2;
			PTF_ASSERT_TRUE(reader.getNextPacket(rawPacket2));
			PTF_ASSERT_EQUAL(rawPacket2.getPacketTimeStamp().tv_sec, 1);
			auto expectedNsec = std::get<1>(magicNumberVariation) ? 1234 : 1000;
			PTF_ASSERT_EQUAL(rawPacket2.getPacketTimeStamp().tv_nsec, expectedNsec);
			PTF_ASSERT_BUF_COMPARE_S(rawPacket2.getRawData(), rawPacket2.getRawDataLen(), packetData.data(),
			                         packetData.size());
		}
	}
}  // TestPcapFileAppend

PTF_TEST_CASE(TestPcapNgFileReadWrite)
{
	pcpp::PcapNgFileReaderDevice readerDev(EXAMPLE_PCAPNG_PATH);
	pcpp::PcapNgFileWriterDevice writerDev(EXAMPLE_PCAPNG_WRITE_PATH);
	pcpp::PcapNgFileWriterDevice writerCompressDev(EXAMPLE_PCAPNG_ZSTD_WRITE_PATH, 5);
	PTF_ASSERT_TRUE(readerDev.open());
	PTF_ASSERT_TRUE(writerDev.open());
	PTF_ASSERT_TRUE(writerCompressDev.open());
	PTF_ASSERT_EQUAL(readerDev.getFileName(), EXAMPLE_PCAPNG_PATH);
	PTF_ASSERT_EQUAL(writerDev.getFileName(), EXAMPLE_PCAPNG_WRITE_PATH);
	PTF_ASSERT_EQUAL(writerCompressDev.getFileName(), EXAMPLE_PCAPNG_ZSTD_WRITE_PATH);
	PTF_ASSERT_EQUAL(readerDev.getFileSize(), 20704);
	PTF_ASSERT_EQUAL(readerDev.getOS(), "Mac OS X 10.10.4, build 14E46 (Darwin 14.4.0)");
	PTF_ASSERT_EQUAL(readerDev.getCaptureApplication(), "Dumpcap 1.12.6 (v1.12.6-0-gee1fce6 from master-1.12)");
	PTF_ASSERT_EQUAL(readerDev.getCaptureFileComment(), "");
	PTF_ASSERT_EQUAL(readerDev.getHardware(), "");
	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	int ethLinkLayerCount = 0;
	int nullLinkLayerCount = 0;
	int otherLinkLayerCount = 0;
	int ethCount = 0;
	int nullLoopbackCount = 0;
	int ipCount = 0;
	int tcpCount = 0;
	int udpCount = 0;
	while (readerDev.getNextPacket(rawPacket))
	{
		packetCount++;

		pcpp::LinkLayerType linkType = rawPacket.getLinkLayerType();
		if (linkType == pcpp::LINKTYPE_ETHERNET)
			ethLinkLayerCount++;
		else if (linkType == pcpp::LINKTYPE_NULL)
			nullLinkLayerCount++;
		else
			otherLinkLayerCount++;

		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::Ethernet))
			ethCount++;
		if (packet.isPacketOfType(pcpp::NULL_LOOPBACK))
			nullLoopbackCount++;
		if (packet.isPacketOfType(pcpp::IPv4))
			ipCount++;
		if (packet.isPacketOfType(pcpp::TCP))
			tcpCount++;
		if (packet.isPacketOfType(pcpp::UDP))
			udpCount++;

		PTF_ASSERT_TRUE(writerDev.writePacket(rawPacket));
		PTF_ASSERT_TRUE(writerCompressDev.writePacket(rawPacket));
	}

	pcpp::PcapStats readerStatistics;
	pcpp::PcapStats writerStatistics;

	readerDev.getStatistics(readerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 64);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

	writerDev.getStatistics(writerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsRecv, 64);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsDrop, 0);

	writerCompressDev.getStatistics(writerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsRecv, 64);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsDrop, 0);

	PTF_ASSERT_EQUAL(packetCount, 64);
	PTF_ASSERT_EQUAL(ethLinkLayerCount, 62);
	PTF_ASSERT_EQUAL(nullLinkLayerCount, 2);
	PTF_ASSERT_EQUAL(otherLinkLayerCount, 0);
	PTF_ASSERT_EQUAL(ethCount, 62);
	PTF_ASSERT_EQUAL(nullLoopbackCount, 2);
	PTF_ASSERT_EQUAL(ipCount, 64);
	PTF_ASSERT_EQUAL(tcpCount, 32);
	PTF_ASSERT_EQUAL(udpCount, 32);

	readerDev.close();
	writerDev.close();
	writerCompressDev.close();

}  // TestPcapNgFileReadWrite

PTF_TEST_CASE(TestPcapNgZstdCompressionLevels)
{
#ifdef USE_Z_STD
	// If the compression level is silently ignored, low and high levels
	// produce identical output sizes. PcapPlusPlus exposes levels 0-10,
	// which the zstd wrapper maps to zstd's native 1-22 range. Test three
	// points to verify the level scales monotonically, not just that the
	// endpoints differ.
	std::array<int, 3> sizes = { 0, 0, 0 };
	const std::array<int, 3> levels = { 1, 5, 10 };
	for (int i = 0; i < 3; i++)
	{
		pcpp::PcapNgFileReaderDevice readerDev(EXAMPLE2_PCAPNG_PATH);
		PTF_ASSERT_TRUE(readerDev.open());

		pcpp::PcapNgFileWriterDevice writerDev(EXAMPLE_PCAPNG_ZSTD_LEVELS_WRITE_PATH, levels[i]);
		PTF_ASSERT_TRUE(writerDev.open());

		pcpp::RawPacket rawPacket;
		while (readerDev.getNextPacket(rawPacket))
		{
			PTF_ASSERT_TRUE(writerDev.writePacket(rawPacket));
		}
		readerDev.close();
		writerDev.close();

		sizes[i] = getFileLength(EXAMPLE_PCAPNG_ZSTD_LEVELS_WRITE_PATH);
	}
	PTF_ASSERT_GREATER_THAN(sizes[0], sizes[1]);
	PTF_ASSERT_GREATER_THAN(sizes[1], sizes[2]);
#else
	PTF_SKIP_TEST("Zstd is not configured");
#endif
}  // TestPcapNgZstdCompressionLevels

PTF_TEST_CASE(TestPcapNgFileReadWriteAdv)
{
	pcpp::PcapNgFileReaderDevice readerDev(EXAMPLE2_PCAPNG_PATH);

	// negative tests
	readerDev.close();
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_EQUAL(readerDev.getOS(), "");
	}
	// --------------

	PTF_ASSERT_TRUE(readerDev.open());
	PTF_ASSERT_EQUAL(readerDev.getOS(), "Linux 3.18.1-1-ARCH");
	PTF_ASSERT_EQUAL(readerDev.getCaptureApplication(), "Dumpcap (Wireshark) 1.99.1 (Git Rev Unknown from unknown)");
	PTF_ASSERT_EQUAL(
	    readerDev.getCaptureFileComment(),
	    "CLIENT_RANDOM E39B5BF4903C68684E8512FB2F60213E9EE843A0810B4982B607914D8092D482 95A5D39B02693BC1FB39254B179E9293007F6D37C66172B1EE4EF0D5E25CE1DABE878B6143DC3B266883E51A75E99DF9                                                   ");
	PTF_ASSERT_EQUAL(readerDev.getHardware(), "");

	pcpp::PcapNgFileWriterDevice writerDev(EXAMPLE2_PCAPNG_WRITE_PATH);
	pcpp::PcapNgFileWriterDevice writerCompressDev(EXAMPLE2_PCAPNG_ZSTD_WRITE_PATH, 5);

	// negative tests
	writerDev.close();
	writerCompressDev.close();
	// --------------

	PTF_ASSERT_TRUE(writerDev.open(readerDev.getOS(), "My Hardware", readerDev.getCaptureApplication(),
	                               "This is a comment in a pcap-ng file"));
	PTF_ASSERT_TRUE(writerCompressDev.open(readerDev.getOS(), "My Hardware", readerDev.getCaptureApplication(),
	                                       "This is a comment in a pcap-ng file"));

	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	int capLenNotMatchOrigLen = 0;
	int ethCount = 0;
	int sllCount = 0;
	int ip4Count = 0;
	int ip6Count = 0;
	int tcpCount = 0;
	int udpCount = 0;
	int httpCount = 0;
	int commentCount = 0;
	std::string pktComment;

	while (readerDev.getNextPacket(rawPacket, pktComment))
	{
		packetCount++;

		if (rawPacket.getRawDataLen() != rawPacket.getFrameLength())
			capLenNotMatchOrigLen++;

		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::Ethernet))
			ethCount++;
		if (packet.isPacketOfType(pcpp::SLL))
			sllCount++;
		if (packet.isPacketOfType(pcpp::IPv4))
			ip4Count++;
		if (packet.isPacketOfType(pcpp::IPv6))
			ip6Count++;
		if (packet.isPacketOfType(pcpp::TCP))
			tcpCount++;
		if (packet.isPacketOfType(pcpp::UDP))
			udpCount++;
		if (packet.isPacketOfType(pcpp::HTTP))
			httpCount++;

		if (pktComment != "")
		{
			PTF_ASSERT_EQUAL(pktComment.compare(0, 8, "Packet #"), 0, ptr);
			commentCount++;
		}

		PTF_ASSERT_TRUE(writerDev.writePacket(rawPacket, pktComment));
		PTF_ASSERT_TRUE(writerCompressDev.writePacket(rawPacket, pktComment));
	}

	PTF_ASSERT_EQUAL(packetCount, 159);
	PTF_ASSERT_EQUAL(capLenNotMatchOrigLen, 39);
	PTF_ASSERT_EQUAL(ethCount, 59);
	PTF_ASSERT_EQUAL(sllCount, 100);
	PTF_ASSERT_EQUAL(ip4Count, 155);
	PTF_ASSERT_EQUAL(ip6Count, 4);
	PTF_ASSERT_EQUAL(tcpCount, 159);
	PTF_ASSERT_EQUAL(udpCount, 0);
	PTF_ASSERT_EQUAL(httpCount, 1);
	PTF_ASSERT_EQUAL(commentCount, 100);

	pcpp::PcapStats readerStatistics;
	pcpp::PcapStats writerStatistics;

	readerDev.getStatistics(readerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 159);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

	writerDev.getStatistics(writerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsRecv, 159);
	PTF_ASSERT_EQUAL((uint32_t)writerStatistics.packetsDrop, 0);

	readerDev.close();
	writerDev.close();
	writerCompressDev.close();

	// -------

	pcpp::PcapNgFileReaderDevice readerDevCompress(EXAMPLE2_PCAPNG_ZSTD_WRITE_PATH);
	pcpp::PcapNgFileReaderDevice readerDev2(EXAMPLE2_PCAPNG_WRITE_PATH);
	pcpp::PcapNgFileReaderDevice readerDev3(EXAMPLE2_PCAPNG_PATH);

	PTF_ASSERT_TRUE(readerDevCompress.open());
	PTF_ASSERT_TRUE(readerDev2.open());
	PTF_ASSERT_TRUE(readerDev3.open());

	PTF_ASSERT_EQUAL(readerDevCompress.getOS(), "Linux 3.18.1-1-ARCH\0");
	PTF_ASSERT_EQUAL(readerDevCompress.getCaptureApplication(),
	                 "Dumpcap (Wireshark) 1.99.1 (Git Rev Unknown from unknown)");
	PTF_ASSERT_EQUAL(readerDevCompress.getCaptureFileComment(), "This is a comment in a pcap-ng file");
	PTF_ASSERT_EQUAL(readerDevCompress.getHardware(), "My Hardware");

	PTF_ASSERT_EQUAL(readerDev2.getOS(), "Linux 3.18.1-1-ARCH\0");
	PTF_ASSERT_EQUAL(readerDev2.getCaptureApplication(), "Dumpcap (Wireshark) 1.99.1 (Git Rev Unknown from unknown)");
	PTF_ASSERT_EQUAL(readerDev2.getCaptureFileComment(), "This is a comment in a pcap-ng file");
	PTF_ASSERT_EQUAL(readerDev2.getHardware(), "My Hardware");

	packetCount = 0;
	ethCount = 0;
	sllCount = 0;
	ip4Count = 0;
	ip6Count = 0;
	tcpCount = 0;
	udpCount = 0;
	httpCount = 0;
	commentCount = 0;

	pcpp::RawPacket rawPacket2, rawPacketCompress;

	while (readerDev2.getNextPacket(rawPacket, pktComment))
	{
		packetCount++;
		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::Ethernet))
			ethCount++;
		if (packet.isPacketOfType(pcpp::SLL))
			sllCount++;
		if (packet.isPacketOfType(pcpp::IPv4))
			ip4Count++;
		if (packet.isPacketOfType(pcpp::IPv6))
			ip6Count++;
		if (packet.isPacketOfType(pcpp::TCP))
			tcpCount++;
		if (packet.isPacketOfType(pcpp::UDP))
			udpCount++;
		if (packet.isPacketOfType(pcpp::HTTP))
			httpCount++;

		if (pktComment != "")
		{
			PTF_ASSERT_EQUAL(pktComment.compare(0, 8, "Packet #"), 0, ptr);
			commentCount++;
		}

		readerDev3.getNextPacket(rawPacket2);
		readerDevCompress.getNextPacket(rawPacketCompress);

		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), rawPacket2.getRawDataLen());
		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), rawPacketCompress.getRawDataLen());

		PTF_ASSERT_EQUAL(rawPacket.getLinkLayerType(), rawPacket2.getLinkLayerType(), enum);
		PTF_ASSERT_EQUAL(rawPacket.getLinkLayerType(), rawPacketCompress.getLinkLayerType(), enum);

		PTF_ASSERT_EQUAL(rawPacket.getFrameLength(), rawPacket2.getFrameLength());
		PTF_ASSERT_EQUAL(rawPacket.getFrameLength(), rawPacketCompress.getFrameLength());

		timespec packet1_timestamp = rawPacket.getPacketTimeStamp();
		timespec packet2_timestamp = rawPacket2.getPacketTimeStamp();
		timespec packetCompress_timestamp = rawPacketCompress.getPacketTimeStamp();
		if (packet1_timestamp.tv_sec < packet2_timestamp.tv_sec)
		{
			uint64_t timeDiff = (uint64_t)(packet2_timestamp.tv_sec - packet1_timestamp.tv_sec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 2);
		}
		else
		{
			uint64_t timeDiff = (uint64_t)(packet1_timestamp.tv_sec - packet2_timestamp.tv_sec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 2);
		}

		if (packet1_timestamp.tv_nsec < packet2_timestamp.tv_nsec)
		{
			uint64_t timeDiff = (uint64_t)(packet2_timestamp.tv_nsec - packet1_timestamp.tv_nsec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 100'000);
		}
		else
		{
			uint64_t timeDiff = (uint64_t)(packet1_timestamp.tv_nsec - packet2_timestamp.tv_nsec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 100'000);
		}

		if (packet1_timestamp.tv_sec < packetCompress_timestamp.tv_sec)
		{
			uint64_t timeDiff = (uint64_t)(packetCompress_timestamp.tv_sec - packet1_timestamp.tv_sec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 2);
		}
		else
		{
			uint64_t timeDiff = (uint64_t)(packet1_timestamp.tv_sec - packetCompress_timestamp.tv_sec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 2);
		}

		if (packet1_timestamp.tv_nsec < packetCompress_timestamp.tv_nsec)
		{
			uint64_t timeDiff = (uint64_t)(packetCompress_timestamp.tv_nsec - packet1_timestamp.tv_nsec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 100'000);
		}
		else
		{
			uint64_t timeDiff = (uint64_t)(packet1_timestamp.tv_nsec - packetCompress_timestamp.tv_nsec);
			PTF_ASSERT_LOWER_THAN(timeDiff, 100'000);
		}
	}

	PTF_ASSERT_EQUAL(packetCount, 159);
	PTF_ASSERT_EQUAL(ethCount, 59);
	PTF_ASSERT_EQUAL(sllCount, 100);
	PTF_ASSERT_EQUAL(ip4Count, 155);
	PTF_ASSERT_EQUAL(ip6Count, 4);
	PTF_ASSERT_EQUAL(tcpCount, 159);
	PTF_ASSERT_EQUAL(udpCount, 0);
	PTF_ASSERT_EQUAL(httpCount, 1);
	PTF_ASSERT_EQUAL(commentCount, 100);

	readerDevCompress.close();
	readerDev2.close();
	readerDev3.close();

	// For now appends are not fully supported with compressed pcapng files
	pcpp::PcapNgFileWriterDevice appendDev(EXAMPLE2_PCAPNG_WRITE_PATH);
	PTF_ASSERT_TRUE(appendDev.open(true));

	PTF_ASSERT_TRUE(appendDev.writePacket(rawPacket2, "Additional packet #1"));
	PTF_ASSERT_TRUE(appendDev.writePacket(rawPacket2, "Additional packet #2"));

	appendDev.close();

	pcpp::PcapNgFileReaderDevice readerDev4(EXAMPLE2_PCAPNG_WRITE_PATH);
	PTF_ASSERT_TRUE(readerDev4.open());

	packetCount = 0;

	while (readerDev4.getNextPacket(rawPacket, pktComment))
	{
		packetCount++;
	}

	PTF_ASSERT_EQUAL(packetCount, 161);

	// ------- IFileReaderDevice::getReader() Factory

	// copy the .zstd file to a similar file with .zst extension
	std::ifstream zstdFile(EXAMPLE2_PCAPNG_ZSTD_WRITE_PATH, std::ios::binary);
	std::ofstream zstFile(EXAMPLE2_PCAPNG_ZST_WRITE_PATH, std::ios::binary);
	zstFile << zstdFile.rdbuf();
	zstdFile.close();
	zstFile.close();

	pcpp::IFileReaderDevice* genericReader = pcpp::IFileReaderDevice::getReader(EXAMPLE2_PCAP_PATH);
	FileReaderTeardown genericReaderTeardown1(genericReader);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapFileReaderDevice*>(genericReader));
	PTF_ASSERT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(genericReader));

	genericReader = pcpp::IFileReaderDevice::getReader(EXAMPLE2_PCAPNG_PATH);
	FileReaderTeardown genericReaderTeardown2(genericReader);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(genericReader));

	genericReader = pcpp::IFileReaderDevice::getReader(EXAMPLE_PCAPNG_ZSTD_WRITE_PATH);
	FileReaderTeardown genericReaderTeardown3(genericReader);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(genericReader));
	PTF_ASSERT_TRUE(genericReader->open());

	genericReader = pcpp::IFileReaderDevice::getReader(EXAMPLE2_PCAPNG_ZST_WRITE_PATH);
	FileReaderTeardown genericReaderTeardown4(genericReader);
	PTF_ASSERT_NOT_NULL(dynamic_cast<pcpp::PcapNgFileReaderDevice*>(genericReader));
	PTF_ASSERT_TRUE(genericReader->open());

	genericReader->close();

	// -------

#ifdef USE_PCAP
	pcpp::PcapNgFileReaderDevice readerDev5(EXAMPLE2_PCAPNG_PATH);
	PTF_ASSERT_TRUE(readerDev5.open());
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(readerDev5.setFilter("bla bla bla"));
	}
	PTF_ASSERT_TRUE(readerDev5.setFilter("src net 130.217.250.129"));

	pcpp::PcapNgFileWriterDevice writerDev2(EXAMPLE2_PCAPNG_WRITE_PATH);
	PTF_ASSERT_TRUE(writerDev2.open(true));
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(writerDev2.setFilter("bla bla bla"));
	}
	PTF_ASSERT_TRUE(writerDev2.setFilter("dst port 35938"));

	pcpp::PcapNgFileWriterDevice writerCompressDev2(EXAMPLE2_PCAPNG_ZSTD_WRITE_PATH, 5);
	PTF_ASSERT_TRUE(writerCompressDev2.open());  // Do not try append mode on compressed files!!!
	{
		SuppressLogs suppressLogs;
		PTF_ASSERT_FALSE(writerCompressDev2.setFilter("bla bla bla"));
	}
	PTF_ASSERT_TRUE(writerCompressDev2.setFilter("dst port 35938"));

	int filteredReadPacketCount = 0;
	int filteredWritePacketCount = 0, filteredCompressWritePacketCount = 0;

	while (readerDev5.getNextPacket(rawPacket, pktComment))
	{
		filteredReadPacketCount++;
		if (writerDev2.writePacket(rawPacket))
			filteredWritePacketCount++;
		if (writerCompressDev2.writePacket(rawPacket))
			filteredCompressWritePacketCount++;
	}

	PTF_ASSERT_EQUAL(filteredReadPacketCount, 14);
	PTF_ASSERT_EQUAL(filteredWritePacketCount, 3);
	PTF_ASSERT_EQUAL(filteredCompressWritePacketCount, 3);

	writerCompressDev2.close();
	readerDev5.close();
	writerDev2.close();
#endif
}  // TestPcapNgFileReadWriteAdv

PTF_TEST_CASE(TestPcapNgFileTooManyInterfaces)
{
	pcpp::PcapNgFileReaderDevice readerDev(EXAMPLE_PCAPNG_INTERFACES_PATH);
	PTF_ASSERT_TRUE(readerDev.open());
	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	{
		SuppressLogs suppressLogs;
		while (readerDev.getNextPacket(rawPacket))
		{
			packetCount++;
			PTF_ASSERT_EQUAL(rawPacket.getLinkLayerType(), pcpp::LINKTYPE_INVALID, enum);
			const timespec timestamp = rawPacket.getPacketTimeStamp();
			PTF_ASSERT_EQUAL(timestamp.tv_sec, 0);
			PTF_ASSERT_EQUAL(timestamp.tv_nsec, 0);
		}
	}
	PTF_ASSERT_EQUAL(packetCount, 1);
	readerDev.close();
}  // TestPcapNgFileTooManyInterfaces

PTF_TEST_CASE(TestPcapFileReadLinkTypeIPv6)
{
	pcpp::PcapFileReaderDevice readerDev(EXAMPLE_LINKTYPE_IPV6);
	PTF_ASSERT_TRUE(readerDev.open());
	PTF_ASSERT_TRUE(readerDev.isOpened());
	PTF_ASSERT_EQUAL(readerDev.getFileSize(), 120);
	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	int ethCount = 0;
	int ipCount = 0;
	int tcpCount = 0;
	int udpCount = 0;
	while (readerDev.getNextPacket(rawPacket))
	{
		packetCount++;
		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::Ethernet))
			ethCount++;
		if (packet.isPacketOfType(pcpp::IPv6))
			ipCount++;
		if (packet.isPacketOfType(pcpp::TCP))
			tcpCount++;
		if (packet.isPacketOfType(pcpp::UDP))
			udpCount++;
	}

	pcpp::PcapStats readerStatistics;

	readerDev.getStatistics(readerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 1);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

	PTF_ASSERT_EQUAL(packetCount, 1);
	PTF_ASSERT_EQUAL(ethCount, 0);
	PTF_ASSERT_EQUAL(ipCount, 1);
	PTF_ASSERT_EQUAL(tcpCount, 1);
	PTF_ASSERT_EQUAL(udpCount, 0);

	readerDev.close();
	PTF_ASSERT_FALSE(readerDev.isOpened());

}  // TestPcapFileReadLinkTypeIPv6

PTF_TEST_CASE(TestPcapFileReadLinkTypeIPv4)
{
	pcpp::PcapFileReaderDevice readerDev(EXAMPLE_LINKTYPE_IPV4);
	PTF_ASSERT_TRUE(readerDev.open());
	PTF_ASSERT_TRUE(readerDev.isOpened());
	PTF_ASSERT_EQUAL(readerDev.getFileSize(), 266);
	pcpp::RawPacket rawPacket;
	int packetCount = 0;
	int ethCount = 0;
	int ipCount = 0;
	int tcpCount = 0;
	int udpCount = 0;
	while (readerDev.getNextPacket(rawPacket))
	{
		packetCount++;
		pcpp::Packet packet(&rawPacket);
		if (packet.isPacketOfType(pcpp::Ethernet))
			ethCount++;
		if (packet.isPacketOfType(pcpp::IPv4))
			ipCount++;
		if (packet.isPacketOfType(pcpp::TCP))
			tcpCount++;
		if (packet.isPacketOfType(pcpp::UDP))
			udpCount++;
	}

	pcpp::PcapStats readerStatistics;

	readerDev.getStatistics(readerStatistics);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsRecv, 2);
	PTF_ASSERT_EQUAL((uint32_t)readerStatistics.packetsDrop, 0);

	PTF_ASSERT_EQUAL(packetCount, 2);
	PTF_ASSERT_EQUAL(ethCount, 0);
	PTF_ASSERT_EQUAL(ipCount, 2);
	PTF_ASSERT_EQUAL(tcpCount, 0);
	PTF_ASSERT_EQUAL(udpCount, 2);

	readerDev.close();
	PTF_ASSERT_FALSE(readerDev.isOpened());

}  // TestPcapFileReadLinkTypeIPv4

enum class SnoopHeaderParam
{
	Magic,
	Version,
	LinkType,
};

std::vector<uint8_t> createSnoopHeader(const std::unordered_map<SnoopHeaderParam, uint64_t>& params)
{
	struct snoop_file_header
	{
		uint64_t identification_pattern;
		uint32_t version_number;
		uint32_t datalink_type;
	};

	snoop_file_header header = { 0x706f6f6e73, 0x2000000, 0x1000000 };

	for (auto& param : params)
	{
		switch (param.first)
		{
		case SnoopHeaderParam::Magic:
		{
			header.identification_pattern = param.second;
			break;
		}
		case SnoopHeaderParam::Version:
		{
			header.version_number = static_cast<uint16_t>(param.second);
			break;
		}
		case SnoopHeaderParam::LinkType:
		{
			header.datalink_type = static_cast<uint16_t>(param.second);
			break;
		}
		}
	}

	std::vector<uint8_t> result(sizeof(snoop_file_header));
	std::memcpy(result.data(), &header, sizeof(snoop_file_header));
	return result;
}

enum class SnoopPacketHeaderParam
{
	TimestampSec,
	TimestampUsec,
	Caplen,
	Wirelen,
	Pad
};

std::vector<uint8_t> createSnoopPacketHeader(const std::unordered_map<SnoopPacketHeaderParam, uint32_t>& params)
{
	struct snoop_packet_header
	{
		uint32_t original_length;
		uint32_t included_length;
		uint32_t packet_record_length;
		uint32_t ndrops_cumulative;
		uint32_t time_sec;
		uint32_t time_usec;
	};

	// Defaults
	uint32_t caplen = 1514;
	uint32_t wirelen = 1514;
	uint32_t pad = 0;

	auto now = std::chrono::system_clock::now();
	auto duration = now.time_since_epoch();
	auto subSec = duration % 1s;
	uint32_t sec = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(duration).count());
	uint32_t usec = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(subSec).count());

	for (const auto& p : params)
	{
		switch (p.first)
		{
		case SnoopPacketHeaderParam::TimestampSec:
		{
			sec = p.second;
			break;
		}
		case SnoopPacketHeaderParam::TimestampUsec:
		{
			usec = p.second;
			break;
		}
		case SnoopPacketHeaderParam::Caplen:
		{
			caplen = p.second;
			break;
		}
		case SnoopPacketHeaderParam::Wirelen:
		{
			wirelen = p.second;
			break;
		}
		case SnoopPacketHeaderParam::Pad:
		{
			pad = p.second;
			break;
		}
		}
	}

	snoop_packet_header header = { htobe32(wirelen),
		                           htobe32(caplen),
		                           htobe32(static_cast<uint32_t>(sizeof(snoop_packet_header) + caplen + pad)),
		                           0u,
		                           htobe32(sec),
		                           htobe32(usec) };

	std::vector<uint8_t> result(sizeof(snoop_packet_header));
	std::memcpy(result.data(), &header, sizeof(snoop_packet_header));
	return result;
}

PTF_TEST_CASE(TestSolarisSnoopFileRead)
{
	SuppressLogs suppressLogs;

	std::array<uint8_t, 5> packetData = { 0x01, 0x02, 0x03, 0x04, 0x05 };

	// Basic test
	{
		pcpp::SnoopFileReaderDevice readerDev(EXAMPLE_SOLARIS_SNOOP);
		PTF_ASSERT_TRUE(readerDev.open());
		PTF_ASSERT_TRUE(readerDev.isOpened());
		pcpp::RawPacket rawPacket;
		int packetCount = 0;
		int ethCount = 0;
		int ethDot3Count = 0;
		int ipCount = 0;
		int tcpCount = 0;
		int udpCount = 0;
		std::vector<timespec> timeStamps;
		while (readerDev.getNextPacket(rawPacket))
		{
			packetCount++;
			pcpp::Packet packet(&rawPacket);
			if (packet.isPacketOfType(pcpp::Ethernet))
				ethCount++;
			if (packet.isPacketOfType(pcpp::EthernetDot3))
				ethDot3Count++;
			if (packet.isPacketOfType(pcpp::IPv4))
				ipCount++;
			if (packet.isPacketOfType(pcpp::TCP))
				tcpCount++;
			if (packet.isPacketOfType(pcpp::UDP))
				udpCount++;
			timeStamps.push_back(rawPacket.getPacketTimeStamp());
		}

		pcpp::PcapStats readerStatistics;

		readerDev.getStatistics(readerStatistics);
		PTF_ASSERT_EQUAL(readerStatistics.packetsRecv, 250);
		PTF_ASSERT_EQUAL(readerStatistics.packetsDrop, 0);

		PTF_ASSERT_EQUAL(packetCount, 250);
		PTF_ASSERT_EQUAL(ethCount, 142);
		PTF_ASSERT_EQUAL(ethDot3Count, 108);
		PTF_ASSERT_EQUAL(ipCount, 71);
		PTF_ASSERT_EQUAL(tcpCount, 15);
		PTF_ASSERT_EQUAL(udpCount, 55);
		PTF_ASSERT_EQUAL(timeStamps[0].tv_sec, 911'274'719);
		PTF_ASSERT_EQUAL(timeStamps[0].tv_nsec, 885'516'000);
		PTF_ASSERT_EQUAL(timeStamps[249].tv_sec, 911'274'726);
		PTF_ASSERT_EQUAL(timeStamps[249].tv_nsec, 499'893'000);

		PTF_ASSERT_EQUAL(readerDev.getLinkLayerType(), pcpp::LINKTYPE_ETHERNET, enum);
		readerDev.close();
	}

#ifdef USE_PCAP
	// Packet filtering
	{
		pcpp::SnoopFileReaderDevice readerDev(EXAMPLE_SOLARIS_SNOOP);
		PTF_ASSERT_TRUE(readerDev.open());

		PTF_ASSERT_TRUE(readerDev.setFilter("src net 129.111.182.28"));

		int packetCount = 0;

		pcpp::RawPacket rawPacket;
		while (readerDev.getNextPacket(rawPacket))
		{
			packetCount++;
			pcpp::Packet packet(&rawPacket);

			PTF_ASSERT_TRUE(packet.isPacketOfType(pcpp::IPv4));
			auto ipv4Layer = packet.getLayerOfType<pcpp::IPv4Layer>();
			PTF_ASSERT_EQUAL(ipv4Layer->getSrcIPAddress().toString(), "129.111.182.28");
		}

		PTF_ASSERT_EQUAL(packetCount, 16);

		pcpp::PcapStats readerStatistics;
		readerDev.getStatistics(readerStatistics);
		PTF_ASSERT_EQUAL(readerStatistics.packetsRecv, 16);
	}
#endif

	// Packet details
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({});
		snoopFile << createSnoopPacketHeader({
		    { SnoopPacketHeaderParam::Caplen,        packetData.size()     },
		    { SnoopPacketHeaderParam::Wirelen,       packetData.size() + 5 },
		    { SnoopPacketHeaderParam::TimestampSec,  1234                  },
		    { SnoopPacketHeaderParam::TimestampUsec, 5678                  }
        });
		snoopFile << packetData;
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_TRUE(readerDev.open());

		pcpp::RawPacket rawPacket;
		PTF_ASSERT_TRUE(readerDev.getNextPacket(rawPacket));

		PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), packetData.size());
		PTF_ASSERT_EQUAL(rawPacket.getFrameLength(), packetData.size() + 5);
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_sec, 1234);
		PTF_ASSERT_EQUAL(rawPacket.getPacketTimeStamp().tv_nsec, 5'678'000);

		PTF_ASSERT_BUF_COMPARE(rawPacket.getRawData(), packetData.data(), packetData.size());
	}

	// Packet padding
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({});
		snoopFile << createSnoopPacketHeader({
		    { SnoopPacketHeaderParam::Caplen, packetData.size() },
            { SnoopPacketHeaderParam::Pad,    3                 }
        });
		snoopFile << packetData;
		snoopFile << std::array<uint8_t, 3>{ 0xff, 0xff, 0xff };
		snoopFile << createSnoopPacketHeader({
		    { SnoopPacketHeaderParam::Caplen, packetData.size() }
        });
		snoopFile << packetData;
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_TRUE(readerDev.open());

		pcpp::RawPacket rawPacket;
		for (int i = 0; i < 2; i++)
		{
			PTF_ASSERT_TRUE(readerDev.getNextPacket(rawPacket));
			PTF_ASSERT_EQUAL(rawPacket.getRawDataLen(), packetData.size());
			PTF_ASSERT_BUF_COMPARE(rawPacket.getRawData(), packetData.data(), packetData.size());
		}
	}

	// Device not open
	{
		pcpp::SnoopFileReaderDevice readerDev(EXAMPLE_SOLARIS_SNOOP);
		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(readerDev.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "File device not open");
	}

	// File doesn't exist
	{
		pcpp::SnoopFileReaderDevice readerDev("does_not_exist.snoop");
		PTF_ASSERT_FALSE(readerDev.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Cannot open snoop reader device for filename 'does_not_exist.snoop'");
	}

	// File already open
	{
		pcpp::SnoopFileReaderDevice readerDev(EXAMPLE_SOLARIS_SNOOP);
		PTF_ASSERT_TRUE(readerDev.open());

		PTF_ASSERT_FALSE(readerDev.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "File already open");
	}

	// Read packet from a non-open device
	{
		pcpp::SnoopFileReaderDevice readerDev(EXAMPLE_SOLARIS_SNOOP);
		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(readerDev.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "File device not open");
	}

	// Cannot read file header
	{
		TempFile snoopFile("snoop");
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_FALSE(readerDev.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Cannot read snoop file header for '" + snoopFile.getFileName() + "'");
		PTF_ASSERT_FALSE(readerDev.isOpened());
	}

	// Wrong magic number
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({
		    { SnoopHeaderParam::Magic, 1234 }
        });
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_FALSE(readerDev.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "File content does not match snoop magic number for file: '" + snoopFile.getFileName() + "'");
	}

	// Wrong version number
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({
		    { SnoopHeaderParam::Version, 1 }
        });
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_FALSE(readerDev.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Malformed snoop file header version number for '" + snoopFile.getFileName() + "'");
	}

	// Unsupported link type
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({
		    { SnoopHeaderParam::LinkType, pcpp::LINKTYPE_ARCNET_LINUX }
        });
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_FALSE(readerDev.open());
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(),
		                 "Cannot read data link type for '" + snoopFile.getFileName() + "'");
	}

	// Cannot read packet metadata
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({});
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_TRUE(readerDev.open());
		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(readerDev.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Failed to read packet metadata");
	}

	// Packet data too large
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({});
		snoopFile << createSnoopPacketHeader({
		    { SnoopPacketHeaderParam::Caplen, 15'500 }
        });
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_TRUE(readerDev.open());
		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(readerDev.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Packet length 15500 is too large");
	}

	// Cannot read packet data
	{
		TempFile snoopFile("snoop");
		snoopFile << createSnoopHeader({});
		snoopFile << createSnoopPacketHeader({});
		snoopFile.close();

		pcpp::SnoopFileReaderDevice readerDev(snoopFile.getFileName());
		PTF_ASSERT_TRUE(readerDev.open());
		pcpp::RawPacket rawPacket;
		PTF_ASSERT_FALSE(readerDev.getNextPacket(rawPacket));
		PTF_ASSERT_EQUAL(pcpp::Logger::getInstance().getLastError(), "Failed to read packet data");
	}
}  // TestSolarisSnoopFileRead

PTF_TEST_CASE(TestPcapFileWriterDeviceDestructor)
{
	std::array<uint8_t, 16> testPayload = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		                                    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };
	pcpp::RawPacket rawPacket1(testPayload.data(), testPayload.size(), timeval{}, false);
	pcpp::RawPacket rawPacket2(testPayload.data(), testPayload.size(), timeval{}, false);

	// Create some pcaps in a nested scope to test cleanup on destruction.
	{
		// create a file to leave open on destruction. If close is properly done on destruction, the contents & size
		// of this file should match the next explicitly closed file.
		pcpp::PcapFileWriterDevice writerDevDestructorNoClose(EXAMPLE_PCAP_DESTRUCTOR1_PATH, pcpp::LINKTYPE_ETHERNET,
		                                                      false);
		PTF_ASSERT_TRUE(writerDevDestructorNoClose.open());
		PTF_ASSERT_TRUE(writerDevDestructorNoClose.writePacket(rawPacket1));
		PTF_ASSERT_TRUE(writerDevDestructorNoClose.writePacket(rawPacket2));

		// create a file that will be explicitly closed before construction
		pcpp::PcapFileWriterDevice writerDevDestructorExplicitClose(EXAMPLE_PCAP_DESTRUCTOR2_PATH,
		                                                            pcpp::LINKTYPE_ETHERNET, false);
		PTF_ASSERT_TRUE(writerDevDestructorExplicitClose.open());
		PTF_ASSERT_TRUE(writerDevDestructorExplicitClose.writePacket(rawPacket1));
		PTF_ASSERT_TRUE(writerDevDestructorExplicitClose.writePacket(rawPacket2));
		writerDevDestructorExplicitClose.close();
	}

	// Check that file sizes are equal. This should fail if the pcpp::PcapFileWriterDevice destructor does not close
	// properly.
	std::ifstream fileDestructorNoClose(EXAMPLE_PCAP_DESTRUCTOR1_PATH, std::ios::binary | std::ios::in);
	fileDestructorNoClose.seekg(0, std::ios::end);
	auto posNoClose = fileDestructorNoClose.tellg();

	std::ifstream fileDestructorExplicitClose(EXAMPLE_PCAP_DESTRUCTOR2_PATH, std::ios::binary | std::ios::in);
	fileDestructorExplicitClose.seekg(0, std::ios::end);
	auto posExplicitClose = fileDestructorExplicitClose.tellg();

	// sizes should be non-zero and match if files both got closed properly
	PTF_ASSERT_NOT_EQUAL(0, posNoClose);
	PTF_ASSERT_NOT_EQUAL(0, posExplicitClose);
	PTF_ASSERT_EQUAL(posNoClose, posExplicitClose);
}  // TestPcapFileWriterDeviceDestructor

#if defined(__linux__) && defined(PCPP_HAS_IO_URING_SUPPORT)

namespace
{
	static void write16Le(uint8_t* dst, uint16_t v)
	{
		dst[0] = static_cast<uint8_t>(v & 0xFF);
		dst[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
	}

	static void write32Le(uint8_t* dst, uint32_t v)
	{
		dst[0] = static_cast<uint8_t>(v & 0xFF);
		dst[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
		dst[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
		dst[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
	}

	static bool compareRawPackets(const pcpp::RawPacket& p1, const pcpp::RawPacket& p2)
	{
		if (p1.getRawDataLen() != p2.getRawDataLen())
			return false;
		if (p1.getFrameLength() != p2.getFrameLength())
			return false;
		if (p1.getPacketTimeStamp().tv_sec != p2.getPacketTimeStamp().tv_sec ||
		    p1.getPacketTimeStamp().tv_nsec != p2.getPacketTimeStamp().tv_nsec)
			return false;
		if (p1.getLinkLayerType() != p2.getLinkLayerType())
			return false;
		if (p1.getRawDataLen() > 0 && std::memcmp(p1.getRawData(), p2.getRawData(), p1.getRawDataLen()) != 0)
			return false;
		return true;
	}

	static bool verifyIoUringEquivalence(const std::string& filePath, size_t bufSize, size_t numBuffers, bool useView)
	{
		pcpp::PcapFileReaderDevice baseline(filePath);
		if (!baseline.open())
			return false;

		pcpp::IoUringReaderOptions opts;
		opts.bufferSize = bufSize;
		opts.numBuffers = numBuffers;
		pcpp::IoUringPcapReaderDevice uring(filePath, opts);
		if (!uring.open())
			return false;

		if (uring.getFileSize() != baseline.getFileSize())
			return false;
		if (uring.getLinkLayerType() != baseline.getLinkLayerType())
			return false;
		if (uring.getTimestampPrecision() != baseline.getTimestampPrecision())
			return false;

		pcpp::RawPacket basePkt;
		pcpp::RawPacket uringPkt;
		size_t packetCount = 0;

		while (true)
		{
			bool baseOk = baseline.getNextPacket(basePkt);
			bool uringOk = useView ? uring.getNextPacketView(uringPkt) : uring.getNextPacket(uringPkt);

			if (!baseOk && !uringOk)
				break;
			if (baseOk != uringOk)
				return false;

			if (!compareRawPackets(basePkt, uringPkt))
				return false;

			packetCount++;
		}

		return packetCount > 0;
	}
}  // namespace

#endif  // __linux__ && PCPP_HAS_IO_URING_SUPPORT

PTF_TEST_CASE(TestIoUringPcapReaderDevice)
{
#if !defined(__linux__) || !defined(PCPP_HAS_IO_URING_SUPPORT)
	PTF_SKIP_TEST("io_uring PCAP reader is not supported on this platform or liburing is unavailable");
#else
	// 1. Device properties and initial state
	{
		pcpp::IoUringPcapReaderDevice reader(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_FALSE(reader.isOpened());
		PTF_ASSERT_EQUAL(reader.getFileName(), EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_TRUE(reader.isOpened());
		PTF_ASSERT_EQUAL(reader.getFileSize(), 3812643);
		PTF_ASSERT_EQUAL(reader.getLinkLayerType(), pcpp::LINKTYPE_ETHERNET, enumclass);
		PTF_ASSERT_EQUAL(reader.getTimestampPrecision(), pcpp::FileTimestampPrecision::Microseconds, enumclass);
		PTF_ASSERT_NOT_EQUAL(reader.getSnapshotLength(), 0);
		pcpp::PcapStats stats;
		reader.getStatistics(stats);
		PTF_ASSERT_EQUAL(stats.packetsRecv, 0);
		reader.close();
		PTF_ASSERT_FALSE(reader.isOpened());
	}

	// 2. Differential equivalence against PcapFileReaderDevice on standard sample
	//    Verify owning and zero-copy view across multiple buffer sizes (including 4096 1-page minimum)
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_PATH, 4 * 1024 * 1024, 3, false));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_PATH, 4 * 1024 * 1024, 3, true));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_PATH, 4096, 3, false));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_PATH, 4096, 3, true));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_PATH, 65536, 3, false));

	// 3. Differential equivalence on timestamp precision and byte order variations
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_MICRO_BIG_ENDIAN_PATH, 65536, 3, false));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_NANO_PATH, 65536, 3, false));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(EXAMPLE_PCAP_NANO_BIG_ENDIAN_PATH, 65536, 3, false));

	// 4. Differential equivalence on link types
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(SLL_PCAP_PATH, 65536, 3, false));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(SLL2_PCAP_PATH, 65536, 3, false));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(RAW_IP_PCAP_PATH, 65536, 3, false));
	PTF_ASSERT_TRUE(verifyIoUringEquivalence(NULL_LOOPBACK_PCAP_PATH, 65536, 3, false));

	// 5. Device lifecycle and reopen
	{
		// Partial read -> early close -> reopen -> re-read
		pcpp::IoUringPcapReaderDevice reader(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(reader.open());
		pcpp::RawPacket pkt1, pkt2;
		PTF_ASSERT_TRUE(reader.getNextPacket(pkt1));
		PTF_ASSERT_TRUE(reader.getNextPacket(pkt2));
		reader.close();
		PTF_ASSERT_FALSE(reader.isOpened());

		PTF_ASSERT_TRUE(reader.open());
		PTF_ASSERT_TRUE(reader.isOpened());
		pcpp::RawPacket reopenPkt1;
		PTF_ASSERT_TRUE(reader.getNextPacket(reopenPkt1));
		PTF_ASSERT_TRUE(compareRawPackets(pkt1, reopenPkt1));
		reader.close();
	}

	{
		// Full read to EOF -> close -> reopen -> full read to EOF
		pcpp::IoUringPcapReaderDevice reader(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(reader.open());
		pcpp::RawPacket pkt;
		size_t count1 = 0;
		while (reader.getNextPacket(pkt))
			count1++;
		PTF_ASSERT_EQUAL(count1, 4631);
		reader.close();

		PTF_ASSERT_TRUE(reader.open());
		size_t count2 = 0;
		while (reader.getNextPacket(pkt))
			count2++;
		PTF_ASSERT_EQUAL(count2, 4631);
		reader.close();
	}

	{
		// Non-existent file open failure
		SuppressLogs suppress;
		pcpp::IoUringPcapReaderDevice badReader("non_existent_file_path_12345.pcap");
		PTF_ASSERT_FALSE(badReader.open());
		PTF_ASSERT_FALSE(badReader.isOpened());
		PTF_ASSERT_EQUAL(badReader.getStatus(), pcpp::IoUringReaderStatus::IoError, enumclass);
	}

	// 6. Owning vector safety across circular buffer reuse
	{
		pcpp::IoUringReaderOptions opts;
		opts.bufferSize = 4096;
		opts.numBuffers = 2;
		pcpp::IoUringPcapReaderDevice reader(EXAMPLE_PCAP_PATH, opts);
		PTF_ASSERT_TRUE(reader.open());
		std::vector<pcpp::RawPacket> savedPackets;
		pcpp::RawPacket pkt;
		while (reader.getNextPacket(pkt))
			savedPackets.push_back(pkt);
		reader.close();

		pcpp::PcapFileReaderDevice baseline(EXAMPLE_PCAP_PATH);
		PTF_ASSERT_TRUE(baseline.open());
		size_t checkIdx = 0;
		while (baseline.getNextPacket(pkt))
		{
			PTF_ASSERT_LOWER_THAN(checkIdx, savedPackets.size());
			PTF_ASSERT_TRUE(compareRawPackets(pkt, savedPackets[checkIdx]));
			checkIdx++;
		}
		PTF_ASSERT_EQUAL(checkIdx, savedPackets.size());
	}

	// 7. Deterministic chunk boundary splitting (packet header & payload cross 4096-byte chunk boundary)
	{
		TempFile splitFile(".pcap");
		const size_t chunkSize = 4096;

		// PCAP global header: 24 bytes
		std::vector<uint8_t> pcapData;
		pcapData.resize(24, 0);
		write32Le(pcapData.data(), 0xa1b2c3d4);
		write16Le(pcapData.data() + 4, 2);
		write16Le(pcapData.data() + 6, 4);
		write32Le(pcapData.data() + 16, 65535);
		write32Le(pcapData.data() + 20, 1);  // Ethernet

		// Packet 1: header starts at 24.
		// Start packet 2 header at 4096 - 8 = 4088.
		// So Packet 1 payload length = 4088 - 24 - 16 = 4048 bytes.
		const uint32_t p1Len = 4048;
		size_t p1HdrOffset = pcapData.size();
		pcapData.resize(p1HdrOffset + 16 + p1Len);
		write32Le(pcapData.data() + p1HdrOffset, 100);
		write32Le(pcapData.data() + p1HdrOffset + 4, 1000);
		write32Le(pcapData.data() + p1HdrOffset + 8, p1Len);
		write32Le(pcapData.data() + p1HdrOffset + 12, p1Len);
		for (size_t i = 0; i < p1Len; ++i)
			pcapData[p1HdrOffset + 16 + i] = static_cast<uint8_t>((i + 1) & 0xFF);

		// Packet 2: header starts at offset 4088.
		// Bytes 4088..4095 (8 bytes) in chunk 0; bytes 4096..4103 (8 bytes) in chunk 1.
		const uint32_t p2Len = 120;
		size_t p2HdrOffset = pcapData.size();
		PTF_ASSERT_EQUAL(p2HdrOffset, 4088);
		pcapData.resize(p2HdrOffset + 16 + p2Len);
		write32Le(pcapData.data() + p2HdrOffset, 101);
		write32Le(pcapData.data() + p2HdrOffset + 4, 2000);
		write32Le(pcapData.data() + p2HdrOffset + 8, p2Len);
		write32Le(pcapData.data() + p2HdrOffset + 12, p2Len);
		for (size_t i = 0; i < p2Len; ++i)
			pcapData[p2HdrOffset + 16 + i] = static_cast<uint8_t>((i + 2) & 0xFF);

		// Packet 3: payload straddles boundary between chunk 1 and chunk 2 (boundary at 8192).
		// Current offset is 4088 + 16 + 120 = 4224.
		// Place packet 3 header at offset 8100.
		const uint32_t padLen = 8100 - static_cast<uint32_t>(pcapData.size()) - 16;
		size_t padHdrOffset = pcapData.size();
		pcapData.resize(padHdrOffset + 16 + padLen);
		write32Le(pcapData.data() + padHdrOffset, 102);
		write32Le(pcapData.data() + padHdrOffset + 4, 3000);
		write32Le(pcapData.data() + padHdrOffset + 8, padLen);
		write32Le(pcapData.data() + padHdrOffset + 12, padLen);
		for (size_t i = 0; i < padLen; ++i)
			pcapData[padHdrOffset + 16 + i] = static_cast<uint8_t>((i + 3) & 0xFF);

		// Packet 3: header at 8100..8115. Payload 200 bytes (8116..8315), straddling 8192.
		const uint32_t p3Len = 200;
		size_t p3HdrOffset = pcapData.size();
		PTF_ASSERT_EQUAL(p3HdrOffset, 8100);
		pcapData.resize(p3HdrOffset + 16 + p3Len);
		write32Le(pcapData.data() + p3HdrOffset, 103);
		write32Le(pcapData.data() + p3HdrOffset + 4, 4000);
		write32Le(pcapData.data() + p3HdrOffset + 8, p3Len);
		write32Le(pcapData.data() + p3HdrOffset + 12, p3Len);
		for (size_t i = 0; i < p3Len; ++i)
			pcapData[p3HdrOffset + 16 + i] = static_cast<uint8_t>((i + 4) & 0xFF);

		// Packet 4: spans 3 chunks (chunkSize = 4096, payload = 10000 bytes)
		const uint32_t p4Len = 10000;
		size_t p4HdrOffset = pcapData.size();
		pcapData.resize(p4HdrOffset + 16 + p4Len);
		write32Le(pcapData.data() + p4HdrOffset, 104);
		write32Le(pcapData.data() + p4HdrOffset + 4, 5000);
		write32Le(pcapData.data() + p4HdrOffset + 8, p4Len);
		write32Le(pcapData.data() + p4HdrOffset + 12, p4Len);
		for (size_t i = 0; i < p4Len; ++i)
			pcapData[p4HdrOffset + 16 + i] = static_cast<uint8_t>((i + 5) & 0xFF);

		splitFile << pcapData;
		splitFile.close();

		PTF_ASSERT_TRUE(verifyIoUringEquivalence(splitFile.getFileName(), chunkSize, 3, false));
		PTF_ASSERT_TRUE(verifyIoUringEquivalence(splitFile.getFileName(), chunkSize, 3, true));
	}

	// 8. Malformed PCAP edge cases
	{
		SuppressLogs suppress;

		// Empty file
		{
			TempFile emptyFile(".pcap");
			emptyFile.close();
			pcpp::IoUringPcapReaderDevice reader(emptyFile.getFileName());
			PTF_ASSERT_FALSE(reader.open());
			PTF_ASSERT_EQUAL(reader.getStatus(), pcpp::IoUringReaderStatus::FormatError, enumclass);
		}

		// Truncated global header
		{
			TempFile truncGhdr(".pcap");
			std::vector<uint8_t> data(16, 0);
			write32Le(data.data(), 0xa1b2c3d4);
			truncGhdr << data;
			truncGhdr.close();
			pcpp::IoUringPcapReaderDevice reader(truncGhdr.getFileName());
			PTF_ASSERT_FALSE(reader.open());
			PTF_ASSERT_EQUAL(reader.getStatus(), pcpp::IoUringReaderStatus::FormatError, enumclass);
		}

		// Invalid magic
		{
			TempFile badMagic(".pcap");
			std::vector<uint8_t> data(24, 0);
			write32Le(data.data(), 0xdeadbeef);
			badMagic << data;
			badMagic.close();
			pcpp::IoUringPcapReaderDevice reader(badMagic.getFileName());
			PTF_ASSERT_FALSE(reader.open());
			PTF_ASSERT_EQUAL(reader.getStatus(), pcpp::IoUringReaderStatus::FormatError, enumclass);
		}

		// Truncated packet header
		{
			TempFile truncPhdr(".pcap");
			std::vector<uint8_t> data(24 + 8, 0);
			write32Le(data.data(), 0xa1b2c3d4);
			write16Le(data.data() + 4, 2);
			write16Le(data.data() + 6, 4);
			write32Le(data.data() + 16, 65535);
			write32Le(data.data() + 20, 1);
			truncPhdr << data;
			truncPhdr.close();
			pcpp::IoUringPcapReaderDevice reader(truncPhdr.getFileName());
			PTF_ASSERT_TRUE(reader.open());
			pcpp::RawPacket pkt;
			PTF_ASSERT_FALSE(reader.getNextPacket(pkt));
			PTF_ASSERT_EQUAL(reader.getStatus(), pcpp::IoUringReaderStatus::FormatError, enumclass);
		}

		// Truncated packet payload
		{
			TempFile truncPayload(".pcap");
			std::vector<uint8_t> data(24 + 16 + 50, 0);
			write32Le(data.data(), 0xa1b2c3d4);
			write16Le(data.data() + 4, 2);
			write16Le(data.data() + 6, 4);
			write32Le(data.data() + 16, 65535);
			write32Le(data.data() + 20, 1);
			write32Le(data.data() + 24, 100);
			write32Le(data.data() + 28, 0);
			write32Le(data.data() + 32, 1000);  // claims 1000 bytes, only 50 present
			write32Le(data.data() + 36, 1000);
			truncPayload << data;
			truncPayload.close();
			pcpp::IoUringPcapReaderDevice reader(truncPayload.getFileName());
			PTF_ASSERT_TRUE(reader.open());
			pcpp::RawPacket pkt;
			PTF_ASSERT_FALSE(reader.getNextPacket(pkt));
			PTF_ASSERT_EQUAL(reader.getStatus(), pcpp::IoUringReaderStatus::FormatError, enumclass);
		}

		// Snapshot length overflow
		{
			TempFile snapOverflow(".pcap");
			std::vector<uint8_t> data(24 + 16 + 200, 0);
			write32Le(data.data(), 0xa1b2c3d4);
			write16Le(data.data() + 4, 2);
			write16Le(data.data() + 6, 4);
			write32Le(data.data() + 16, 100);  // snaplen = 100
			write32Le(data.data() + 20, 1);
			write32Le(data.data() + 24, 100);
			write32Le(data.data() + 28, 0);
			write32Le(data.data() + 32, 150);  // incl_len = 150 > 100
			write32Le(data.data() + 36, 150);
			snapOverflow << data;
			snapOverflow.close();
			pcpp::IoUringPcapReaderDevice reader(snapOverflow.getFileName());
			PTF_ASSERT_TRUE(reader.open());
			pcpp::RawPacket pkt;
			PTF_ASSERT_FALSE(reader.getNextPacket(pkt));
			PTF_ASSERT_EQUAL(reader.getStatus(), pcpp::IoUringReaderStatus::FormatError, enumclass);
		}
	}
#endif
}  // TestIoUringPcapReaderDevice
PTF_TEST_CASE(PcapFileSerializeTest)
{
	// Read a file and serialize every packet in it.
	{
		pcpp::PcapFileReaderDevice reader(EXAMPLE_PCAP_MICRO_PATH);

		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		auto count = pcpp::serializePackets(reader, serializer);

		PTF_ASSERT_EQUAL(count, static_cast<size_t>(2));

		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"([{"timestamp":{"sec":1,"nsec":2000},"frameLength":16,"linkLayer":1,"linkLayerName":"Ethernet","layers":[{"protocolName":"Ethernet","protocolId":1,"length":14,"srcMacAddress":"06:07:08:09:0a:0b","dstMacAddress":"00:01:02:03:04:05","etherType":3085},{"protocolName":"GenericPayload","protocolId":25,"length":2}]},{"timestamp":{"sec":1,"nsec":1000},"frameLength":16,"linkLayer":1,"linkLayerName":"Ethernet","layers":[{"protocolName":"Ethernet","protocolId":1,"length":14,"srcMacAddress":"06:07:08:09:0a:0b","dstMacAddress":"00:01:02:03:04:05","etherType":3085},{"protocolName":"GenericPayload","protocolId":25,"length":2}]}])");
	}

	// Reader already open.
	{
		pcpp::PcapFileReaderDevice reader(EXAMPLE_PCAP_MICRO_PATH);
		PTF_ASSERT_TRUE(reader.open());

		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		auto count = pcpp::serializePackets(reader, serializer);

		PTF_ASSERT_EQUAL(count, static_cast<size_t>(2));
	}

	// Serialize only the first packet
	{
		pcpp::PcapFileReaderDevice reader(EXAMPLE_PCAP_MICRO_PATH);

		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		auto count = pcpp::serializePackets(reader, serializer, 1);

		PTF_ASSERT_EQUAL(count, static_cast<size_t>(1));

		PTF_ASSERT_EQUAL(
		    oss.str(),
		    R"([{"timestamp":{"sec":1,"nsec":2000},"frameLength":16,"linkLayer":1,"linkLayerName":"Ethernet","layers":[{"protocolName":"Ethernet","protocolId":1,"length":14,"srcMacAddress":"06:07:08:09:0a:0b","dstMacAddress":"00:01:02:03:04:05","etherType":3085},{"protocolName":"GenericPayload","protocolId":25,"length":2}]}])");
	}

	// Limit larger than the number of packets in the file
	{
		pcpp::PcapFileReaderDevice reader(EXAMPLE_PCAP_MICRO_PATH);

		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		auto count = pcpp::serializePackets(reader, serializer, 10);

		PTF_ASSERT_EQUAL(count, static_cast<size_t>(2));
	}

	// serializePackets() with an empty file
	{
		std::string emptyFileName = "PcapExamples/empty-file.pcap";
		{
			pcpp::PcapFileWriterDevice writer(emptyFileName, pcpp::LINKTYPE_ETHERNET);
			PTF_ASSERT_TRUE(writer.open());
			writer.close();
		}

		pcpp::PcapFileReaderDevice reader(emptyFileName);

		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		size_t count = pcpp::serializePackets(reader, serializer);
		reader.close();

		PTF_ASSERT_EQUAL(count, static_cast<size_t>(0));
		PTF_ASSERT_EQUAL(oss.str(), "[]");
	}

	// The underlying file doesn't exist, so open() will fail
	{
		SuppressLogs suppressLogs;

		pcpp::PcapFileReaderDevice reader("PcapExamples/this_file_does_not_exist.pcap");
		PTF_ASSERT_FALSE(reader.isOpened());

		std::ostringstream oss;
		pcpp::JsonSerializer serializer(oss);
		PTF_ASSERT_RAISES(pcpp::serializePackets(reader, serializer), std::runtime_error, "Device cannot be opened");
	}
}  // PcapFileSerializeTest
