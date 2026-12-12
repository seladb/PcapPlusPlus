#include "../TestDefinition.h"
#include "SystemUtils.h"
#include <array>

PTF_TEST_CASE(EndianReadWriteBigEndian)
{
	alignas(uint32_t) std::array<uint8_t, 8> buffer;
	buffer.fill(0xAA);

	pcpp::hostToNet<uint16_t>(0xABCD, buffer.data() + 1);
	pcpp::hostToNet<uint32_t>(0xFEDCBA98, buffer.data() + 3);

	const std::array<uint8_t, 8> expected = { 0xAA, 0xAB, 0xCD, 0xFE, 0xDC, 0xBA, 0x98, 0xAA };
	PTF_ASSERT_TRUE(buffer == expected);
	PTF_ASSERT_EQUAL(pcpp::netToHost<uint16_t>(buffer.data() + 1), static_cast<uint16_t>(0xABCD));
	PTF_ASSERT_EQUAL(pcpp::netToHost<uint32_t>(buffer.data() + 3), 0xFEDCBA98U);
}
