#pragma once

#include <algorithm>
#include <initializer_list>
#include <iterator>
#include <ostream>
#include <cstdint>
#include <string>
#include <array>
#include <memory>

#include "DeprecationUtils.h"

/// @file

/// @namespace pcpp
/// @brief The main namespace for the PcapPlusPlus lib
namespace pcpp
{

	/// @class MacAddress
	/// @brief Represents L2 MAC addresses. Can be constructed from string or a series of 6 byte octets
	class MacAddress
	{
	public:
		/// @brief Creates a MacAddress set to 00:00:00:00:00:00.
		MacAddress() = default;

		/// @brief Creates a MacAddress instance from a byte array of 6 bytes.
		///
		/// The byte array is read byte for byte to construct the MAC address. The first byte in the array corresponds
		/// to the first octet of the MAC address, and so on. Any bytes after the first 6 are ignored.
		///
		/// @warning This constructor assumes that the provided array is at least 6 bytes long.
		/// Prefer using @ref MacAddress(const uint8_t* addr, size_t size) if the array length is not guaranteed to be
		/// at least 6 bytes.
		///
		/// @param[in] addr A pointer to the byte array containing 6 bytes representing the MAC address
		/// @throws std::invalid_argument If the provided pointer is null.
		explicit MacAddress(const uint8_t addr[6]) : MacAddress(addr, 6)
		{}

		/// @brief Creates a MacAddress instance from a byte array of at least 6 bytes.
		///
		/// The byte array is read byte for byte to construct the MAC address. The first byte in the array corresponds
		/// to the first octet of the MAC address, and so on. Any bytes after the first 6 are ignored.
		///
		/// @param[in] addr The address as a byte array in network byte order
		/// @param[in] size The size of the array in bytes
		/// @throws std::invalid_argument If the address pointer is null.
		/// @throws std::out_of_range If the provided size is smaller than 6 bytes.
		explicit MacAddress(const uint8_t* addr, size_t size);

		/// @brief Creates a MacAddress instance from a std::array of 6 bytes.
		/// @param[in] addr A std::array containing 6 bytes representing the MAC address
		explicit MacAddress(const std::array<uint8_t, 6>& addr) : m_Address(addr)
		{}

		/// @brief Creates a MacAddress instance from a std::string.
		/// @param[in] addr the string representing the MAC address in format "00:00:00:00:00:00"
		/// @throws std::invalid_argument If the provided string does not represent a valid MAC address.
		explicit MacAddress(const std::string& addr);

		/// @brief Creates a MacAddress instance from @p T, which is convertible to std::string.
		///
		/// @tparam T The type of a scalar value that is convertible to std::string. The type must not be an array type.
		/// @param[in] addr An object of type @p T, which is convertible to std::string, representing the MAC address in
		/// format "00:00:00:00:00:00"
		/// @throws std::invalid_argument If the converted string does not represent a valid MAC address.
		template <typename T,
		          typename = std::enable_if_t<std::is_convertible<T, std::string>::value && !std::is_array<T>::value>>
		MacAddress(const T& addr) : MacAddress(static_cast<std::string>(addr))
		{}

		/// @brief Creates a MacAddress from character array.
		///
		/// The MAC address is read from the character array until the first null character or the end of the array,
		/// whichever comes first.
		///
		/// @tparam N The size of the character array.
		/// @param[in] addr the char array holding the MAC address in format "00:00:00:00:00:00"
		/// @throws std::invalid_argument If the provided string does not represent a valid MAC address.
		template <size_t N>
		MacAddress(const char (&addr)[N]) : MacAddress(std::string(addr, std::find(addr, addr + N, '\0')))
		{}

		/// @brief Creates a MacAddress instance from 6 octets.
		/// @param[in] firstOctet Represent the first octet in the address
		/// @param[in] secondOctet Represent the second octet in the address
		/// @param[in] thirdOctet Represent the third octet in the address
		/// @param[in] fourthOctet Represent the fourth octet in the address
		/// @param[in] fifthOctet Represent the fifth octet in the address
		/// @param[in] sixthOctet Represent the sixth octet in the address
		MacAddress(uint8_t firstOctet, uint8_t secondOctet, uint8_t thirdOctet, uint8_t fourthOctet, uint8_t fifthOctet,
		           uint8_t sixthOctet)
		    : m_Address{ firstOctet, secondOctet, thirdOctet, fourthOctet, fifthOctet, sixthOctet }
		{}

		/// @brief Creates an instance out of the initializer list.
		/// The byte list length should be 6 (as MAC address is 6-byte long).
		/// @param[in] octets An initializer list containing the values of type uint8_t representing the MAC address
		/// @throws std::invalid_argument If the provided initializer list does not contain exactly 6 elements.
		MacAddress(std::initializer_list<uint8_t> octets)
		{
			if (octets.size() != m_Address.size())
			{
				throw std::invalid_argument("Invalid initializer list size, should be 6");
			}
			std::copy(octets.begin(), octets.end(), std::begin(m_Address));
		}

		/// @brief Compares two MacAddress instances for equality.
		/// @param[in] other The object to compare with
		/// @return True if addresses are equal, false otherwise
		bool operator==(const MacAddress& other) const
		{
			return m_Address == other.m_Address;
		}

		/// @brief Compares two MacAddress instances for inequality.
		/// @param[in] other The object to compare with
		/// @return True if addresses are not equal, false otherwise
		bool operator!=(const MacAddress& other) const
		{
			return !operator==(other);
		}

		/// @brief Assigns a new value to the MacAddress instance from an initializer list.
		/// @param[in] octets An initializer list containing the values of type uint8_t representing the MAC address,
		/// the length of the list must be equal to 6
		/// @throws std::invalid_argument If the provided initializer list does not contain exactly 6 octets.
		MacAddress& operator=(std::initializer_list<uint8_t> octets)
		{
			if (octets.size() != sizeof(m_Address))
			{
				throw std::invalid_argument("Invalid initializer list size, should be 6");
			}

			std::copy(octets.begin(), octets.end(), m_Address.begin());
			return *this;
		}

		/// @brief Returns the pointer to raw data array of 6 bytes.
		const uint8_t* getRawData() const
		{
			return m_Address.data();
		}

		/// @brief Returns a std::string representation of the address.
		std::string toString() const;

		/// @brief Returns a std::array representation of the address.
		std::array<uint8_t, 6> toByteArray() const
		{
			return m_Address;
		}

		/// @brief Allocates a byte array of length 6 and copies address value into it. Array deallocation is user
		/// responsibility
		/// @param[in] arr A pointer to where array will be allocated
		/// @throws std::invalid_argument If the buffer pointer is null.
		/// @deprecated Use copyToNewBuffer instead.
		PCPP_DEPRECATED("Use copyToNewBuffer instead.")
		void copyTo(uint8_t** arr) const
		{
			size_t unused = 0;
			copyToNewBuffer(arr, unused);
		}

		/// @brief Copies the MAC address to the user-provided buffer. The buffer must be at least 6 bytes long.
		///
		/// @warning This method assumes that the provided array is at least 6 bytes long.
		/// Prefer using the copyTo(uint8_t* buffer, size_t size) method if the array length is not guaranteed to be 6
		/// bytes.
		///
		/// @param[in] arr A pointer to the array which address will be copied to
		/// @throws std::invalid_argument If the provided pointer is null.
		void copyTo(uint8_t arr[6]) const
		{
			copyTo(arr, 6);
		}

		/// @brief Copies the address value to a user-provided buffer.
		///
		/// This function supports querying. If the buffer is null and size is zero, it returns the required size.
		///
		/// @param[in] buffer A pointer to the buffer where the address will be copied
		/// @param[in] size The size of the buffer in bytes
		/// @return The number of bytes copied to the buffer or the required size if the buffer is too small.
		/// @throws std::invalid_argument If the provided buffer is null and size is not zero.
		size_t copyTo(uint8_t* buffer, size_t size) const;

		/// @brief Allocates a new buffer and copies the address value to it.
		/// The user is responsible for deallocating the buffer.
		///
		/// @param buffer A pointer to a pointer where the new buffer will be allocated
		/// @param size A reference to a size_t variable that will be updated with the size of the allocated buffer
		/// @return True if the buffer was successfully allocated and the address was copied, false otherwise.
		/// @throws std::invalid_argument If the buffer pointer is null.
		bool copyToNewBuffer(uint8_t** buffer, size_t& size) const;

		/// @brief A static value representing a zero value of MAC address, meaning address of value "00:00:00:00:00:00"
		static const MacAddress Zero;
		/// @brief A static value representing a broadcast MAC address, meaning address of value "ff:ff:ff:ff:ff:ff"
		static const MacAddress Broadcast;

	private:
		std::array<uint8_t, 6> m_Address{};
	};

	namespace literals
	{
		/// @brief User-defined literal that creates a MacAddress from a string literal, (e.g. "00:11:22:33:44:55"_mac).
		/// @param[in] addrString The string literal holding the MAC address. (e.g. "00:11:22:33:44:55").
		/// @param[in] size The length of the string literal, in characters, excluding the null terminator.
		/// @return A MacAddress object built from the given string.
		inline MacAddress operator""_mac(const char* addrString, size_t size)
		{
			return MacAddress(std::string(addrString, size));
		}
	}  // namespace literals

	inline std::ostream& operator<<(std::ostream& oss, const pcpp::MacAddress& macAddress)
	{
		oss << macAddress.toString();
		return oss;
	}
}  // namespace pcpp
