#pragma once

#include <list>
#include <cstddef>
#include <unordered_map>

#if __cplusplus > 199711L || _MSC_VER >= 1800
#	include <utility>
#endif

/// @file

/// @namespace pcpp
/// @brief The main namespace for the PcapPlusPlus lib
namespace pcpp
{

	/// @class LRUList
	/// A template class that implements a LRU cache with limited size. Each time the user puts an element it goes to
	/// head of the list as the most recently used element (if the element was already in the list it advances to the
	/// head of the list). The last element in the list is the one least recently used and will be pulled out of the
	/// list if it reaches its max size and a new element comes in. All actions on this LRU list are O(1)
	template <typename T> class LRUList
	{
	public:
		using ListIterator = typename std::list<T>::iterator;
		using MapIterator = typename std::unordered_map<T, ListIterator>::iterator;

		/// @brief Creates an instance of the class that stores up to @p maxSize elements.
		/// @param[in] maxSize The max size this list can go
		explicit LRUList(std::size_t maxSize) : m_MaxSize(maxSize)
		{}

		/// Puts an element in the list. This element will be inserted (or advanced if it already exists) to the head of
		/// the list as the most recently used element. If the list already reached its max size and the element is new
		/// this method will remove the least recently used element and return a value in deletedValue. Method
		/// complexity is O(log(getSize())). This is a optimized version of the method T* put(const T&).
		/// @param[in] element The element to insert or to advance to the head of the list (if already exists)
		/// @param[out] deletedValue The value of deleted element if a pointer is not nullptr. This parameter is
		/// optional.
		/// @return 0 if the list didn't reach its max size, 1 otherwise. In case the list already reached its max size
		/// and deletedValue is not nullptr the value of deleted element is copied into the place the deletedValue
		/// points to.
		int put(const T& element, T* deletedValue = nullptr)
		{
			// Try to insert a mapping to the new element.
			// TODO: C++17: use try_emplace instead of emplace when we switch to C++17
			auto pair = m_CacheItemsMap.emplace(element, m_CacheItemsList.end());
			if (!pair.second)
			{
				// The element already exists. Move it to the head of the list.
				m_CacheItemsList.splice(m_CacheItemsList.begin(), m_CacheItemsList, pair.first->second);
				return 0;
			}

			// The element is new.
			m_CacheItemsList.push_front(element);
			pair.first->second = m_CacheItemsList.begin();

			if (m_CacheItemsMap.size() > m_MaxSize)
			{
				auto& item = m_CacheItemsList.back();

				if (deletedValue != nullptr)
				{
#if __cplusplus > 199711L || _MSC_VER >= 1800
					*deletedValue = std::move(item);
#else
					*deletedValue = item;
#endif
				}
				m_CacheItemsMap.erase(item);
				m_CacheItemsList.pop_back();
				return 1;
			}

			return 0;
		}

		/// @brief Returns the most recently used element (i.e. the one at the beginning of the list)
		const T& getMRUElement() const
		{
			return m_CacheItemsList.front();
		}

		/// @brief Returns the least recently used element (i.e. the one at the end of the list)
		const T& getLRUElement() const
		{
			return m_CacheItemsList.back();
		}

		/// @brief Erases an element from the list. If the element isn't found in the list, nothing happens
		/// @param[in] element The element to erase
		void eraseElement(const T& element)
		{
			MapIterator iter = m_CacheItemsMap.find(element);
			if (iter == m_CacheItemsMap.end())
			{
				return;
			}

			m_CacheItemsList.erase(iter->second);
			m_CacheItemsMap.erase(iter);
		}

		/// @brief Returns the max size of this list as determined in the c'tor
		size_t getMaxSize() const
		{
			return m_MaxSize;
		}

		/// @brief Returns the number of elements currently in this list
		size_t getSize() const
		{
			return m_CacheItemsMap.size();
		}

	private:
		std::list<T> m_CacheItemsList;
		std::unordered_map<T, ListIterator> m_CacheItemsMap;
		size_t m_MaxSize;
	};

}  // namespace pcpp
