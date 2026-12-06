#pragma once

#include <cstdint>
#include <exception>
#include <iosfwd>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

/// @file

/// @namespace pcpp
/// @brief The main namespace for the PcapPlusPlus lib
namespace pcpp
{
	/// @struct FieldDescriptor
	/// Describes a serializable field.
	struct FieldDescriptor
	{
		/// Stable numeric identifier of the field.
		const uint16_t id;

		/// Name of the field.
		const std::string name;

		/// Function returning the descriptors of the field's children, or nullptr if the field has no children.
		std::vector<FieldDescriptor> (*const getChildren)();

		/// Create a field descriptor.
		/// @param[in] fieldId The stable numeric identifier of the field
		/// @param[in] fieldName The name of the field
		/// @param[in] fieldChildren A function returning the field's child descriptors, or nullptr if the field has no
		/// children
		FieldDescriptor(uint16_t fieldId, std::string fieldName,
		                std::vector<FieldDescriptor> (*fieldChildren)() = nullptr)
		    : id(fieldId), name(std::move(fieldName)), getChildren(fieldChildren)
		{}

		/// Check whether the field has child fields.
		/// @return True if the field has child fields, false otherwise
		bool hasChildren() const
		{
			return getChildren != nullptr;
		}
	};

	/// @struct ObjectFieldDescriptor
	/// Describes a serializable object field and its child fields.
	template <typename Derived> struct ObjectFieldDescriptor : FieldDescriptor
	{
		/// Create an object field descriptor.
		/// @param[in] fieldId The stable numeric identifier of the field
		/// @param[in] fieldName The name of the field
		ObjectFieldDescriptor(uint16_t fieldId, std::string fieldName)
		    : FieldDescriptor(fieldId, std::move(fieldName), &Derived::all)
		{}
	};

	/// @struct SerializationIssue
	/// Describes a field that was skipped because its value provider threw.
	struct SerializationIssue
	{
		/// Copy of the skipped field descriptor.
		FieldDescriptor field;
		/// Exception text associated with the skipped field.
		std::string message;
	};

	class ScopeBase;
	class ArrayScope;
	class ObjectScope;

	namespace internal
	{
		template <typename T>
		using EnableIfSignedIntegral =
		    std::enable_if_t<std::is_integral<T>::value && std::is_signed<T>::value && !std::is_same<T, bool>::value,
		                     int>;

		template <typename T>
		using EnableIfUnsignedIntegral =
		    std::enable_if_t<std::is_integral<T>::value && std::is_unsigned<T>::value && !std::is_same<T, bool>::value,
		                     int>;
	}  // namespace internal

	/// @class ISerializer
	/// Interface for streaming structured data to a serializer.
	class ISerializer
	{
		friend class ScopeBase;
		friend class ArrayScope;
		friend class ObjectScope;

	public:
		/// Destroy the serializer.
		virtual ~ISerializer() = default;

		/// Open an array field.
		/// @param[in] field The descriptor of the array field
		/// @return A scope representing the newly opened array
		ArrayScope writeArray(const FieldDescriptor& field);

		/// Open an object field.
		/// @param[in] field The descriptor of the object field
		/// @return A scope representing the newly opened object
		ObjectScope writeObject(const FieldDescriptor& field);

		/// @return Diagnostics collected by safe field writes
		const std::vector<SerializationIssue>& getSerializationIssues() const;

		/// @return Number of skipped-field diagnostics
		size_t getSerializationIssueCount() const;

		/// Remove all skipped-field diagnostics.
		void clearSerializationIssues();

		/// Record a serialization diagnostic for a field or layer.
		/// @param[in] field The descriptor associated with the issue
		/// @param[in] message A human-readable description of the issue
		void recordSerializationIssue(const FieldDescriptor& field, const std::string& message);

		/// Enable or disable strict safe writes.
		/// @param[in] enabled If true, safe writes rethrow getter exceptions after recording them
		void setStrictSerialization(bool enabled)
		{
			m_StrictSerialization = enabled;
		}

		/// @return True if safe writes rethrow getter exceptions
		bool isStrictSerialization() const
		{
			return m_StrictSerialization;
		}

		/// Enable or disable safe serialization.
		/// When enabled, exceptions thrown while serializing a layer are caught, recorded and
		/// the remaining fields of that layer are skipped instead of aborting the whole packet.
		/// @param[in] enabled If true, layer-level serialization exceptions are caught
		void setSafeSerialization(bool enabled)
		{
			m_SafeSerialization = enabled;
		}

		/// @return True if layer-level serialization exceptions are caught
		bool isSafeSerialization() const
		{
			return m_SafeSerialization;
		}

		/// Write a field from a value provider, skipping the field if the provider throws.
		/// @param[in] field The descriptor of the field
		/// @param[in] getter A callable returning the value to write
		template <typename Getter> void tryWriteField(const FieldDescriptor& field, Getter&& getter)
		{
			using ValueType = typename std::decay<decltype(getter())>::type;
			std::unique_ptr<ValueType> value;
			try
			{
				value.reset(new ValueType(std::forward<Getter>(getter)()));
			}
			catch (const std::exception& e)
			{
				recordSerializationIssue(field, e.what());
				if (m_StrictSerialization)
				{
					throw;
				}
				return;
			}
			catch (...)
			{
				recordSerializationIssue(field, "unknown exception");
				if (m_StrictSerialization)
				{
					throw;
				}
				return;
			}
			writeField(field, *value);
		}

		/// Write a field from a const member getter, skipping the field if the getter throws.
		/// @param[in] field The descriptor of the field
		/// @param[in] obj The object to call the getter on
		/// @param[in] getter A pointer to a const member function returning the value to write
		template <typename C, typename R>
		void tryWriteField(const FieldDescriptor& field, const C* obj, R (C::*getter)() const)
		{
			tryWriteField(field, [obj, getter]() -> R { return (obj->*getter)(); });
		}

	protected:
		// --- Scalar field writes (canonical virtuals) ---
		virtual void writeField(const FieldDescriptor& field, const std::string& value) = 0;
		virtual void writeField(const FieldDescriptor& field, int64_t value) = 0;
		virtual void writeField(const FieldDescriptor& field, uint64_t value) = 0;
		virtual void writeField(const FieldDescriptor& field, double value) = 0;
		virtual void writeField(const FieldDescriptor& field, bool value) = 0;
		virtual void writeNullField(const FieldDescriptor& field) = 0;

		virtual void writeField(const FieldDescriptor& field, const char* value)
		{
			writeField(field, std::string(value));
		}

		template <typename T, internal::EnableIfSignedIntegral<T> = 0>
		void writeField(const FieldDescriptor& field, T value)
		{
			writeField(field, static_cast<int64_t>(value));
		}

		template <typename T, internal::EnableIfUnsignedIntegral<T> = 0>
		void writeField(const FieldDescriptor& field, T value)
		{
			writeField(field, static_cast<uint64_t>(value));
		}

		virtual void writeHexField(const FieldDescriptor& field, uint64_t value) = 0;

		template <typename T, std::enable_if_t<std::is_integral<T>::value && std::is_unsigned<T>::value, int> = 0>
		void writeHexField(const FieldDescriptor& field, T value)
		{
			writeHexField(field, static_cast<uint64_t>(value));
		}

		virtual void startObject(const FieldDescriptor& field) = 0;
		virtual void endObject() = 0;
		virtual void startArray(const FieldDescriptor& field) = 0;
		virtual void endArray() = 0;

		void enforceOneRoot();

		bool m_ShouldEnforceOneRoot = true;

	private:
		bool m_RootWritten = false;
		bool m_StrictSerialization = false;
		bool m_SafeSerialization = false;
		std::vector<SerializationIssue> m_SerializationIssues;
	};

	/// @class ScopeBase
	/// Base class for serializer scopes.
	class ScopeBase : public ISerializer
	{
	public:
		using ISerializer::writeField;

		/// @return Diagnostics collected by the owning serializer
		const std::vector<SerializationIssue>& getSerializationIssues() const
		{
			return m_Serializer->getSerializationIssues();
		}

		/// @return Number of skipped-field diagnostics collected by the owning serializer
		size_t getSerializationIssueCount() const
		{
			return m_Serializer->getSerializationIssueCount();
		}

		/// Remove all skipped-field diagnostics from the owning serializer.
		void clearSerializationIssues()
		{
			m_Serializer->clearSerializationIssues();
		}

		/// Record a serialization diagnostic on the owning serializer.
		void recordSerializationIssue(const FieldDescriptor& field, const std::string& message)
		{
			m_Serializer->recordSerializationIssue(field, message);
		}

		/// Enable or disable strict safe writes on the owning serializer.
		void setStrictSerialization(bool enabled)
		{
			m_Serializer->setStrictSerialization(enabled);
		}

		/// @return True if the owning serializer rethrows getter exceptions
		bool isStrictSerialization() const
		{
			return m_Serializer->isStrictSerialization();
		}

		/// Enable or disable safe serialization on the owning serializer.
		void setSafeSerialization(bool enabled)
		{
			m_Serializer->setSafeSerialization(enabled);
		}

		/// @return True if the owning serializer catches layer-level serialization exceptions
		bool isSafeSerialization() const
		{
			return m_Serializer->isSafeSerialization();
		}

		/// Write a field from a value provider through the owning serializer.
		template <typename Getter> void tryWriteField(const FieldDescriptor& field, Getter&& getter)
		{
			m_Serializer->tryWriteField(field, std::forward<Getter>(getter));
		}

		/// Write a field from a const member getter through the owning serializer.
		template <typename C, typename R>
		void tryWriteField(const FieldDescriptor& field, const C* obj, R (C::*getter)() const)
		{
			m_Serializer->tryWriteField(field, obj, getter);
		}

		/// Write a string field.
		/// @param[in] field The descriptor of the field
		/// @param[in] value The string value to write
		void writeField(const FieldDescriptor& field, const std::string& value) override;

		/// Write a signed int64 field.
		/// @param[in] field The descriptor of the field
		/// @param[in] value The signed integer value to write
		void writeField(const FieldDescriptor& field, int64_t value) override;

		/// Write an unsigned int64 field.
		/// @param[in] field The descriptor of the field
		/// @param[in] value The unsigned integer value to write
		void writeField(const FieldDescriptor& field, uint64_t value) override;

		/// Write a floating-point field.
		/// @param[in] field The descriptor of the field
		/// @param[in] value The floating-point value to write
		void writeField(const FieldDescriptor& field, double value) override;

		/// Write a boolean field.
		/// @param[in] field The descriptor of the field
		/// @param[in] value The boolean value to write
		void writeField(const FieldDescriptor& field, bool value) override;

		/// Write a null field.
		/// @param[in] field The descriptor of the field
		void writeNullField(const FieldDescriptor& field) override;

		/// Write an unsigned integer field in hexadecimal notation.
		/// @param[in] field The descriptor of the field
		/// @param[in] value The unsigned integer value to write
		void writeHexField(const FieldDescriptor& field, uint64_t value) override;

		template <typename T, internal::EnableIfSignedIntegral<T> = 0>
		void writeField(const FieldDescriptor& field, T value)
		{
			writeField(field, static_cast<int64_t>(value));
		}

		template <typename T, internal::EnableIfUnsignedIntegral<T> = 0>
		void writeField(const FieldDescriptor& field, T value)
		{
			writeField(field, static_cast<uint64_t>(value));
		}

	protected:
		void startObject(const FieldDescriptor& field) override;
		void endObject() override;
		void startArray(const FieldDescriptor& field) override;
		void endArray() override;

		explicit ScopeBase(ISerializer* serializer) : m_Serializer(serializer)
		{
			m_ShouldEnforceOneRoot = false;
		}

		ISerializer* m_Serializer;
	};

	/// @class ArrayScope
	/// RAII scope for a serialized array.
	class ArrayScope : public ScopeBase
	{
	public:
		using ScopeBase::writeField;

		/// Create an array scope.
		/// @param[in] serializer The serializer owning the array
		/// @param[in] field The descriptor of the array field
		ArrayScope(ISerializer* serializer, const FieldDescriptor& field);

		/// Close the array.
		~ArrayScope() override;
	};

	/// @class ObjectScope
	/// RAII scope for a serialized object.
	class ObjectScope : public ScopeBase
	{
	public:
		using ScopeBase::writeField;

		/// Create an object scope.
		/// @param[in] serializer The serializer owning the object
		/// @param[in] field The descriptor of the object field
		ObjectScope(ISerializer* serializer, const FieldDescriptor& field);

		/// Close the object.
		~ObjectScope() override;
	};

	/// @class JsonSerializer
	/// Serializer that writes JSON.
	class JsonSerializer : public ISerializer
	{
	public:
		using ISerializer::writeField;
		using ISerializer::writeHexField;

		/// Create a JSON serializer.
		///
		/// By default the serializer produces minified JSON.
		/// If indent is non-negative, the serializer produces pretty-printed JSON with the specified number of spaces
		/// per indentation level.
		///
		/// @param[in] out The output stream to which JSON is written
		/// @param[in] indent The number of spaces to use for each indentation level (negative for minified JSON)
		explicit JsonSerializer(std::ostream& out, int indent = -1);

	protected:
		void writeField(const FieldDescriptor& field, const std::string& value) override;
		void writeField(const FieldDescriptor& field, int64_t value) override;
		void writeField(const FieldDescriptor& field, uint64_t value) override;
		void writeField(const FieldDescriptor& field, double value) override;
		void writeField(const FieldDescriptor& field, bool value) override;
		void writeNullField(const FieldDescriptor& field) override;
		void writeHexField(const FieldDescriptor& field, uint64_t value) override;
		void startObject(const FieldDescriptor& field) override;
		void endObject() override;
		void startArray(const FieldDescriptor& field) override;
		void endArray() override;

	private:
		enum class Context
		{
			Array,
			Object
		};

		void prepareNext()
		{
			writeSeparatorIfNeeded();
			// Skip newline/indent if we are at root level.
			if (!m_ContextStack.empty())
			{
				writeNewlineAndIndent();
			}
		}
		void writeSeparatorIfNeeded();
		void writeKey(const std::string& name);
		void writeNewlineAndIndent();

		std::ostream& m_Out;
		std::vector<Context> m_ContextStack;
		std::vector<bool> m_FirstAtLevel;
		int m_IndentPerLevel = -1;
	};

	/// @class YamlSerializer
	/// Serializer that writes YAML.
	class YamlSerializer : public ISerializer
	{
	public:
		using ISerializer::writeField;
		using ISerializer::writeHexField;

		/// Create a YAML serializer.
		/// @param[in] out The output stream to which YAML is written
		explicit YamlSerializer(std::ostream& out);

	protected:
		void writeField(const FieldDescriptor& field, const std::string& value) override;
		void writeField(const FieldDescriptor& field, int64_t value) override;
		void writeField(const FieldDescriptor& field, uint64_t value) override;
		void writeField(const FieldDescriptor& field, double value) override;
		void writeField(const FieldDescriptor& field, bool value) override;
		void writeNullField(const FieldDescriptor& field) override;
		void writeHexField(const FieldDescriptor& field, uint64_t value) override;

		void startObject(const FieldDescriptor& field) override;
		void endObject() override;
		void startArray(const FieldDescriptor& field) override;
		void endArray() override;

	private:
		enum class Context
		{
			EmptyArray,
			Array,
			Object
		};

		void writeIndent();
		void writeNewlineIfNeeded();
		// Called by startObject()/startArray(), BEFORE pushing the new
		// context: writes the line introducing the container (a bare "-"
		// for an array element, "name:" for an object member, or nothing
		// at the document root) — content follows on subsequent, more
		// deeply indented lines.
		void writeContainerHeader(const std::string& name);
		// Called by writeField()/writeNullField()/writeHexField(): writes
		// everything on the current line up to (not including) the value
		// itself — "- " inside an array, "name: " inside an object or at
		// the root. Caller writes the actual value immediately after.
		void writeFieldPrefix(const std::string& name);

		bool isArrayContext() const;

		std::ostream& m_Out;
		std::vector<Context> m_ContextStack;
		bool m_WriteNewLine = false;
		bool m_WriteIdent = true;
	};

	/// @class XmlSerializer
	/// Serializer that writes XML.
	class XmlSerializer : public ISerializer
	{
	public:
		using ISerializer::writeField;
		using ISerializer::writeHexField;

		/// Create an XML serializer.
		/// @param[in] out The output stream to which YAML is written
		explicit XmlSerializer(std::ostream& out);

	protected:
		void writeField(const FieldDescriptor& field, const std::string& value) override;
		void writeField(const FieldDescriptor& field, int64_t value) override;
		void writeField(const FieldDescriptor& field, uint64_t value) override;
		void writeField(const FieldDescriptor& field, double value) override;
		void writeField(const FieldDescriptor& field, bool value) override;
		void writeNullField(const FieldDescriptor& field) override;
		void writeHexField(const FieldDescriptor& field, uint64_t value) override;

		void startObject(const FieldDescriptor& field) override;
		void endObject() override;
		void startArray(const FieldDescriptor& field) override;
		void endArray() override;

	private:
		struct Context
		{
			std::string name;  // Element name
			bool isArray;      // True if this is an array container
		};

		// Core writing methods
		void writeOpenTag(const std::string& name);
		void writeCloseTag(const std::string& name);
		void writeValueElement(const std::string& name, const std::string& value, bool isNull = false);
		void writeIndent();

		// XML escaping (handles &, <, >, ", ')
		static std::string escapeXML(const std::string& s);

		// Checks if a string is safe to use as an XML name
		static bool isValidXMLName(const std::string& name);

		// Returns `name` if it's a valid XML element name, otherwise
		// `fallback`. Centralizes the isValidXMLName()-check-plus-fallback
		// pattern that every writeField()/startObject()/startArray()
		// overload below needs.
		static std::string resolveElementName(const std::string& name, const char* fallback);

		// State
		std::ostream& m_Out;
		std::vector<Context> m_ContextStack;

		// Optimization: pre-allocate indentation strings
		mutable std::vector<std::string> m_IndentCache;
	};
}  // namespace pcpp
