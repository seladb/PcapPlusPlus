#include "Serializers.h"

#include <iomanip>
#include <ostream>
#include <sstream>
#include "json.hpp"

namespace pcpp
{
	namespace
	{
		// JS Number.MAX_SAFE_INTEGER == 2^53 - 1. Above this, a JSON number
		// literal can silently lose precision in JS-based parsers. Shared
		// by JsonSerializer and JsonSerializer2's uint64_t handling.
		constexpr uint64_t kMaxSafeJsonInteger = 9007199254740991ULL;

		void hexNumToStream(std::ostream& out, uint64_t number)
		{
			const std::ios_base::fmtflags flags = out.flags();
			out << "0x" << std::hex << number;
			out.flags(flags);
		}

		std::string hexNumToString(uint64_t number)
		{
			std::ostringstream oss;
			hexNumToStream(oss, number);
			return oss.str();
		}

		/// @brief Formatting view that prints a string as an escaped quoted string.
		///
		/// Backslash-escapes a string for embedding in a double-quoted JSON or YAML scalar.
		/// Shared by JsonSerializer and YamlSerializer.
		struct EscapedQuotedString
		{
			explicit EscapedQuotedString(std::string const& s) : str(s)
			{}

			std::string const& str;

			friend std::ostream& operator<<(std::ostream& os, EscapedQuotedString const& eqs)
			{
				for (char c : eqs.str)
				{
					switch (c)
					{
					case '"':
						os << "\\\"";
						break;
					case '\\':
						os << "\\\\";
						break;
					case '\n':
						os << "\\n";
						break;
					case '\t':
						os << "\\t";
						break;
					case '\r':
						os << "\\r";
						break;
					case '\b':
						os << "\\b";
						break;
					case '\f':
						os << "\\f";
						break;
					default:
						// A raw C0 control character can't appear literally inside a
						// double-quoted scalar: JSON forbids it (RFC 8259 section 7) and in
						// YAML a raw CR or LF ends the line. The ones with a short escape are
						// handled above, the rest take the \u00XX form both formats accept.
						if (static_cast<unsigned char>(c) < 0x20)
						{
							static const char hexDigits[] = "0123456789abcdef";
							const unsigned char charCode = static_cast<unsigned char>(c);
							os << "\\u00" << hexDigits[charCode >> 4] << hexDigits[charCode & 0x0F];
						}
						else
						{
							os << c;
						}
					}
				}
				return os;
			}
		};
	}  // namespace

	// ============================================================
	// ISerializer
	// ============================================================

	void ISerializer::enforceOneRoot()
	{
		if (!m_ShouldEnforceOneRoot)
		{
			return;
		}

		if (m_RootWritten)
		{
			throw std::logic_error("Only one root value may be written per instance");
		}

		m_RootWritten = true;
	}

	const std::vector<SerializationIssue>& ISerializer::getSerializationIssues() const
	{
		return m_RootSerializer->m_SerializationIssues;
	}

	void ISerializer::clearSerializationIssues()
	{
		m_RootSerializer->m_SerializationIssues.clear();
	}

	void ISerializer::recordSerializationIssue(const std::string& context, const std::string& message)
	{
		m_RootSerializer->m_SerializationIssues.push_back(SerializationIssue{ context, message });
	}

	ArrayScope ISerializer::writeArray(const FieldDescriptor& field)
	{
		enforceOneRoot();
		return { this, field };
	}

	ObjectScope ISerializer::writeObject(const FieldDescriptor& field)
	{
		enforceOneRoot();
		return { this, field };
	}

	// ============================================================
	// ScopeBase
	// ============================================================

	void ScopeBase::writeField(const FieldDescriptor& field, const std::string& value)
	{
		m_Serializer->writeField(field, value);
	}

	void ScopeBase::writeField(const FieldDescriptor& field, int64_t value)
	{
		m_Serializer->writeField(field, value);
	}

	void ScopeBase::writeField(const FieldDescriptor& field, uint64_t value)
	{
		m_Serializer->writeField(field, value);
	}

	void ScopeBase::writeField(const FieldDescriptor& field, double value)
	{
		m_Serializer->writeField(field, value);
	}

	void ScopeBase::writeField(const FieldDescriptor& field, bool value)
	{
		m_Serializer->writeField(field, value);
	}

	void ScopeBase::writeNullField(const FieldDescriptor& field)
	{
		m_Serializer->writeNullField(field);
	}

	void ScopeBase::writeHexField(const FieldDescriptor& field, uint64_t value)
	{
		m_Serializer->writeHexField(field, value);
	}

	void ScopeBase::startObject(const FieldDescriptor& field)
	{
		m_Serializer->startObject(field);
	}

	void ScopeBase::endObject()
	{
		m_Serializer->endObject();
	}

	void ScopeBase::startArray(const FieldDescriptor& field)
	{
		m_Serializer->startArray(field);
	}

	void ScopeBase::endArray()
	{
		m_Serializer->endArray();
	}

	// ============================================================
	// ArrayScope
	// ============================================================

	ArrayScope::ArrayScope(ISerializer* serializer, const FieldDescriptor& field) : ScopeBase(serializer)
	{
		m_Serializer->startArray(field);
	}

	ArrayScope::~ArrayScope()
	{
		m_Serializer->endArray();
	}

	// ============================================================
	// ObjectScope
	// ============================================================

	ObjectScope::ObjectScope(ISerializer* serializer, const FieldDescriptor& field) : ScopeBase(serializer)
	{
		m_Serializer->startObject(field);
	}

	ObjectScope::~ObjectScope()
	{
		m_Serializer->endObject();
	}

	// ============================================================
	// JsonSerializer
	// ============================================================

	JsonSerializer::JsonSerializer(std::ostream& out, int indent) : m_Out(out), m_IndentPerLevel(indent)
	{}

	void JsonSerializer::startObject(const FieldDescriptor& field)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << '{';
		m_ContextStack.push_back(Context::Object);
		m_FirstAtLevel.push_back(true);
	}

	void JsonSerializer::endObject()
	{
		bool hasContent = !m_FirstAtLevel.back();
		m_ContextStack.pop_back();
		m_FirstAtLevel.pop_back();
		// If no content was written, an object should be written as {} on a single line.
		if (hasContent)
		{
			writeNewlineAndIndent();
		}
		m_Out << '}';
	}

	void JsonSerializer::startArray(const FieldDescriptor& field)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << '[';
		m_ContextStack.push_back(Context::Array);
		m_FirstAtLevel.push_back(true);
	}

	void JsonSerializer::endArray()
	{
		bool hasContent = !m_FirstAtLevel.back();
		m_ContextStack.pop_back();
		m_FirstAtLevel.pop_back();
		// If no content was written, an array should be written as [] on a single line.
		if (hasContent)
		{
			writeNewlineAndIndent();
		}
		m_Out << ']';
	}

	void JsonSerializer::writeField(const FieldDescriptor& field, const std::string& value)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << '"' << EscapedQuotedString(value) << '"';
	}

	void JsonSerializer::writeField(const FieldDescriptor& field, int64_t value)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << value;
	}

	void JsonSerializer::writeField(const FieldDescriptor& field, uint64_t value)
	{
		prepareNext();
		writeKey(field.name);
		// Only quote when the value could actually lose precision in a
		// JS-based JSON parser — not unconditionally for every uint64_t
		// caller, since narrower widths (uint8_t/16_t/32_t) also arrive
		// here via the canonical virtual and shouldn't be quoted needlessly.
		if (value > kMaxSafeJsonInteger)
			m_Out << '"' << value << '"';
		else
			m_Out << value;
	}

	void JsonSerializer::writeField(const FieldDescriptor& field, double value)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << value;
	}

	void JsonSerializer::writeField(const FieldDescriptor& field, bool value)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << (value ? "true" : "false");
	}

	void JsonSerializer::writeNullField(const FieldDescriptor& field)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << "null";
	}

	void JsonSerializer::writeHexField(const FieldDescriptor& field, uint64_t value)
	{
		prepareNext();
		writeKey(field.name);
		m_Out << '"' << hexNumToString(value) << '"';
	}

	void JsonSerializer::writeSeparatorIfNeeded()
	{
		if (m_FirstAtLevel.empty())
			return;
		if (!m_FirstAtLevel.back())
			m_Out << ',';
		m_FirstAtLevel.back() = false;
	}

	void JsonSerializer::writeKey(const std::string& name)
	{
		if (m_ContextStack.empty())
			return;
		if (m_ContextStack.back() == Context::Array)
			return;
		m_Out << '"' << EscapedQuotedString(name) << "\":";

		// Write a space after the colon if we're not minifying, for readability.
		if (m_IndentPerLevel >= 0)
			m_Out << ' ';
	}

	void JsonSerializer::writeNewlineAndIndent()
	{
		// Negative indent means minified JSON.
		if (m_IndentPerLevel < 0)
			return;

		m_Out << '\n';
		if (m_IndentPerLevel > 0)
		{
			for (size_t i = 0; i < m_ContextStack.size() * m_IndentPerLevel; ++i)
				m_Out << ' ';
		}
	}

	// ============================================================
	// YamlSerializer
	// ============================================================

	YamlSerializer::YamlSerializer(std::ostream& out) : m_Out(out)
	{}

	void YamlSerializer::writeIndent()
	{
		if (!m_WriteIdent)
		{
			m_WriteIdent = true;
			return;
		}
		// The outermost/root container contributes no visual indent (it
		// has no "-"/"key:" wrapper of its own to be nested under) — only
		// containers pushed while the stack was already non-empty do.
		size_t depth = m_ContextStack.empty() ? 0 : m_ContextStack.size() - 1;
		m_Out << std::string(depth * 2, ' ');
	}

	void YamlSerializer::writeNewlineIfNeeded()
	{
		if (m_WriteNewLine)
			m_Out << '\n';
		m_WriteNewLine = true;
	}

	void YamlSerializer::writeContainerHeader(const std::string& name)
	{
		if (m_ContextStack.empty())
			return;  // document root: nothing visible to write at all — writing
			         // indent(0)/newline here would leave a spurious leading blank line
		writeNewlineIfNeeded();
		writeIndent();
		if (isArrayContext())
		{
			m_Out << "- ";
			if (m_ContextStack.back() == Context::EmptyArray)
			{
				m_ContextStack.back() = Context::Array;
			}
		}
		else
			m_Out << name << ':';
	}

	void YamlSerializer::writeFieldPrefix(const std::string& name)
	{
		writeNewlineIfNeeded();
		writeIndent();
		if (isArrayContext())
		{
			m_Out << "- ";
			if (m_ContextStack.back() == Context::EmptyArray)
			{
				m_ContextStack.back() = Context::Array;
			}
			return;
		}
		m_Out << name << ": ";  // also covers the (degenerate) root-scalar case
	}

	void YamlSerializer::startObject(const FieldDescriptor& field)
	{
		writeContainerHeader(field.name);
		if (isArrayContext())
		{
			m_WriteIdent = false;
			m_WriteNewLine = false;
		}
		m_ContextStack.push_back(Context::Object);
	}

	void YamlSerializer::endObject()
	{
		m_ContextStack.pop_back();
	}

	void YamlSerializer::startArray(const FieldDescriptor& field)
	{
		writeContainerHeader(field.name);
		m_ContextStack.push_back(Context::EmptyArray);
	}

	void YamlSerializer::endArray()
	{
		if (m_ContextStack.back() == Context::EmptyArray)
		{
			m_Out << " []";
		}
		m_ContextStack.pop_back();
	}

	void YamlSerializer::writeField(const FieldDescriptor& field, const std::string& value)
	{
		writeFieldPrefix(field.name);
		m_Out << '"' << EscapedQuotedString(value) << '"';
	}

	void YamlSerializer::writeField(const FieldDescriptor& field, int64_t value)
	{
		writeFieldPrefix(field.name);
		m_Out << value;
	}

	void YamlSerializer::writeField(const FieldDescriptor& field, uint64_t value)
	{
		writeFieldPrefix(field.name);
		// Same reasoning as JsonSerializer: only quote when the value
		// could actually lose precision in a JS-based consumer (many YAML
		// tools, e.g. js-yaml, are JS-based) — not unconditionally.
		if (value > kMaxSafeJsonInteger)
			m_Out << '"' << value << '"';
		else
			m_Out << value;
	}

	void YamlSerializer::writeField(const FieldDescriptor& field, double value)
	{
		writeFieldPrefix(field.name);
		m_Out << value;
	}

	void YamlSerializer::writeField(const FieldDescriptor& field, bool value)
	{
		writeFieldPrefix(field.name);
		m_Out << (value ? "true" : "false");
	}

	void YamlSerializer::writeNullField(const FieldDescriptor& field)
	{
		writeFieldPrefix(field.name);
		m_Out << "null";
	}

	void YamlSerializer::writeHexField(const FieldDescriptor& field, uint64_t value)
	{
		writeFieldPrefix(field.name);
		hexNumToStream(m_Out, value);
	}

	bool YamlSerializer::isArrayContext() const
	{
		return !m_ContextStack.empty() &&
		       (m_ContextStack.back() == Context::EmptyArray || m_ContextStack.back() == Context::Array);
	}

	// ============================================================
	// XmlSerializer
	// ============================================================

	namespace
	{
		bool isXmlControlChar(char c)
		{
			return (c >= 0x00 && c <= 0x1F) && c != '\t' && c != '\n' && c != '\r';
		}
	}  // namespace

	XmlSerializer::XmlSerializer(std::ostream& out) : m_Out(out)
	{
		// Write XML declaration
		m_Out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
	}

	void XmlSerializer::startObject(const FieldDescriptor& field)
	{
		Context ctx;
		ctx.name = resolveElementName(field.name, "object");
		ctx.isArray = false;

		writeIndent();
		writeOpenTag(ctx.name);
		m_ContextStack.push_back(ctx);
	}

	void XmlSerializer::endObject()
	{
		if (m_ContextStack.empty())
			return;  // Unbalanced call - ignore

		Context ctx = m_ContextStack.back();
		m_ContextStack.pop_back();

		writeIndent();
		writeCloseTag(ctx.name);
	}

	void XmlSerializer::startArray(const FieldDescriptor& field)
	{
		Context ctx;
		ctx.name = resolveElementName(field.name, "array");
		ctx.isArray = true;

		writeIndent();
		writeOpenTag(ctx.name);
		m_ContextStack.push_back(std::move(ctx));
	}

	void XmlSerializer::endArray()
	{
		if (m_ContextStack.empty())
			return;

		Context ctx = m_ContextStack.back();
		m_ContextStack.pop_back();

		writeIndent();
		writeCloseTag(ctx.name);
	}

	void XmlSerializer::writeField(const FieldDescriptor& field, const std::string& value)
	{
		writeValueElement(resolveElementName(field.name, "field"), escapeXML(value), false);
	}

	void XmlSerializer::writeField(const FieldDescriptor& field, int64_t value)
	{
		writeValueElement(resolveElementName(field.name, "field"), std::to_string(value), false);
	}

	void XmlSerializer::writeField(const FieldDescriptor& field, uint64_t value)
	{
		writeValueElement(resolveElementName(field.name, "field"), std::to_string(value), false);
	}

	void XmlSerializer::writeField(const FieldDescriptor& field, double value)
	{
		std::string strVal = std::to_string(value);
		// Remove trailing zeros for cleaner output (and the decimal point
		// itself if nothing remains after it). find_last_not_of('0') lands
		// on the last significant digit — e.g. for "1.500000" that's the
		// '5', not the '.' — so we must erase everything AFTER it, not
		// just the "whole fraction is zero" case where it happens to land
		// on the decimal point.
		size_t pos = strVal.find_last_not_of('0');
		if (pos != std::string::npos)
		{
			if (strVal[pos] == '.')
				--pos;
			strVal.erase(pos + 1);
		}
		writeValueElement(resolveElementName(field.name, "field"), strVal, false);
	}

	void XmlSerializer::writeField(const FieldDescriptor& field, bool value)
	{
		writeValueElement(resolveElementName(field.name, "field"), value ? "true" : "false", false);
	}

	void XmlSerializer::writeNullField(const FieldDescriptor& field)
	{
		writeValueElement(resolveElementName(field.name, "field"), "", true);
	}

	void XmlSerializer::writeHexField(const FieldDescriptor& field, uint64_t value)
	{
		writeValueElement(resolveElementName(field.name, "field"), hexNumToString(value), false);
	}

	// --- Private helper methods ---

	void XmlSerializer::writeOpenTag(const std::string& name)
	{
		m_Out << '<' << name << '>' << '\n';
	}

	void XmlSerializer::writeCloseTag(const std::string& name)
	{
		m_Out << "</" << name << '>' << '\n';
	}

	void XmlSerializer::writeValueElement(const std::string& name, const std::string& value, bool isNull)
	{
		writeIndent();
		m_Out << '<' << name;

		if (isNull)
		{
			m_Out << " xsi:nil=\"true\"";
		}

		if (value.empty() || isNull)
		{
			// Empty value - self-closing tag
			m_Out << "/>\n";
		}
		else
		{
			m_Out << '>' << value << "</" << name << ">\n";
		}
	}

	void XmlSerializer::writeIndent()
	{
		if (m_ContextStack.empty())
			return;

		size_t depth = m_ContextStack.size();
		// Cache indentation strings for performance
		if (m_IndentCache.size() <= depth)
		{
			m_IndentCache.resize(depth + 1);
			std::string indent;
			for (size_t i = 0; i < depth; ++i)
			{
				indent += "  ";
			}
			m_IndentCache[depth] = indent;
		}
		m_Out << m_IndentCache[depth];
	}

	std::string XmlSerializer::escapeXML(const std::string& s)
	{
		std::string result;
		result.reserve(s.size() + s.size() / 5);  // Pre-allocate for typical ~20% expansion

		for (char c : s)
		{
			// Filter out invalid XML control characters
			if (isXmlControlChar(c))
				continue;

			switch (c)
			{
			case '&':
				result += "&amp;";
				break;
			case '<':
				result += "&lt;";
				break;
			case '>':
				result += "&gt;";
				break;
			case '"':
				result += "&quot;";
				break;
			case '\'':
				result += "&apos;";
				break;
			default:
				result += c;
				break;
			}
		}
		return result;
	}

	bool XmlSerializer::isValidXMLName(const std::string& name)
	{
		if (name.empty())
			return false;

		// XML names must start with a letter or underscore
		char first = name[0];
		if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_' || first == ':'))
		{
			return false;
		}

		// Subsequent characters can be letters, digits, or certain punctuation
		for (size_t i = 1; i < name.length(); ++i)
		{
			char c = name[i];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
			      c == '.' || c == ':'))
			{
				return false;
			}
		}
		return true;
	}

	std::string XmlSerializer::resolveElementName(const std::string& name, const char* fallback)
	{
		return isValidXMLName(name) ? name : std::string(fallback);
	}
}  // namespace pcpp
