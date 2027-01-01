#pragma once

#include "PointerVector.h"
#include "Layer.h"
#include "SSLCommon.h"
#include "SSLHandshake.h"
#include <algorithm>
#include <initializer_list>
#include <iterator>
#include <vector>

#ifdef __GNUC__
#	pragma GCC diagnostic push
#	pragma GCC diagnostic ignored "-Wcomment"
#endif
/// @file
/// This file as well as SSLCommon.h and SSLHandshake.h provide structures that represent SSL/TLS protocol.
/// Main features:
/// - All common SSL/TLS version are supported from SSL 3.0 to TLS 1.3
/// - All SSL/TLS message types are supported (at least the message types that are not encrypted)
/// - More than 300 cipher-suites are supported
/// - Only parsing capabilities exist, editing and creation of messages are not supported
/// - X509 certificate parsing is not supported
///
/// <BR><BR>
///
/// __SSL Records:__   <BR>
///
/// The SSL/TLS protocol has 4 types of records:
/// - Handshake record type
/// - Change cipher spec record type
/// - Alert record type
/// - Application data record type
///
/// Each record type corresponds to a layer class, and these classes inherit from one base class which is
/// pcpp::SSLLayer. The pcpp::SSLLayer is an abstract class which cannot be instantiated. Only its 4 derived classes can
/// be instantiated. This means you'll never see a layer of type pcpp::SSLLayer, you'll only see the type of the derived
/// classes. A basic class diagram looks like this:
/// @code{.unparsed}
///                              +----------------------------+
///                          +---|     SSLHandshakeLayer      | ===> Handshake record type
///                          |   +----------------------------+
///                          |
///                          |   +----------------------------+
///                          +---|  SSLChangeCipherSpecLayer  | ===> Change cipher spec record type
///                          |   +----------------------------+
///                          |
///  +------------+          |   +----------------------------+
///  |  SSLLayer  |----------+---|      SSLAlertLayer         | ===> Alert record type
///  | (abstract) |          |   +----------------------------+
///  +------------+          |
///                          |   +----------------------------+
///                          +---|   SSLApplicationDataLayer  | ===> Application data record type
///                              +----------------------------+
/// @endcode
///
/// A single packet may include several SSL/TLS records, meaning
/// several layer instances of these types, for example:
///
/// @code{.unparsed}
///  +--------------------------+
///  |          EthLayer        |
///  +--------------------------+
///  |          IPv4Layer       |
///  +--------------------------+
///  |          TcpLayer        |
///  +--------------------------+
///  |    SSLHandshakeLayer     | --+
///  +--------------------------+   |
///  | SSLChangeCipherSpecLayer | --+----- 3 SSL/TLS records in the same packet!
///  +--------------------------+   |
///  |    SSLHandshakeLayer     | --+
///  +--------------------------+
/// @endcode
///
/// <BR><BR>
///
/// __SSL/TLS Handshake records:__    <BR>
///
/// The SSL/TLS handshake records are the most complex ones. These type
/// of records encapsulate all messages between client and server during
/// SSL/TLS connection establishment. To accomplish that a SSL/TLS
/// handshake record holds zero or more handshake messages (usually it
/// holds 1 message). These messages form the handshake negotiation
/// between the client and the server. There are several types of
/// handshake messages. Some of the are sent from client to server and
/// some from server to client. PcapPlusPlus supports 11 of these types
/// (definitely the most common ones). For each message there is a
/// designated class which parses the message and exposes its attributes
/// in an easy-to-use manner. Here are the list of supported messages:
/// - Client-hello
/// - Server-hello
/// - Certificate
/// - Hello-request
/// - Server-key-exchange
/// - Client-key-exchange
/// - Certificate-request
/// - Server-hello-done
/// - Certificate-verify
/// - Finished
/// - New-session-ticket
///
/// All handshake messages classes inherit from a base abstract class:
/// pcpp::SSLHandshakeMessage which cannot be instantiated. Also, all of
/// them reside in SSLHandshake.h. Following is a simple diagram of these
/// classes:
///
/// @code{.unparsed}
///                                            SSLHandshakeMessage
///                                               |
///   +-------------------------------+           |--- SSLClientHelloMessage        ==> Client-hello message
///   |       SSLHandshakeLayer       |           |
///   +-------------------------------+           |--- SSLServerHelloMessage        ==> Server-hello message
///   | -List of SSLHandshakeMessage  |           |
///   |     Message1                  |           |---SSLCertificateMessage         ==> Certificate message
///   |     Message2                  |           |
///   |     ...                       |           |---SSLHelloRequestMessage        ==> Hello-request message
///   |                               |           |
///   +-------------------------------+           |---SSLServerKeyExchangeMessage   ==> Server-key-exchange message
///                                               |
///                                               |---SSLClientKeyExchangeMessage   ==> Client-key-exchange message
///                                               |
///                                               |---SSLCertificateRequestMessage  ==> Certificate-request message
///                                               |
///                                               |---SSLServerHelloDoneMessage     ==> Server-hello-done message
///                                               |
///                                               |---SSLCertificateVerifyMessage   ==> Certificate-verify message
///                                               |
///                                               |---SSLFinishedMessage            ==> Finished message
///                                               |
///                                               |---SSLNewSessionTicketMessage    ==> New-session-ticket message
/// @endcode
///
/// In addition, for all handshake messages which aren't supported in PcapPlusPlus or for encrypted
/// handshake messages There is another class: pcpp::SSLUnknownMessage
///
/// <BR><BR>
///
/// __Cipher suites:__    <BR>
///
/// Cipher suites are named combinations of authentication, encryption, message authentication code
/// (MAC) and key exchange algorithms used to negotiate the security settings for a network connection
/// using SSL/TLS. There are many known cipher-suites. PcapPlusPlus support above 300 of them,
/// according to this list: http://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml There
/// is a designated class in PcapPlusPlus called pcpp::SSLCipherSuite which represents the
/// cipher-suites and provides access to their attributes. Then there is a static instance of this
/// class for each one of the supported cipher-suites. This means there are 300+ static instances of
/// pcpp::SSLCipherSuite representing the different cipher suites. The user can access them through
/// static methods in pcpp::SSLCipherSuite or from client-hello and server-hello messages where they
/// appear.
///
/// <BR><BR>
///
/// __SSL/TLS extensions:__    <BR>
///
/// SSL/TLS handshake messages, specifically client-hello and server-hello usually include extensions.
/// There are various types of extensions - some are more broadly used, some are less. In PcapPlusPlus
/// there is a base class for all extensions: pcpp::SSLExtension. This class is instantiable and
/// represents a generic extension, which means extension data isn't parsed and given to the user as
/// raw data. Currently there are only two extension that are fully parsed which are
/// server-name-indication (pcpp::SSLServerNameIndicationExtension) and SupportedVersions
/// (pcpp::SSLSupportedVersionsExtension).
/// Both inherit from pcpp::SSLExtension and add additional parsing relevant for the specific
/// extension. All other extensions aren't parsed and are represented by instance of
/// pcpp::SSLExtension. Access to extensions is done through the handshake messages classes,
/// specifically pcpp::SSLClientHelloMessage and pcpp::SSLServerHelloMessage
#ifdef __GNUC__
#	pragma GCC diagnostic pop
#endif

/// @namespace pcpp
/// @brief The main namespace for the PcapPlusPlus lib
namespace pcpp
{

	/// @class SSLLayer
	/// The base class for the 4 record type classes. Each record type is represented as a layer. See SSLLayer.h for
	/// detailed explanation of the TLS/SSL protocol support in PcapPlusPlus.
	/// This class provides the common functionality used by all record types and also contains static methods for
	/// identifying an creating SSL/TLS record type layers
	class SSLLayer : public Layer
	{
	public:
		/// A static method that checks whether the port is considered as SSL/TLS
		/// @param[in] port The port number to be checked
		static inline bool isSSLPort(uint16_t port);

		/// A static methods that gets raw data of a layer and checks whether this data is a SSL/TLS record or not. This
		/// check is done using the source/dest port and matching of a legal record type in the raw data. The list of
		/// ports identified as SSL/TLS is hard-coded and includes the following ports:
		/// - Port 443 [HTTPS]
		/// - Port 261 [NSIIOPS]
		/// - Port 448 [DDM-SSL]
		/// - Port 563 [NNTPS]
		/// - Port 614 [SSHELL]
		/// - Port 465 [SMTPS]
		/// - Port 636 [LDAPS]
		/// - Port 989 [FTPS - data]
		/// - Port 990 [FTPS - control]
		/// - Port 992 [Telnet over TLS/SSL]
		/// - Port 993 [IMAPS]
		/// - Port 994 [IRCS]
		/// - Port 995 [POP3S]
		/// @param[in] srcPort The source port of the packet that contains the raw data. Source port (or dest port) are
		/// a criteria to identify SSL/TLS packets
		/// @param[in] dstPort The dest port of the packet that contains the raw data. Dest port (or source port) are a
		/// criteria to identify SSL/TLS packets
		/// @param[in] data The data to check
		/// @param[in] dataLen Length (in bytes) of the data
		/// @param[in] ignorePorts SSL/TLS ports are only relevant for parsing the first SSL/TLS message, but are not
		/// relevant for parsing subsequent messages. This parameter can be set to "true" to skip SSL/TLS ports check.
		/// This is an optional parameter and its default is "false"
		static bool IsSSLMessage(uint16_t srcPort, uint16_t dstPort, uint8_t* data, size_t dataLen,
		                         bool ignorePorts = false);

		/// A static method that creates SSL/TLS layers by raw data. This method parses the raw data, finds if and which
		/// SSL/TLS record it is and creates the corresponding record layer. It's the responsibility of the user to free
		/// the created object when done using it
		/// @param[in] data A pointer to the raw data
		/// @param[in] dataLen Size of the data in bytes
		/// @param[in] prevLayer A pointer to the previous layer
		/// @param[in] packet A pointer to the Packet instance where layer will be stored in
		/// @return A pointer to the newly created record layer. If no SSL/TLS record could be identified from the raw
		/// data nullptr is returned
		static SSLLayer* createSSLMessage(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet);

		/// Get a pointer to the record header. Notice this points directly to the data, so every change will change the
		/// actual packet data
		/// @return A pointer to the @ref ssl_tls_record_layer
		ssl_tls_record_layer* getRecordLayer() const
		{
			return reinterpret_cast<ssl_tls_record_layer*>(m_Data);
		}

		/// @return The SSL/TLS version used in this record (parsed from the record)
		SSLVersion getRecordVersion() const;

		/// @return The SSL/TLS record type as parsed from the record
		SSLRecordType getRecordType() const;

		// implement abstract methods

		/// @return The record size as extracted from the record data (in ssl_tls_record_layer#length)
		size_t getHeaderLen() const override;

		/// Several SSL/TLS records can reside in a single packets. So this method checks the remaining data and if it's
		/// identified as SSL/TLS it creates another SSL/TLS record layer as the next layer
		void parseNextLayer() override;

		OsiModelLayer getOsiModelLayer() const override
		{
			return OsiModelPresentationLayer;
		}

		/// @struct SerializedFields
		/// Fields written by SSLLayer's serializeLayer(), in addition to Layer::SerializedFields. These fields are
		/// common to all SSL/TLS record layers.
		struct SerializedFields : Layer::SerializedFields
		{
			/// @return All field descriptors for SSLLayer
			static std::vector<FieldDescriptor> all()
			{
				auto result = Layer::SerializedFields::all();
				std::initializer_list<FieldDescriptor> extra{ RecordType, RecordVersion };
				std::copy(extra.begin(), extra.end(), std::back_inserter(result));
				return result;
			}

			/// @brief The record type, one of: "ChangeCipherSpec", "Alert", "Handshake", "ApplicationData"
			static const FieldDescriptor RecordType;

			/// @brief The record SSL/TLS version as a string, e.g. "TLS 1.2"
			static const FieldDescriptor RecordVersion;

			// cppcheck-suppress duplInheritedMember
			/// Maximum field ID used by the layer.
			static constexpr uint16_t MaxID = Layer::SerializedFields::MaxID + 2;
		};

	protected:
		SSLLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
		    : Layer(data, dataLen, prevLayer, packet, SSL)
		{}

		void serializeLayer(ObjectScope& serializer) const override;

	};  // class SSLLayer

	// The graph below will break the code formatting, so it's disabled.
	// clang-format off
	/// @class SSLHandshakeLayer
	/// Represents SSL/TLS handshake layer. This layer may contain one or more handshake messages (all of them inherit
	/// from the base class SSLHandshakeMessage) which are the SSL/TLS handshake message sent between a client and a
	/// server until they establish a secure connection (e.g client-hello, server-hello, certificate,
	/// client-key-exchange, server-key-exchange, etc.).
	/// Usually this layer will contain just one message (as the first example below
	/// demonstrates). But there are cases a layer may contain more than 1 message. To better explain this layer
	/// structure. We'll use 2 examples. The first will be client-hello message. The layer structure will look like this:
	///
	/// @code{.unparsed}
	///  |----------------------------- SSLHandshakeLayer ----------------------------------------|
	///  +--------------------------------+-------------------------------------------------------+
	///  |      ssl_tls_record_layer      |       SSLClientHelloMessage                           |
	///  |             struct             |                                                       |
	///  +--------------------------------+-------------------------------------------------------+
	///  |          /     |       \               |          \         \      \                   |
	///  |         /    version    \      |   handshake       \         \      \                  |
	///  |        /     TLS1_0      \            type          \         \     rest of            |
	///  |     type                  \    | SSL_CLIENT_HELLO    \         \    message fields...  |
	///  | SSL_HANDSHAKE           length                   handshake      \                      |
	///  |     (22)                 xxx   |                  version      message                 |
	///  |                                                   TLS1_2      length                   |
	///  |                                |                                yyy                    |
	/// @endcode
	///
	/// Second example is a multiple-message handshake layer comprises of server-hello, certificate and
	/// server-key-exchange messages:
	///
	/// @code{.unparsed}
	///  |------------------------------------------------------- SSLHandshakeLayer ------------------------------------------------------|
	///  +--------------------------------+-------------------------------------+---------------------------+-----------------------------+
	///  |      ssl_tls_record_layer      |       SSLServerHelloMessage         |   SSLCertificateMessage   | SSLServerKeyExchangeMessage |
	///  |             struct             |                                     |                           |                             |
	///  +--------------------------------+-------------------------------------+---------------------------+-----------------------------+
	///  |          /     |       \               |          \         \               |           \               |            \         |
	///  |         /    version    \      |   handshake       \        rest of  |      |          rest      |      |            rest      |
	///  |        /     TLS1_0      \            type          \       message      handshake   of fields...   handshake    of fields...  |
	///  |     type                  \    | SSL_SERVER_HELLO    \      fields...|     type                  |     type                    |
	///  | SSL_HANDSHAKE           length                   handshake             SSL_CERTIFICATE             SSL_SERVER_KEY_EXCHANGE     |
	///  |     (22)                 xxx   |               version,length        |                           |                             |
	/// @endcode
	// clang-format on
	class SSLHandshakeLayer : public SSLLayer
	{
	public:
		/// C'tor for this class that creates the layer from an existing packet raw data
		/// @param[in] data A pointer to the raw data
		/// @param[in] dataLen Size of the data in bytes
		/// @param[in] prevLayer A pointer to the previous layer
		/// @param[in] packet A pointer to the Packet instance where layer will be stored in
		SSLHandshakeLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet);

		/// @return The number of messages in this layer instance
		size_t getHandshakeMessagesCount() const
		{
			return m_MessageList.size();
		}

		/// Get a pointer to an handshake message by index. The message are numbered according to their order of
		/// appearance in the layer. If index is out of bounds (less than 0 or larger than total amount of message)
		/// nullptr will be returned
		/// @param[in] index The index of the message to return
		/// @return The pointer to the message object or nullptr if index is out of bounds
		SSLHandshakeMessage* getHandshakeMessageAt(int index) const;

		/// A templated method to get a message of a certain type. If no message of such type is found, nullptr is
		/// returned
		/// @return A pointer to the message of the requested type, nullptr if not found
		template <class THandshakeMessage> THandshakeMessage* getHandshakeMessageOfType() const;

		/// A templated method to get the first message of a certain type, starting to search from a certain message.
		/// For example: if the layer looks like: HelloRequest(1) -> HelloRequest(2)
		/// and the user put HelloRequest(1) as a parameter and wishes to search for an HelloRequest message, the
		/// HelloRequest(2) will be returned.<BR>
		/// If no layer of such type is found, nullptr is returned
		/// @param[in] after A pointer to the message to start search from
		/// @return A pointer to the message of the requested type, nullptr if not found
		template <class THandshakeMessage>
		THandshakeMessage* getNextHandshakeMessageOfType(const SSLHandshakeMessage* after) const;

		// implement abstract methods

		std::string toString() const override;

		/// There are no calculated fields for this layer
		void computeCalculateFields() override
		{}

		/// @struct SerializedFields
		/// Fields written by SSLHandshakeLayer's serializeLayer(), in addition to SSLLayer::SerializedFields.
		struct SerializedFields : SSLLayer::SerializedFields
		{
			/// @return All field descriptors for SSLHandshakeLayer
			static std::vector<FieldDescriptor> all()
			{
				auto result = SSLLayer::SerializedFields::all();
				std::initializer_list<FieldDescriptor> extra{ Messages };
				std::copy(extra.begin(), extra.end(), std::back_inserter(result));
				return result;
			}

			/// @struct MessageFields
			/// Fields common to all handshake messages
			struct MessageFields
			{
				/// @return The field descriptors common to all handshake messages
				static std::vector<FieldDescriptor> all()
				{
					return { Type, MessageLength, IsComplete };
				}

				/// @brief The handshake message type, one of: "HelloRequest", "ClientHello", "ServerHello",
				/// "NewSessionTicket", "EndOfEarlyData", "EncryptedExtensions", "Certificate", "ServerKeyExchange",
				/// "CertificateRequest", "ServerHelloDone", "CertificateVerify", "ClientKeyExchange", "Finished",
				/// "KeyUpdate". "Unknown" for unknown or encrypted messages
				static const FieldDescriptor Type;
				/// @brief The handshake message length in bytes (only the part that exists in the current packet)
				static const FieldDescriptor MessageLength;
				/// @brief Whether the entire handshake message exists in the current packet
				static const FieldDescriptor IsComplete;
			};

			/// @struct ExtensionFields
			/// Fields common to all hello message extensions
			struct ExtensionFields
			{
				/// @return The field descriptors common to all extensions
				static std::vector<FieldDescriptor> all()
				{
					return { Type, Length };
				}

				/// @brief The extension type name, in PascalCase, as registered by IANA, e.g. "ServerName". Unknown
				/// extension types are written as "Unknown (0x<type>)", e.g. "Unknown (0x1a1a)"
				static const FieldDescriptor Type;
				/// @brief The extension data length in bytes (not including the type and length fields)
				static const FieldDescriptor Length;
			};

			/// @struct ExtensionObject
			/// Fields of an extension with no type-specific fields
			struct ExtensionObject : ObjectFieldDescriptor<ExtensionObject>, ExtensionFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;
			};

			/// @struct ServerNameIndicationExtensionObject
			/// Fields of a server name indication extension
			struct ServerNameIndicationExtensionObject : ObjectFieldDescriptor<ServerNameIndicationExtensionObject>,
			                                             ExtensionFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for a server name indication extension
				static std::vector<FieldDescriptor> all()
				{
					auto result = ExtensionFields::all();
					result.push_back(HostName);
					return result;
				}

				/// @brief The host name, e.g. "www.google.com"
				static const FieldDescriptor HostName;
			};

			/// @struct SupportedVersionsExtensionObject
			/// Fields of a supported versions extension
			struct SupportedVersionsExtensionObject : ObjectFieldDescriptor<SupportedVersionsExtensionObject>,
			                                          ExtensionFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for a supported versions extension
				static std::vector<FieldDescriptor> all()
				{
					auto result = ExtensionFields::all();
					result.push_back(SupportedVersions);
					return result;
				}

				/// @brief Array of supported SSL/TLS versions as strings, e.g. "TLS 1.3"
				static const FieldDescriptor SupportedVersions;
				/// @brief A single supported version (used as the array item type)
				static const FieldDescriptor SupportedVersion;
			};

			/// @struct SupportedGroupsExtensionObject
			/// Fields of a supported groups extension
			struct SupportedGroupsExtensionObject : ObjectFieldDescriptor<SupportedGroupsExtensionObject>,
			                                        ExtensionFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for a supported groups extension
				static std::vector<FieldDescriptor> all()
				{
					auto result = ExtensionFields::all();
					result.push_back(SupportedGroups);
					return result;
				}

				/// @brief Array of supported groups (also known as "elliptic curves") as numbers, e.g. 29 for x25519
				static const FieldDescriptor SupportedGroups;
				/// @brief A single supported group (used as the array item type)
				static const FieldDescriptor SupportedGroup;
			};

			/// @struct ECPointFormatExtensionObject
			/// Fields of an EC point formats extension
			struct ECPointFormatExtensionObject : ObjectFieldDescriptor<ECPointFormatExtensionObject>, ExtensionFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for an EC point formats extension
				static std::vector<FieldDescriptor> all()
				{
					auto result = ExtensionFields::all();
					result.push_back(ECPointFormats);
					return result;
				}

				/// @brief Array of EC point formats as numbers, e.g. 0 for uncompressed
				static const FieldDescriptor ECPointFormats;
				/// @brief A single EC point format (used as the array item type)
				static const FieldDescriptor ECPointFormat;
			};

			/// @struct MessageObject
			/// Fields of a handshake message with no type-specific fields (all messages except client-hello,
			/// server-hello, certificate and certificate-request)
			struct MessageObject : ObjectFieldDescriptor<MessageObject>, MessageFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;
			};

			/// @struct ClientHelloMessageObject
			/// Fields of a client-hello message
			struct ClientHelloMessageObject : ObjectFieldDescriptor<ClientHelloMessageObject>, MessageFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for a client-hello message
				static std::vector<FieldDescriptor> all()
				{
					auto result = MessageFields::all();
					std::initializer_list<FieldDescriptor> extra{ HandshakeVersion, SessionId, CipherSuites,
						                                          CompressionMethod, Extensions };
					std::copy(extra.begin(), extra.end(), std::back_inserter(result));
					return result;
				}

				/// @brief The handshake SSL/TLS version as a string, e.g. "TLS 1.2"
				static const FieldDescriptor HandshakeVersion;
				/// @brief The session ID as a hex string. Empty if there is no session ID
				static const FieldDescriptor SessionId;
				/// @brief Array of offered cipher-suite names, e.g. "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256". Unknown
				/// cipher-suite IDs are written as "Unknown (0x<id>)", e.g. "Unknown (0x1a1a)"
				static const FieldDescriptor CipherSuites;
				/// @brief The compression method value
				static const FieldDescriptor CompressionMethod;
				/// @brief Array of extensions; each element is described by one of the extension objects, according to
				/// the extension type
				static const FieldDescriptor Extensions;
			};

			/// @struct ServerHelloMessageObject
			/// Fields of a server-hello message
			struct ServerHelloMessageObject : ObjectFieldDescriptor<ServerHelloMessageObject>, MessageFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for a server-hello message
				static std::vector<FieldDescriptor> all()
				{
					auto result = MessageFields::all();
					std::initializer_list<FieldDescriptor> extra{ HandshakeVersion, SessionId, CipherSuite,
						                                          CompressionMethod, Extensions };
					std::copy(extra.begin(), extra.end(), std::back_inserter(result));
					return result;
				}

				/// @brief The handshake SSL/TLS version as a string, e.g. "TLS 1.3". For TLS 1.3 the version is taken
				/// from the supported versions extension (see SSLServerHelloMessage#getHandshakeVersion())
				static const FieldDescriptor HandshakeVersion;
				/// @brief The session ID as a hex string. Empty if there is no session ID
				static const FieldDescriptor SessionId;
				/// @brief The selected cipher-suite name, e.g. "TLS_AES_256_GCM_SHA384". Unknown cipher-suite IDs are
				/// written as "Unknown (0x<id>)". Null if the cipher-suite couldn't be parsed
				static const FieldDescriptor CipherSuite;
				/// @brief The compression method value
				static const FieldDescriptor CompressionMethod;
				/// @brief Array of extensions; each element is described by one of the extension objects, according to
				/// the extension type
				static const FieldDescriptor Extensions;
			};

			/// @struct CertificateMessageObject
			/// Fields of a certificate message
			struct CertificateMessageObject : ObjectFieldDescriptor<CertificateMessageObject>, MessageFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for a certificate message
				static std::vector<FieldDescriptor> all()
				{
					auto result = MessageFields::all();
					result.push_back(NumOfCertificates);
					return result;
				}

				/// @brief The number of certificates that exist in the current packet
				static const FieldDescriptor NumOfCertificates;
			};

			/// @struct CertificateRequestMessageObject
			/// Fields of a certificate-request message
			struct CertificateRequestMessageObject : ObjectFieldDescriptor<CertificateRequestMessageObject>,
			                                         MessageFields
			{
				using ObjectFieldDescriptor::ObjectFieldDescriptor;

				/// @return All field descriptors for a certificate-request message
				static std::vector<FieldDescriptor> all()
				{
					auto result = MessageFields::all();
					result.push_back(CertificateTypes);
					return result;
				}

				/// @brief Array of client certificate types, in PascalCase, as registered by IANA, e.g. "RsaSign",
				/// "EcdsaSign". "Unknown" for unknown certificate types
				static const FieldDescriptor CertificateTypes;
				/// @brief A single client certificate type (used as the array item type)
				static const FieldDescriptor CertificateType;
			};

			/// @brief Handshake messages in wire order. Each element is described by one of the message objects
			/// below, according to the message type
			static const FieldDescriptor Messages;

			/// @brief Array element for a message with no type-specific fields
			static const MessageObject Message;
			/// @brief Array element for a client-hello message
			static const ClientHelloMessageObject ClientHelloMessage;
			/// @brief Array element for a server-hello message
			static const ServerHelloMessageObject ServerHelloMessage;
			/// @brief Array element for a certificate message
			static const CertificateMessageObject CertificateMessage;
			/// @brief Array element for a certificate-request message
			static const CertificateRequestMessageObject CertificateRequestMessage;
			/// @brief Array element for a cipher-suite name in the client-hello CipherSuites array
			static const FieldDescriptor CipherSuite;
			/// @brief Array element for an extension with no type-specific fields, in the client-hello and
			/// server-hello Extensions arrays
			static const ExtensionObject Extension;
			/// @brief Array element for a server name indication extension
			static const ServerNameIndicationExtensionObject ServerNameIndicationExtension;
			/// @brief Array element for a supported versions extension
			static const SupportedVersionsExtensionObject SupportedVersionsExtension;
			/// @brief Array element for a supported groups extension
			static const SupportedGroupsExtensionObject SupportedGroupsExtension;
			/// @brief Array element for an EC point formats extension
			static const ECPointFormatExtensionObject ECPointFormatExtension;

			// cppcheck-suppress duplInheritedMember
			/// Maximum field ID used by the layer.
			static constexpr uint16_t MaxID = SSLLayer::SerializedFields::MaxID + 1;
		};

	protected:
		void serializeLayer(ObjectScope& serializer) const override;
		void onDataMoved(const uint8_t* oldData, uint8_t* newData) override;

	private:
		PointerVector<SSLHandshakeMessage> m_MessageList;
	};  // class SSLHandshakeLayer

	/// @class SSLChangeCipherSpecLayer
	/// Represents SSL/TLS change-cipher-spec layer. This layer has no additional fields besides common fields described
	/// in SSLLayer
	class SSLChangeCipherSpecLayer : public SSLLayer
	{
	public:
		/// C'tor for this class that creates the layer from an existing packet raw data
		/// @param[in] data A pointer to the raw data
		/// @param[in] dataLen Size of the data in bytes
		/// @param[in] prevLayer A pointer to the previous layer
		/// @param[in] packet A pointer to the Packet instance where layer will be stored in
		SSLChangeCipherSpecLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
		    : SSLLayer(data, dataLen, prevLayer, packet)
		{}

		~SSLChangeCipherSpecLayer() override = default;

		// implement abstract methods

		std::string toString() const override;

		/// There are no calculated fields for this layer
		void computeCalculateFields() override
		{}
	};  // class SSLChangeCipherSpecLayer

	/// @class SSLAlertLayer
	/// Represents SSL/TLS alert layer. Inherits from SSLLayer and adds parsing functionality such as retrieving the
	/// alert level and description
	class SSLAlertLayer : public SSLLayer
	{
	public:
		/// C'tor for this class that creates the layer from an existing packet raw data
		/// @param[in] data A pointer to the raw data
		/// @param[in] dataLen Size of the data in bytes
		/// @param[in] prevLayer A pointer to the previous layer
		/// @param[in] packet A pointer to the Packet instance where layer will be stored in
		SSLAlertLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
		    : SSLLayer(data, dataLen, prevLayer, packet)
		{}

		~SSLAlertLayer() override = default;

		/// @return SSL/TLS alert level. Will return ::SSL_ALERT_LEVEL_ENCRYPTED if alert is encrypted or if the record
		/// is too short to hold the alert level
		SSLAlertLevel getAlertLevel() const;

		/// @return SSL/TLS alert description. Will return ::SSL_ALERT_ENCRYPTED if alert is encrypted or if the record
		/// is too short to hold the alert description
		SSLAlertDescription getAlertDescription() const;

		// implement abstract methods

		std::string toString() const override;

		/// There are no calculated fields for this layer
		void computeCalculateFields() override
		{}

		/// @struct SerializedFields
		/// Fields written by SSLAlertLayer's serializeLayer(), in addition to SSLLayer::SerializedFields.
		struct SerializedFields : SSLLayer::SerializedFields
		{
			/// @return All field descriptors for SSLAlertLayer
			static std::vector<FieldDescriptor> all()
			{
				auto result = SSLLayer::SerializedFields::all();
				std::initializer_list<FieldDescriptor> extra{ AlertLevel, AlertDescription };
				std::copy(extra.begin(), extra.end(), std::back_inserter(result));
				return result;
			}

			/// @brief The alert level, one of: "Warning", "Fatal", "Encrypted"
			static const FieldDescriptor AlertLevel;

			/// @brief The alert description, in PascalCase, as registered by IANA, e.g. "HandshakeFailure".
			/// "Encrypted" if the alert is encrypted or its description is unknown (see
			/// SSLAlertLayer#getAlertDescription())
			static const FieldDescriptor AlertDescription;

			// cppcheck-suppress duplInheritedMember
			/// Maximum field ID used by the layer.
			static constexpr uint16_t MaxID = SSLLayer::SerializedFields::MaxID + 2;
		};

	protected:
		void serializeLayer(ObjectScope& serializer) const override;
	};  // class SSLAlertLayer

	/// @class SSLApplicationDataLayer
	/// Represents SSL/TLS application data layer. This message contains the encrypted data transferred from client to
	/// server and vice-versa after the SSL/TLS handshake was completed successfully
	class SSLApplicationDataLayer : public SSLLayer
	{
	public:
		/// C'tor for this class that creates the layer from an existing packet raw data
		/// @param[in] data A pointer to the raw data
		/// @param[in] dataLen Size of the data in bytes
		/// @param[in] prevLayer A pointer to the previous layer
		/// @param[in] packet A pointer to the Packet instance where layer will be stored in
		SSLApplicationDataLayer(uint8_t* data, size_t dataLen, Layer* prevLayer, Packet* packet)
		    : SSLLayer(data, dataLen, prevLayer, packet)
		{}

		~SSLApplicationDataLayer() override = default;

		/// @return A pointer to the encrypted data. This data can be decrypted only if you have the symmetric key
		/// that was agreed between the client and the server during SSL/TLS handshake process
		uint8_t* getEncryptedData() const;

		/// @return The length in bytes of the encrypted data returned in getEncryptedData()
		size_t getEncryptedDataLen() const;

		// implement abstract methods

		std::string toString() const override;

		/// There are no calculated fields for this layer
		void computeCalculateFields() override
		{}
	};  // class SSLApplicationDataLayer

	template <class THandshakeMessage> THandshakeMessage* SSLHandshakeLayer::getHandshakeMessageOfType() const
	{
		size_t vecSize = m_MessageList.size();
		for (size_t i = 0; i < vecSize; i++)
		{
			SSLHandshakeMessage* curElem = const_cast<SSLHandshakeMessage*>(m_MessageList.at(i));
			if (dynamic_cast<THandshakeMessage*>(curElem) != nullptr)
				return (THandshakeMessage*)curElem;
		}

		// element not found
		return nullptr;
	}  // getHandshakeMessageOfType

	template <class THandshakeMessage>
	THandshakeMessage* SSLHandshakeLayer::getNextHandshakeMessageOfType(const SSLHandshakeMessage* after) const
	{
		size_t vecSize = m_MessageList.size();
		size_t afterIndex;

		// find the index of "after"
		for (afterIndex = 0; afterIndex < vecSize; afterIndex++)
		{
			SSLHandshakeMessage* curElem = const_cast<SSLHandshakeMessage*>(m_MessageList.at(afterIndex));
			if (curElem == after)
				break;
		}

		// "after" not found
		if (afterIndex == vecSize)
			return nullptr;

		for (size_t i = afterIndex + 1; i < vecSize; i++)
		{
			SSLHandshakeMessage* curElem = const_cast<SSLHandshakeMessage*>(m_MessageList.at(i));
			if (dynamic_cast<THandshakeMessage*>(curElem) != nullptr)
				return (THandshakeMessage*)curElem;
		}

		// element not found
		return nullptr;
	}  // getNextHandshakeMessageOfType

	// implementation of inline methods

	bool SSLLayer::isSSLPort(uint16_t port)
	{
		if (port == 443)  // HTTPS, this is likely case
			return true;

		switch (port)
		{
		case 261:  // NSIIOPS
		case 448:  // DDM-SSL
		case 465:  // SMTPS
		case 563:  // NNTPS
		case 614:  // SSHELL
		case 636:  // LDAPS
		case 989:  // FTPS - data
		case 990:  // FTPS - control
		case 992:  // Telnet over TLS/SSL
		case 993:  // IMAPS
		case 994:  // IRCS
		case 995:  // POP3S
			return true;
		default:
			return false;
		}
	}  // isSSLPort
}  // namespace pcpp
