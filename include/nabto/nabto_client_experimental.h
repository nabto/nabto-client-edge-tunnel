#ifndef NABTO_CLIENT_EXPERIMENTAL_H
#define NABTO_CLIENT_EXPERIMENTAL_H

#include "nabto_client.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Experimental header. Functions here are all experimental. They
 * should be used with caution and can be changed in future releases
 * without notice.
 */

/**
 * Experimental options for nabto_client_connection_set_options
 */

/**
 * MdnsTimeout timeout in milliseconds from mdns for a connection starts to it
 * is decided to give up and accept that the device is not available locally.
 */

/**
 * TCP Tunel experimental features
 */

/* enum NabtoClientTcpTunnelListenMode { */
/*     LISTEN_MODE_LOCALHOST, */
/*     LISTEN_MODE_ANY */
/* }; */

/**
 * NOT IMPLEMENTED. TBD.
 * Set the listen mode for the tcp listener. Default is to only listen
 * on localhost / loopback such that only applications on the local
 * machine can connect to the tcp listener. Anyone on the local system
 * can connect to the tcp listener. Some form of application layer
 * authentication needs to be present on the tcp connection if the
 * system is multi tenant or not completely trusted or if the
 * application is not run in isolation.
 */
/* NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API */
/* nabto_client_tcp_tunnel_listen_mode(NabtoClientTcpTunnel* tunnel, */
/*                                     enum NabtoClientTcpTunnelListenMode
 * listenMode); */

/**
 * sets a certificate for a connection. The certificate is a pem
 * encoded string. This has to be called when the connection is in the setup
 * state ie. before connect is called on the connection.
 *
 * @param connection [in]  The connection
 * @param certificate [in]  The certificate is copied into the connection
 * object.
 * @return NABTO_CLIENT_EC_OK if set.
 *         NABTO_CLIENT_EC_INVALID_STATE if the connection is not in the setup
 * phase
 */
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
nabto_client_connection_set_certificate(NabtoClientConnection *connection,
                                        const char *certificate);

/**
 * WIP. exported error codes as functions such that wrappers that uses p/invoke
 * can access the values.
 */
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_OK_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_ABORTED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_BAD_RESPONSE_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_BAD_REQUEST_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_CLOSED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_DNS_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_EOF_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_FORBIDDEN_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_FUTURE_NOT_RESOLVED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_INVALID_ARGUMENT_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_INVALID_STATE_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_NOT_CONNECTED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_NOT_FOUND_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_NOT_IMPLEMENTED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_NO_CHANNELS_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_NO_DATA_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_OPERATION_IN_PROGRESS_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_PARSE_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_PORT_IN_USE_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_STOPPED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_TIMEOUT_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_UNKNOWN_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_NONE_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_NOT_ATTACHED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_TOKEN_REJECTED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_COULD_BLOCK_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_UNAUTHORIZED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_TOO_MANY_REQUESTS_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_UNKNOWN_PRODUCT_ID_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_UNKNOWN_DEVICE_ID_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_UNKNOWN_SERVER_KEY_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_CONNECTION_REFUSED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_DEVICE_INTERNAL_ERROR_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_PRIVILEGED_PORT_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_CERTIFICATE_VERIFICATION_FAILED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
NABTO_CLIENT_EC_RESPONSE_TOO_LARGE_value();

/**
 * Helper functions for log messages, this way the layout of the log message
 * struct is not important for consumers of the library.
 */
NABTO_CLIENT_DECL_PREFIX NabtoClientLogSeverity NABTO_CLIENT_API
nabto_client_log_message_get_severity(NabtoClientLogMessage *message);
NABTO_CLIENT_DECL_PREFIX const char *NABTO_CLIENT_API
nabto_client_log_message_get_severity_string(NabtoClientLogMessage *message);
NABTO_CLIENT_DECL_PREFIX const char *NABTO_CLIENT_API
nabto_client_log_message_get_module(NabtoClientLogMessage *message);
NABTO_CLIENT_DECL_PREFIX const char *NABTO_CLIENT_API
nabto_client_log_message_get_file(NabtoClientLogMessage *message);
NABTO_CLIENT_DECL_PREFIX int NABTO_CLIENT_API
nabto_client_log_message_get_line(NabtoClientLogMessage *message);
NABTO_CLIENT_DECL_PREFIX const char *NABTO_CLIENT_API
nabto_client_log_message_get_message(NabtoClientLogMessage *message);

/**
 * Make connection event values available as function calls.
 */
NABTO_CLIENT_DECL_PREFIX NabtoClientConnectionEvent NABTO_CLIENT_API
NABTO_CLIENT_CONNECTION_EVENT_CONNECTED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientConnectionEvent NABTO_CLIENT_API
NABTO_CLIENT_CONNECTION_EVENT_CLOSED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientConnectionEvent NABTO_CLIENT_API
NABTO_CLIENT_CONNECTION_EVENT_CHANNEL_CHANGED_value();
NABTO_CLIENT_DECL_PREFIX NabtoClientConnectionEvent NABTO_CLIENT_API
NABTO_CLIENT_CONNECTION_EVENT_WAITING_FOR_ATTACH_value();

/*****************
 * Udp tunnels
 ******************/

/**
 * @intro UDP Tunnelling
 *
 * The UDP Tunnelling API gives a client application access to UDP services on the device's network
 * through a Nabto connection. The client opens a tunnel to a service by its id and gets a local UDP
 * port on 127.0.0.1. An existing UDP client application talks to the service by sending to that
 * port, and the replies of the service come back from it. Neither the client application nor the
 * service has to know about Nabto. See the [UDP tunnel
 * guide](/docs/developer/guides/udp-tunnels/intro.html) for an introduction.
 *
 * UDP tunnels are unreliable like UDP itself: Packets can be lost and reordered. A packet which is
 * delivered is delivered exactly as it was sent. Use the [TCP tunnel
 * feature](/docs/developer/api-reference/plain-c-client-sdk/tcp_tunnelling/Introduction.html) for
 * TCP services.
 *
 * The UDP Tunnelling API is experimental, it is declared in nabto_client_experimental.h and can
 * change in future releases without notice.
 */

/**
 * A udp tunnel forwards udp packets between a local udp socket and a udp
 * service on the device, see udp_tunnels.md in the protocol documentation.
 * Each udp source which sends to the local socket gets its own flow on the
 * device, replies are sent back to the source. Udp tunnels are unreliable,
 * packets can be lost or reordered.
 */
typedef struct NabtoClientUdpTunnel_ NabtoClientUdpTunnel;

/**
 * Create a udp tunnel.
 * @param connection [in]  The connection to make the tunnel on, it has to be
 * kept alive until the tunnel has been closed.
 * @return  Tunnel handle if the tunnel could be created, NULL otherwise.
 */
NABTO_CLIENT_DECL_PREFIX NabtoClientUdpTunnel *NABTO_CLIENT_API
nabto_client_udp_tunnel_new(NabtoClientConnection *connection);

/**
 * Free a udp tunnel. A tunnel which is not stopped is stopped first, see
 * nabto_client_udp_tunnel_stop.
 *
 * As for the other handles of the SDK, the tunnel is freed when no other
 * thread is inside a function which was called with it, and it is not used
 * afterwards: the application waits for such calls to return before it
 * calls free. There is one exception. A tunnel can be freed in the callback
 * of one of its futures, also when the future was resolved by a call which
 * has not returned yet on another thread, such as the
 * nabto_client_udp_tunnel_stop which cancelled an open.
 * @param tunnel [in] The tunnel to free.
 */
NABTO_CLIENT_DECL_PREFIX void NABTO_CLIENT_API
nabto_client_udp_tunnel_free(NabtoClientUdpTunnel *tunnel);

/**
 * Stop a udp tunnel. Stop cancels open and close. The tunnel cannot be used
 * after it has been stopped. While the connection is open the device is
 * asked to close the flows of the tunnel, also a flow whose creation is
 * answered after the stop, but the requests are not awaited.
 * @param tunnel [in]  The tunnel.
 */
NABTO_CLIENT_DECL_PREFIX void NABTO_CLIENT_API
nabto_client_udp_tunnel_stop(NabtoClientUdpTunnel *tunnel);

/**
 * Set the fragment threshold of a udp tunnel.
 *
 * The fragment threshold is the largest udp payload the tunnel sends to the
 * device as one packet. A udp payload of at most the threshold is sent as one
 * datagram, a larger payload is split into fragments of at most the threshold
 * plus one byte each. No packet the tunnel sends carries more than the
 * threshold plus a header of up to 12 bytes, so a lower threshold makes every
 * packet of the tunnel smaller. A payload which would need more than 255
 * fragments is dropped. Each fragment has a header of 4 to 11 bytes, so with
 * a threshold below 11 bytes a payload larger than the threshold can be
 * dropped because no fragment data fits.
 *
 * The fragment threshold is not the device's max datagram size: The max
 * datagram size, which the device tells when a flow is created, decides
 * which udp payloads get through at all, payloads larger than it are dropped.
 * The fragment threshold decides which of those get through in one packet.
 *
 * The default is 1024 bytes and valid values are 1 to 1423 bytes. 1423 bytes
 * plus the header is the largest packet a device with the default receive
 * buffer accepts. A packet larger than the default only gets through if the
 * network path between the client and the device carries it. On a path which
 * does not, every payload which results in such a packet is lost. Payloads
 * which are sent in smaller packets still get through, also larger payloads
 * which are split into fragments the path carries.
 *
 * The threshold only applies to what the client sends, the device has its
 * own for the packets it sends. The client receives packets of any size it
 * supports, whatever its own threshold is.
 *
 * The threshold can only be set before the first call to
 * nabto_client_udp_tunnel_open. After any call to open, successful or not,
 * it cannot be changed.
 *
 * @param tunnel [in]  The tunnel.
 * @param bytes [in]   The fragment threshold in bytes.
 * @retval NABTO_CLIENT_EC_OK if the threshold was set.
 * @retval NABTO_CLIENT_EC_INVALID_ARGUMENT if the threshold is less than 1 or
 * larger than 1423, the threshold is not changed.
 * @retval NABTO_CLIENT_EC_INVALID_STATE if nabto_client_udp_tunnel_open has
 * been called, successful or not, or the tunnel is stopped, the threshold is
 * not changed.
 */
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
nabto_client_udp_tunnel_set_fragment_threshold(NabtoClientUdpTunnel *tunnel, size_t bytes);

/**
 * Open a udp tunnel to a service on the device. The service is looked up
 * with CoAP before the local udp socket is opened, no datagram is sent if the
 * lookup fails.
 *
 * Future status:
 *  - NABTO_CLIENT_EC_OK if the tunnel is open.
 *  - NABTO_CLIENT_EC_NOT_FOUND if the device does not have the service or
 *    does not support udp tunnels.
 *  - NABTO_CLIENT_EC_FORBIDDEN if the device does not allow the client to use
 *    the service.
 *  - NABTO_CLIENT_EC_STOPPED if the tunnel is stopped.
 *  - NABTO_CLIENT_EC_NOT_CONNECTED if the connection is not established.
 *  - NABTO_CLIENT_EC_PORT_IN_USE if the local port is in use.
 *  - NABTO_CLIENT_EC_PRIVILEGED_PORT if the local port is privileged.
 *  - NABTO_CLIENT_EC_INVALID_STATE if the tunnel is opening or open already,
 *    the tunnel is not changed.
 *  - NABTO_CLIENT_EC_INVALID_ARGUMENT if the service id is empty, contains
 *    '/' or is longer than 255 bytes, a service id is one CoAP path segment.
 *
 * @param tunnel [in]     The tunnel.
 * @param future [in]     The future.
 * @param service [in]    The id of the udp tunnel service on the device.
 * @param localPort [in]  The local udp port on 127.0.0.1, 0 lets the SDK
 *                        choose the port.
 */
NABTO_CLIENT_DECL_PREFIX void NABTO_CLIENT_API
nabto_client_udp_tunnel_open(NabtoClientUdpTunnel *tunnel, NabtoClientFuture *future, const char *service, uint16_t localPort);

/**
 * Close a udp tunnel. The local socket is closed and the device is asked to
 * close the open flows.
 *
 * Future status:
 *  - NABTO_CLIENT_EC_OK if the tunnel was closed.
 *  - NABTO_CLIENT_EC_STOPPED if the tunnel is stopped or was closed before.
 *  - NABTO_CLIENT_EC_INVALID_STATE if the tunnel has not been opened.
 *
 * @param tunnel [in] The tunnel.
 * @param future [in] The future.
 */
NABTO_CLIENT_DECL_PREFIX void NABTO_CLIENT_API
nabto_client_udp_tunnel_close(NabtoClientUdpTunnel *tunnel, NabtoClientFuture *future);

/**
 * Get the local udp port of an open tunnel.
 * @param tunnel [in]      The tunnel.
 * @param localPort [out]  The port number.
 * @retval NABTO_CLIENT_EC_OK if ok.
 * @retval NABTO_CLIENT_EC_INVALID_STATE if the tunnel is not open.
 */
NABTO_CLIENT_DECL_PREFIX NabtoClientError NABTO_CLIENT_API
nabto_client_udp_tunnel_get_local_port(NabtoClientUdpTunnel *tunnel, uint16_t *localPort);

#ifdef __cplusplus
} // extern C
#endif

#endif
